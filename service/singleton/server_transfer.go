package singleton

import (
	"cmp"
	"context"
	"crypto/subtle"
	"errors"
	"fmt"
	"log"
	"slices"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/goccy/go-json"
	"golang.org/x/mod/semver"
	"gorm.io/gorm"

	"github.com/nezhahq/nezha/model"
	"github.com/nezhahq/nezha/pkg/utils"
	pb "github.com/nezhahq/nezha/proto"
)

// transferHandshakeSecretLength matches model.DefaultAgentSecretLength so
// agent-side validation that expects char(32) accepts handshake secrets
// without a special case.
const transferHandshakeSecretLength = 32

// MinServerTransferAgentVersion is the minimum agent build version that
// recognises TaskTypeServerTransferApply. Pre-transfer agents see the type
// fall through their `switch task.GetType()` default and never reply, so
// dashboard would wait the full 24h timeout sweep. Refuse the transfer
// up-front instead, with a clear operator-facing reason.
const MinServerTransferAgentVersion = "v1.18.0"

// ServerTransferShared owns the lifecycle of in-flight ServerTransfer rows:
// in-memory pending index used by auth tolerance, state-machine transitions
// (verified / failed / timeout / cancelled), best-effort ApplyConfig push to
// the affected agent, and a fan-out broker for the dashboard WebSocket.
var ServerTransferShared *ServerTransferClass

// ServerTransferStreamRevocationHook is installed by the rpc service at
// startup. It is invoked whenever a transfer transition (Register on
// Initiate, revertTransition on Cancel/Fail/Timeout, OnServersDeleted)
// rotates a server's effective ownership; the rpc package closes every
// IOStream whose targetServerID matches, so a terminal/file-manager/NAT
// session opened by the old owner cannot survive into the new owner's
// tenancy. The dashboard package leaves this nil when running without
// the rpc service (tests).
//
// Singleton can't import rpc directly without a cycle, so we expose the
// hook as a package-level function variable and let cmd/dashboard/rpc
// wire it in ServeRPC.
var ServerTransferStreamRevocationHook func(serverID uint64)

// ServerTransferRevokeStreamsForServer is the dispatch entry the
// state-machine calls. It is safe to call when no hook is installed
// (tests, headless dashboard); revocation simply becomes a no-op.
func ServerTransferRevokeStreamsForServer(serverID uint64) {
	hook := ServerTransferStreamRevocationHook
	if hook == nil {
		return
	}
	hook(serverID)
}

// defaultServerTransferTimeout is the upper bound a Pending transfer may live
// before being auto-failed. Chosen at 24h so an agent that's offline at the
// time of transfer still has a generous window to come back online and pick
// up its new credentials. Cancellable mid-window.
const defaultServerTransferTimeout = 24 * time.Hour

// serverTransferTimeoutTickInterval governs how often the timeout sweeper
// runs. 30s gives near-instant detection on the (rare) timeout cases without
// hammering the DB on a system that's idle most of the time.
const serverTransferTimeoutTickInterval = 30 * time.Second

const defaultRevertDeliveryRecoveryWindow = defaultServerTransferTimeout

const (
	serverTransferSourceDeletedUnconfirmed = "source user deleted; delivery unconfirmed"
	serverTransferSourceDeletedRetained    = "source user deleted; previous credential retained"
)

// ServerTransferClass is the singleton holding pending transfers and their
// subscribers. All mutating operations go through methods so DB and in-memory
// state stay in sync.
type ServerTransferClass struct {
	mu      sync.RWMutex
	pending map[uint64]*model.ServerTransfer
	// dispatchedPending 记录已通过流锁内准入、可能送达的 Pending；不以 Send 返回值推断送达。
	dispatchedPending map[uint64]struct{} // key: transfer ID
	// 未确认的前向凭据按节点和转移 ID 升序保存，新 Pending 不代表 Agent 已换密。
	unconfirmedDispatched map[uint64][]*model.ServerTransfer
	revertDeliveries      map[uint64]*model.ServerTransfer
	// revertRecovery holds RevertHandshakeSecrets the dashboard has pushed
	// but the agent has not yet acknowledged, in the window between Cancel/
	// Fail/Timeout and either the agent's reconnect (which MarkRevertDelivered
	// promotes) or expiry. It is consulted by auth via LookupByRevertHandshakeSecret
	// alongside revertDeliveries, but unlike revertDeliveries it is not used
	// to drive new ApplyConfig pushes — that distinction is what lets
	// Register clear revertDeliveries (so a stale pushRevertIfOnline cannot
	// overwrite a freshly-applied new HandshakeSecret on the agent) while
	// still keeping the auth recovery channel open for the agent that may
	// still hold the old RevertHandshakeSecret on disk.
	// terminalSecretRecovery holds the just-terminated transfer for each
	// server so the agent can authenticate during the bounded recovery
	// window even after Cancel/Fail/Timeout. One slot per server covers
	// BOTH per-transfer secrets simultaneously:
	//
	//   forward (t.HandshakeSecret)        — agent committed it to disk via
	//                                        the 10s reload timer before the
	//                                        dashboard observed MarkVerified.
	//                                        Auth admits it but does NOT
	//                                        promote, so RequestTask runs
	//                                        OnAgentReconnect and the
	//                                        rollback ApplyConfig swaps the
	//                                        agent onto the revert secret.
	//
	//   revert  (t.RevertHandshakeSecret)  — dashboard pushed the rollback;
	//                                        the agent has 10s before its
	//                                        reload commits. Auth admits the
	//                                        revert secret and on success
	//                                        promotes it (MarkRevertDelivered)
	//                                        into verifiedHandshakes — that
	//                                        is the agent's stable credential
	//                                        from there on.
	//
	// One slot, two kinds, same TTL (defaultRevertDeliveryRecoveryWindow),
	// same eviction triggers (Register on a NEW transfer for this server
	// for the forward kind only — see below — / MarkRevertDelivered /
	// MarkVerified / OnServersDeleted). Register-on-Retry intentionally
	// preserves the slot so the agent's still-in-flight rollback can
	// recover even while a fresh pending row is being set up.
	//
	// SECURITY: only revertTransition populates this map. A direct DB poke
	// to a terminal status (the attacker-reuse model exercised by
	// TestAuthHandshakeSecretRejectedAfterTransferTerminated) never reaches
	// this code path, so a stolen per-transfer secret cannot authenticate
	// even if the attacker can forge a terminal row in the DB.
	terminalSecretRecovery map[uint64]*model.ServerTransfer
	// verifiedHandshakes 保存节点最近确认的前向或回退凭据。新转移开始、
	// 来源删除或发送未确认都不覆盖它，只有 Agent 确实带着新凭据重连才会替换。
	verifiedHandshakes map[uint64]string
	// initiating 是每个节点的转移占位，值为 0 或在缓存发布前已被删用户流程终止的转移 ID。
	initiating map[uint64]uint64
	// applyConfigSendLocks orders ApplyConfig sends per server transfer lifecycle.
	// Do not use c.mu for this: stream.Send may block, but stale new-secret
	// pushes and cancel/fail/timeout revert pushes must not overtake each other
	// for the same server because the agent applies the last task it receives.
	applyConfigSendLocks sync.Map

	subMu     sync.Mutex
	subs      map[uint64]chan *model.ServerTransfer
	nextSubID uint64

	timeout   time.Duration
	stopOnce  sync.Once
	stopCh    chan struct{}
	sweepDone chan struct{}

	persistenceErrMu sync.Mutex
	shutdownErr      error
	historicalCount  uint64
	historicalErr    error
}

// ErrServerAlreadyTransferring is returned by InitiateExclusive when a
// concurrent caller has already claimed the server for a new transfer (or a
// Pending row already exists). Callers that surface a structured outcome
// (batch-move, retry) should detect it with errors.Is and translate to
// their domain-specific status.
var ErrServerAlreadyTransferring = errors.New("server already has an in-flight transfer")

// ErrServerTransferStopping 表示停机分界后不会再创建新转移。
var ErrServerTransferStopping = errors.New("dashboard is shutting down; new server transfers are not accepted")

var (
	errTransferServerMissing  = errors.New("transfer server no longer exists")
	errTransferUserDeleting   = errors.New("transfer user deletion is in progress")
	errUnconfirmedNotEligible = errors.New("unconfirmed transfer credential is no longer eligible")
)

// ErrAgentTooOldForTransfer is returned by InitiateExclusive when the agent's
// reported build version is older than MinServerTransferAgentVersion and
// therefore does not understand TaskTypeServerTransferApply. Refusing the
// transfer up-front avoids a 24h timeout sweep on an agent that will never
// reply. If the agent has never connected (Server.Host == nil) the check is
// deferred to OnAgentReconnect / PushIfOnline.
var ErrAgentTooOldForTransfer = fmt.Errorf("agent build older than %s does not support server transfer (TaskTypeServerTransferApply)", MinServerTransferAgentVersion)

// agentSupportsTransfer reports whether s has reported a build version >=
// MinServerTransferAgentVersion. Returns true when version is unknown (agent
// never reported) so callers can defer the decision; PushIfOnline re-checks
// at push time.
func agentSupportsTransfer(s *model.Server) bool {
	if s == nil {
		return true
	}
	runtime := s.RuntimeSnapshot()
	if runtime.Host == nil {
		return true
	}
	v := strings.TrimSpace(runtime.Host.Version)
	if v == "" {
		return true
	}
	if !strings.HasPrefix(v, "v") {
		v = "v" + v
	}
	if !semver.IsValid(v) {
		return true
	}
	return semver.Compare(v, MinServerTransferAgentVersion) >= 0
}

// NewServerTransferClass loads any persisted Pending transfers from the DB
// into the in-memory index and starts the timeout sweeper. Called from
// LoadSingleton.
func NewServerTransferClass() *ServerTransferClass {
	c, err := loadServerTransferClass()
	if err != nil {
		panic(err)
	}
	return c
}

func loadServerTransferClass() (*ServerTransferClass, error) {
	return loadServerTransferClassWithSweepInterval(serverTransferTimeoutTickInterval)
}

// transferOwnerReachesLive 沿已保留的归属记录和最后一笔 Pending 核对节点连续性。
// 归属可达不等于 Agent 已经更换凭据；认证调用者还须核对 ACK 和期限。
func transferOwnerReachesLive(startOwner, startID, liveOwner uint64, links []model.ServerTransfer, pending *model.ServerTransfer) bool {
	owner, lastID := startOwner, startID
	for _, link := range links {
		if link.ID > lastID && link.FromUserID == owner {
			owner, lastID = link.ToUserID, link.ID
		}
	}
	return owner == liveOwner || (pending != nil && pending.ID > lastID &&
		pending.FromUserID == owner && pending.ToUserID == liveOwner)
}

func retainedTransferLinks(db *gorm.DB) *gorm.DB {
	return db.Select("id", "server_id", "from_user_id", "to_user_id").
		Where("status = ? AND acked_at IS NULL AND last_error IN ?", model.ServerTransferStatusCancelled,
			[]string{serverTransferSourceDeletedUnconfirmed, serverTransferSourceDeletedRetained}).Order("id ASC")
}

func withoutNewerTransferAck(db *gorm.DB, serverID, transferID uint64) *gorm.DB {
	return db.Where("NOT EXISTS (SELECT 1 FROM server_transfers AS newer WHERE newer.server_id = ? AND newer.id > ? AND newer.acked_at IS NOT NULL)",
		serverID, transferID)
}

func loadServerTransferClassWithSweepInterval(interval time.Duration) (*ServerTransferClass, error) {
	c := &ServerTransferClass{
		pending:                make(map[uint64]*model.ServerTransfer),
		dispatchedPending:      make(map[uint64]struct{}),
		unconfirmedDispatched:  make(map[uint64][]*model.ServerTransfer),
		revertDeliveries:       make(map[uint64]*model.ServerTransfer),
		terminalSecretRecovery: make(map[uint64]*model.ServerTransfer),
		verifiedHandshakes:     make(map[uint64]string),
		initiating:             make(map[uint64]uint64),
		subs:                   make(map[uint64]chan *model.ServerTransfer),
		timeout:                defaultServerTransferTimeout,
		stopCh:                 make(chan struct{}),
		sweepDone:              make(chan struct{}),
	}

	var pending []model.ServerTransfer
	// Do not report a ready dashboard if existing agents would lose their
	// pending, verified, or rollback credentials at startup.
	if res := DB.Where("status = ?", model.ServerTransferStatusPending).Find(&pending); res.Error != nil {
		return nil, fmt.Errorf("load pending transfers: %w", res.Error)
	}
	for i := range pending {
		t := pending[i]
		// Ghost guard: the server may have been hard-deleted while the
		// dashboard was down. Skipping orphans keeps HasPending honest
		// (no false positives blocking new transfers) and prevents the
		// timeout sweeper from looping forever on a row whose server
		// row no longer exists.
		if server, ok := ServerShared.Get(t.ServerID); !ok || server == nil {
			log.Printf("NEZHA>> ServerTransferClass: dropping pending transfer %d for missing server %d", t.ID, t.ServerID)
			continue
		}
		c.pending[t.ServerID] = &t
	}

	retainedReasons := []string{serverTransferSourceDeletedUnconfirmed, serverTransferSourceDeletedRetained}
	var links []model.ServerTransfer
	if err := retainedTransferLinks(DB).Find(&links).Error; err != nil {
		return nil, fmt.Errorf("load retained transfer links: %w", err)
	}
	retainedLinks := make(map[uint64][]model.ServerTransfer)
	for _, link := range links {
		retainedLinks[link.ServerID] = append(retainedLinks[link.ServerID], link)
	}
	cutoff := DB.NowFunc().Add(-defaultRevertDeliveryRecoveryWindow)
	var reverted []model.ServerTransfer
	// acked_at IS NULL is non-negotiable: MarkRevertDelivered persists
	// acked_at the moment the agent has provably rotated to the rollback
	// credential and intentionally clears the in-memory delivery + recovery
	// slots to close the auth tolerance window. Without filtering on
	// acked_at here, every dashboard restart within
	// defaultRevertDeliveryRecoveryWindow rehydrates the consumed rollback
	// into revertDeliveries / terminalSecretRecovery and reopens the
	// LookupRevertDelivery + LookupByTerminalSecretRecovery paths in
	// service/rpc/auth.go — readmitting the rolled-back ToUserID's global
	// AgentSecret long after the rollback has been delivered. ACKed rows
	// are rebuilt below into verifiedHandshakes by transfer generation,
	// so the long-term credential the agent actually holds on disk still
	// authenticates.
	if res := DB.
		Where("status IN ? AND updated_at >= ? AND acked_at IS NULL", []model.ServerTransferStatus{
			model.ServerTransferStatusFailed,
			model.ServerTransferStatusTimeout,
			model.ServerTransferStatusCancelled,
		}, cutoff).
		Where("(last_error IS NULL OR last_error NOT IN ?)", retainedReasons).
		Order("updated_at ASC").
		Find(&reverted); res.Error != nil {
		return nil, fmt.Errorf("load reverted transfer deliveries: %w", res.Error)
	}
	// 合并已确认的前向和回退凭据。ACK 证明 Agent 已换密，自增 ID 决定代际；
	// acked_at 使用墙钟，不能用来判断当前凭据。
	var verified []model.ServerTransfer
	if res := DB.
		Where("status = ? AND acked_at IS NOT NULL", model.ServerTransferStatusVerified).
		Find(&verified); res.Error != nil {
		return nil, fmt.Errorf("load verified transfers: %w", res.Error)
	}
	var rollbackAcked []model.ServerTransfer
	if res := DB.
		Where("status IN ? AND acked_at IS NOT NULL", []model.ServerTransferStatus{
			model.ServerTransferStatusFailed,
			model.ServerTransferStatusTimeout,
			model.ServerTransferStatusCancelled,
		}).
		Find(&rollbackAcked); res.Error != nil {
		return nil, fmt.Errorf("load acknowledged rollback transfers: %w", res.Error)
	}
	latestAckedID := make(map[uint64]uint64)
	type credCandidate struct {
		serverID   uint64
		transferID uint64
		secret     string
		ackedAt    time.Time
		ownerID    uint64
	}
	candidates := make([]credCandidate, 0, len(verified)+len(rollbackAcked))
	addCandidate := func(t model.ServerTransfer, owner uint64, secret string) {
		if secret == "" || t.AckedAt == nil {
			return // 历史空凭据记录不构成可用的已确认代际。
		}
		candidates = append(candidates, credCandidate{
			serverID: t.ServerID, transferID: t.ID, secret: secret, ackedAt: *t.AckedAt, ownerID: owner,
		})
		latestAckedID[t.ServerID] = max(latestAckedID[t.ServerID], t.ID)
	}
	for _, t := range verified {
		addCandidate(t, t.ToUserID, t.HandshakeSecret)
	}
	for _, t := range rollbackAcked {
		addCandidate(t, t.FromUserID, t.RevertHandshakeSecret)
	}
	for _, t := range reverted {
		// 与运行态一致：较新的 ACK 退役旧的回滚槽，不能在重建时重新下发。
		server, ok := ServerShared.Get(t.ServerID)
		if t.ID <= latestAckedID[t.ServerID] || !ok || server == nil || server.GetUserID() != t.FromUserID {
			continue
		}
		c.revertDeliveries[t.ServerID] = &t
		c.terminalSecretRecovery[t.ServerID] = &t
	}

	// 自增 ID 是代际顺序，不受 Windows 时钟粒度或 NTP 回拨影响。
	// 只有主键相同（正常数据不会出现）时才用确认时间打破平局。
	sort.SliceStable(candidates, func(i, j int) bool {
		if candidates[i].transferID != candidates[j].transferID {
			return candidates[i].transferID > candidates[j].transferID
		}
		return candidates[i].ackedAt.After(candidates[j].ackedAt)
	})

	for _, cand := range candidates {
		if cand.transferID != latestAckedID[cand.serverID] {
			continue // 即使最新一代无法匹配当前归属，也不能退回已淘汰的凭据。
		}
		if _, alreadySeen := c.verifiedHandshakes[cand.serverID]; alreadySeen {
			continue
		}
		server, ok := ServerShared.Get(cand.serverID)
		if !ok || server == nil {
			continue
		}
		if transferOwnerReachesLive(cand.ownerID, cand.transferID, server.GetUserID(), retainedLinks[cand.serverID], c.pending[cand.serverID]) {
			c.verifiedHandshakes[cand.serverID] = cand.secret
		}
	}

	// 任一更新的真实 ACK 永久关闭旧的待确认凭据；仅有新 Pending 不影响它。
	var unconfirmed []model.ServerTransfer
	if err := DB.Where("status = ? AND acked_at IS NULL AND last_error = ? AND updated_at >= ?",
		model.ServerTransferStatusCancelled, serverTransferSourceDeletedUnconfirmed, cutoff).
		Order("id ASC").Find(&unconfirmed).Error; err != nil {
		return nil, fmt.Errorf("load unconfirmed transfer deliveries: %w", err)
	}
	for _, t := range unconfirmed {
		if t.ID <= latestAckedID[t.ServerID] || t.HandshakeSecret == "" {
			continue
		}
		if server, ok := ServerShared.Get(t.ServerID); ok && server != nil {
			owner := server.GetUserID()
			if IsUserActive(owner) && transferOwnerReachesLive(t.ToUserID, t.ID, owner, retainedLinks[t.ServerID], c.pending[t.ServerID]) {
				c.unconfirmedDispatched[t.ServerID] = append(c.unconfirmedDispatched[t.ServerID], &t)
			}
		}
	}

	go c.timeoutSweepLoop(interval)
	return c, nil
}

// Stop 请求停止后台超时清扫，不等待当前轮次结束。
func (c *ServerTransferClass) Stop() {
	if c == nil || c.stopCh == nil {
		return
	}
	c.stopOnce.Do(func() {
		close(c.stopCh)
	})
}

// IsStopping 表示不再接受新的批量转移条目或超时清扫轮次。
func (c *ServerTransferClass) IsStopping() bool {
	if IsDashboardShuttingDown() {
		return true
	}
	if c != nil {
		select {
		case <-c.stopCh:
			return true
		default:
		}
	}
	return false
}

// Shutdown 停止后续清扫并等待当轮结束；drained 表示后台清扫循环已彻底退出，
// err 表示等待超时或关停期发生的真实持久化失败。ctx 到期只停止等待，不取消 DB 事务。
func (c *ServerTransferClass) Shutdown(ctx context.Context) (drained bool, err error) {
	if c == nil || c.sweepDone == nil {
		return true, nil
	}
	c.Stop()
	if err := waitForSingletonShutdown(ctx, c.sweepDone); err != nil {
		return false, err
	}
	c.persistenceErrMu.Lock()
	count, historical, shutdownErr := c.historicalCount, c.historicalErr, c.shutdownErr
	c.persistenceErrMu.Unlock()
	if historical != nil {
		log.Printf("NEZHA>> Warning: %d historical server transfer persistence failures before shutdown; first: %v", count, historical)
	}
	return true, shutdownErr
}

func isServerTransferPersistenceFailure(err error) bool {
	// 预期的并发删除不算存储故障；已经结束的转移由状态机返回 nil。
	return err != nil && !errors.Is(err, gorm.ErrRecordNotFound) && !errors.Is(err, errTransferServerMissing)
}

func (c *ServerTransferClass) recordPersistenceFailure(err error) {
	c.persistenceErrMu.Lock()
	if IsDashboardShuttingDown() {
		if c.shutdownErr == nil {
			c.shutdownErr = err
		}
	} else {
		c.historicalCount++
		if c.historicalErr == nil {
			c.historicalErr = err
		}
	}
	c.persistenceErrMu.Unlock()
	log.Printf("NEZHA>> %v", err)
}

// LookupPending returns the pending transfer for a server if one exists.
// Hot path: called from authorizeAgentForUUID on every agent RPC, so it
// uses an RWMutex and a map lookup only.
func (c *ServerTransferClass) LookupPending(serverID uint64) (*model.ServerTransfer, bool) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	t, ok := c.pending[serverID]
	return t, ok
}

// HasPending reports whether the given server has an in-flight transfer.
// Used by Initiate to enforce the "one active transfer per server" invariant.
func (c *ServerTransferClass) HasPending(serverID uint64) bool {
	c.mu.RLock()
	defer c.mu.RUnlock()
	_, ok := c.pending[serverID]
	return ok
}

func (c *ServerTransferClass) LookupRevertDelivery(serverID uint64) (*model.ServerTransfer, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	t, ok := c.revertDeliveries[serverID]
	if ok && t.UpdatedAt.Before(time.Now().Add(-defaultRevertDeliveryRecoveryWindow)) {
		delete(c.revertDeliveries, serverID)
		return nil, false
	}
	return t, ok
}

func (c *ServerTransferClass) ClearRevertDelivery(serverID, transferID uint64) {
	c.mu.Lock()
	if t, ok := c.revertDeliveries[serverID]; ok && t.ID == transferID {
		delete(c.revertDeliveries, serverID)
	}
	c.mu.Unlock()
}

// MarkRevertDelivered is called from the auth path the first time the agent
// authenticates with a transfer's RevertHandshakeSecret. The agent has now
// persisted that secret as its on-disk credential (handleApplyConfigTask's
// 10s timer has fired and applyPendingReload has saved + published it), so
// it is the long-term credential for this server until another transfer
// rotates it again. Promote it into verifiedHandshakes — the auth-path
// long-term map — and persist AckedAt so dashboard restart can rebuild.
// Without this, the only acceptance path is LookupByRevertHandshakeSecret,
// which prunes after defaultRevertDeliveryRecoveryWindow and leaves the
// agent permanently locked out.
func (c *ServerTransferClass) MarkRevertDelivered(serverID, transferID uint64) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	t := c.terminalSecretRecovery[serverID]
	if t == nil || t.ID != transferID || t.RevertHandshakeSecret == "" {
		return nil
	}

	now := DB.NowFunc()
	res := withoutNewerTransferAck(DB.Model(&model.ServerTransfer{}), serverID, transferID).
		Where("id = ? AND server_id = ? AND status IN ? AND acked_at IS NULL", transferID, serverID, []model.ServerTransferStatus{
			model.ServerTransferStatusFailed,
			model.ServerTransferStatusTimeout,
			model.ServerTransferStatusCancelled,
		}).Update("acked_at", now)
	if res.Error != nil {
		return res.Error
	}
	if res.RowsAffected == 1 {
		c.publishAcknowledgedCredentialLocked(serverID, transferID, t.RevertHandshakeSecret)
	}
	return nil
}

// publishAcknowledgedCredentialLocked 仅在落盘 ACK 后调用。更新一代仍在传输的
// Pending 或回滚配置不受影响，已经轮换过去的凭据则不能继续恢复。
func (c *ServerTransferClass) publishAcknowledgedCredentialLocked(serverID, transferID uint64, secret string) {
	if secret != "" {
		c.verifiedHandshakes[serverID] = secret
	}
	c.removeUnconfirmedLocked(serverID, func(t *model.ServerTransfer) bool { return t.ID <= transferID })
	if t := c.terminalSecretRecovery[serverID]; t != nil && t.ID <= transferID {
		delete(c.terminalSecretRecovery, serverID)
	}
	if t := c.revertDeliveries[serverID]; t != nil && t.ID <= transferID {
		delete(c.revertDeliveries, serverID)
	}
}

// LookupByHandshakeSecret returns the Pending transfer whose per-transfer
// HandshakeSecret matches secret, or (nil, false). Called from the gRPC auth
// path so an agent that received the ApplyConfig and reconnected under the
// handshake secret can be authenticated without exposing the destination
// user's global AgentSecret. O(n) over the pending map: n is bounded by the
// count of in-flight transfers, in practice tiny.
func (c *ServerTransferClass) LookupByHandshakeSecret(secret string) (*model.ServerTransfer, bool) {
	if secret == "" {
		return nil, false
	}
	c.mu.RLock()
	defer c.mu.RUnlock()
	for _, t := range c.pending {
		if t.HandshakeSecret == secret {
			return t, true
		}
	}
	return nil, false
}

// LookupServerByVerifiedHandshakeSecret returns the server ID whose most
// recent Verified transfer's HandshakeSecret equals secret. Called from the
// auth path on every reconnect that misses the pending-handshake and
// revert-handshake lookups, so a Verified agent — whose persisted
// credential is the per-transfer handshake secret because no final-rotation
// ApplyConfig ever swaps it out — keeps authenticating across stream drops
// and restarts. O(n) over the verifiedHandshakes map, n is bounded by the
// number of distinct servers that have ever completed a transfer in this
// process's lifetime; in practice tiny relative to total auth traffic, and
// only consulted when the global secret lookup is about to fail.
func (c *ServerTransferClass) LookupServerByVerifiedHandshakeSecret(secret string) (uint64, bool) {
	if secret == "" {
		return 0, false
	}
	c.mu.RLock()
	defer c.mu.RUnlock()
	for serverID, s := range c.verifiedHandshakes {
		if s == secret {
			return serverID, true
		}
	}
	return 0, false
}

// TerminalRecoveryKind distinguishes which per-transfer secret matched
// inside terminalSecretRecovery so auth can pick the right post-match
// behaviour: forward → admit but do NOT promote (rollback delivery still
// has to happen); revert → admit and trigger MarkRevertDelivered to
// promote into verifiedHandshakes.
type TerminalRecoveryKind uint8

const (
	TerminalRecoveryNone TerminalRecoveryKind = iota
	TerminalRecoveryForward
	TerminalRecoveryRevert
)

// LookupByTerminalSecretRecovery is the single auth-facing entry into
// terminalSecretRecovery. Both per-kind wrappers delegate here so there is
// exactly one TTL-prune + secret-match site to audit. Returns the matched
// transfer and which secret matched.
func (c *ServerTransferClass) LookupByTerminalSecretRecovery(secret string) (*model.ServerTransfer, TerminalRecoveryKind, bool) {
	if secret == "" {
		return nil, TerminalRecoveryNone, false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	cutoff := time.Now().Add(-defaultRevertDeliveryRecoveryWindow)
	for serverID, t := range c.terminalSecretRecovery {
		if t.UpdatedAt.Before(cutoff) {
			delete(c.terminalSecretRecovery, serverID)
			continue
		}
		if t.HandshakeSecret == secret {
			return t, TerminalRecoveryForward, true
		}
		if t.RevertHandshakeSecret == secret {
			return t, TerminalRecoveryRevert, true
		}
	}
	return nil, TerminalRecoveryNone, false
}

// LookupByRevertHandshakeSecret keeps the prior per-kind signature so
// callers outside the singleton (auth.go's promote-on-success path) do
// not need to know about the unified table. Only returns matches with
// kind=revert.
func (c *ServerTransferClass) LookupByRevertHandshakeSecret(secret string) (*model.ServerTransfer, bool) {
	t, kind, ok := c.LookupByTerminalSecretRecovery(secret)
	if !ok || kind != TerminalRecoveryRevert {
		return nil, false
	}
	return t, true
}

// LookupByForwardHandshakeSecretInTerminalRecovery is the symmetric
// per-kind wrapper for the forward secret. Only returns matches with
// kind=forward.
func (c *ServerTransferClass) LookupByForwardHandshakeSecretInTerminalRecovery(secret string) (*model.ServerTransfer, bool) {
	t, kind, ok := c.LookupByTerminalSecretRecovery(secret)
	if !ok || kind != TerminalRecoveryForward {
		return nil, false
	}
	return t, true
}

func (c *ServerTransferClass) registerRevertDelivery(t *model.ServerTransfer) {
	c.mu.Lock()
	c.revertDeliveries[t.ServerID] = t
	c.mu.Unlock()
}

// registerTerminalSecretRecovery records the just-terminated transfer so
// auth can recognise either of its per-transfer secrets during the bounded
// recovery window. One call per revertTransition; the per-server slot is
// overwritten by a later terminal transition, mirroring the behaviour
// agents experience on disk (last credential applied wins).
func (c *ServerTransferClass) registerTerminalSecretRecovery(t *model.ServerTransfer) {
	if t.HandshakeSecret == "" && t.RevertHandshakeSecret == "" {
		return
	}
	c.mu.Lock()
	c.terminalSecretRecovery[t.ServerID] = t
	c.mu.Unlock()
}

func (c *ServerTransferClass) applyConfigSendLock(serverID uint64) *sync.Mutex {
	lock, _ := c.applyConfigSendLocks.LoadOrStore(serverID, &sync.Mutex{})
	return lock.(*sync.Mutex)
}

// Initiate runs inside the given transaction and:
//   - creates the ServerTransfer row with Status=Pending
//   - flips Server.UserID to toUserID
//
// Caller is responsible for ensuring no concurrent transfer exists for
// serverID (HasPending check earlier in the same critical section) and for
// invoking Register + PushIfOnline after the transaction commits.
func (c *ServerTransferClass) Initiate(tx *gorm.DB, serverID, fromUserID, toUserID, initiatorID uint64) (*model.ServerTransfer, error) {
	// Generate both handshake secrets up-front. PushIfOnline embeds
	// HandshakeSecret in the agent ApplyConfig instead of the destination
	// user's global AgentSecret; the rollback path mirrors with
	// RevertHandshakeSecret. Per-transfer scope: a leak to a hijacked stream
	// gives the attacker only this one server's rotation token, never the
	// user's global secret. Generation must succeed — falling back to the
	// global secret here would silently reintroduce the cross-user leak.
	handshake, err := utils.GenerateRandomString(transferHandshakeSecretLength)
	if err != nil {
		return nil, fmt.Errorf("generate transfer handshake secret: %w", err)
	}
	revertHandshake, err := utils.GenerateRandomString(transferHandshakeSecretLength)
	if err != nil {
		return nil, fmt.Errorf("generate transfer revert handshake secret: %w", err)
	}
	t := &model.ServerTransfer{
		ServerID:              serverID,
		FromUserID:            fromUserID,
		ToUserID:              toUserID,
		InitiatorID:           initiatorID,
		Status:                model.ServerTransferStatusPending,
		HandshakeSecret:       handshake,
		RevertHandshakeSecret: revertHandshake,
	}
	// Acquire SQLite's writer reservation before reading the UUID. A deferred
	// read transaction can otherwise fail while upgrading its lock on concurrent
	// writers. This first insert is rolled back on every rejected transition.
	if err := tx.Create(t).Error; err != nil {
		return nil, err
	}
	identity, err := readPersistedServerIdentity(tx, serverID)
	if err != nil {
		return nil, err
	}
	binding, err := ServerShared.uuidBinding(serverID, identity.UUID)
	if err != nil {
		return nil, err
	}
	if binding.PendingRestart {
		return nil, ErrServerUUIDPending
	}
	if identity.UserID != fromUserID {
		return nil, fmt.Errorf("server %d: source ownership changed", serverID)
	}
	if err := checkTransferUser(tx, toUserID, "target"); err != nil {
		return nil, err
	}
	if err := checkTransferUser(tx, fromUserID, "source"); err != nil {
		return nil, err
	}
	// RowsAffected==1 is the only signal that a real server row was mutated:
	// if the row was deleted between the caller's pre-check and this UPDATE,
	// returning success would let Register publish a ghost pending entry and
	// auth.go would then keep accepting the previous owner's secret for a
	// server that doesn't exist. Surface the divergence so the surrounding
	// transaction rolls back the orphan ServerTransfer.
	res := tx.Model(&model.Server{}).Where("id = ?", serverID).Update("user_id", toUserID)
	if res.Error != nil {
		return nil, res.Error
	}
	if res.RowsAffected != 1 {
		return nil, fmt.Errorf("server %d: ownership update affected %d rows (want 1) — row likely deleted concurrently", serverID, res.RowsAffected)
	}
	return t, nil
}

// checkTransferUser 必须在取得 SQLite 写权后调用。DB 查询不持有 UserLock。
func checkTransferUser(tx *gorm.DB, uid uint64, role string) error {
	if uid == 0 { // 旧全局 Agent 没有对应的 users 行。
		return nil
	}
	var count int64
	if err := tx.Model(&model.User{}).Where("id = ?", uid).Count(&count).Error; err != nil {
		return err
	}
	if count != 1 || !IsUserActive(uid) {
		return fmt.Errorf("%s user %d not found", role, uid)
	}
	return nil
}

// Register makes a freshly-persisted Pending transfer visible to the auth
// tolerance path. Must be called only after the Initiate transaction has
// committed, otherwise authorizeAgentForUUID could observe a transfer that
// doesn't yet exist in the DB.
//
// Ordering invariant: the in-memory Server.UserID is updated BEFORE the
// pending entry is published. Inverting these two would leave a window
// where authorizeAgentForUUID still sees the old owner via ServerShared
// and admits the old AgentSecret on the happy "owner match" path —
// bypassing the bounded pending-tolerance contract.
func (c *ServerTransferClass) Register(t *model.ServerTransfer) {
	c.register(t)
}

func (c *ServerTransferClass) register(t *model.ServerTransfer) bool {
	// 生命周期锁先于 c.mu，且不能在两把锁内访问 DB。这样用户删除撤销
	// 后的晚发布不会反转节点归属，也不会复活已经清扫的 Pending。
	servers := ServerShared
	servers.lockLifecycleWrite()
	server, exists := servers.Get(t.ServerID)
	c.mu.Lock()
	if !exists || server == nil || !IsUserActive(t.ToUserID) {
		c.mu.Unlock()
		servers.unlockLifecycleWrite()
		return false
	}
	// 若删除的是来源用户，Pending 已结束，但数据库中的目标归属应保留。
	server.SetUserID(t.ToUserID)
	// 仅提交新转移不证明 Agent 已换密，仍须容许它持上一代节点凭据重连。
	if !IsUserActive(t.FromUserID) || (t.ID != 0 && c.initiating[t.ServerID] == t.ID) {
		c.mu.Unlock()
		servers.unlockLifecycleWrite()
		ServerTransferRevokeStreamsForServer(t.ServerID)
		return false
	}
	c.pending[t.ServerID] = t
	// Drop only the push queue entry: pushRevertIfOnline must not re-send
	// the prior rollback now that a new transfer is taking over the agent's
	// credential. The auth-side recovery for the prior transfer's secrets
	// stays alive in terminalSecretRecovery — the agent's 10s reload may
	// not have committed the rollback yet and we still need to admit either
	// the previous forward HandshakeSecret (last-completed Verified) or
	// the previous RevertHandshakeSecret (uncommitted rollback) until
	// MarkVerified on this fresh transfer supersedes both.
	delete(c.revertDeliveries, t.ServerID)
	// Do NOT delete verifiedHandshakes[t.ServerID] here. The agent's on-disk
	// credential is the previous HandshakeSecret (PushIfOnline never
	// delivers a user-global secret), and that secret must keep
	// authenticating for the entire rollover: Register precedes PushIfOnline,
	// the agent's reload timer adds another ~10s delay, and PushIfOnline is
	// best-effort against stream loss. MarkVerified replaces the entry with
	// the new HandshakeSecret once the agent has provably rotated;
	// Cancel/Fail/Timeout leave it in place so the agent stays online while
	// ownership rolls back.
	c.mu.Unlock()
	servers.unlockLifecycleWrite()

	// Ownership has rotated to ToUserID — tear down any IOStream the
	// previous owner had open against this server so it cannot survive
	// into the new tenancy.
	ServerTransferRevokeStreamsForServer(t.ServerID)

	c.broadcast(t)
	return true
}

// InitiateExclusive runs the full create-and-publish flow for a new
// ServerTransfer with mutual exclusion on serverID. The HasPending check,
// the DB transaction, and the Register call are serialized via a per-server
// claim so two concurrent callers (e.g. two operators submitting batch-move
// at the same instant) cannot both pass the guard and end up creating two
// Pending rows for the same server. Without this, the older HasPending +
// Initiate + Register sequence had a TOCTOU window — both callers would
// observe "no pending", both run their tx, both Register, with the second
// Register silently overwriting the first in the in-memory index while two
// rows remained Pending in the DB.
//
// Returns ErrServerAlreadyTransferring when a Pending row already exists or
// another caller currently holds the claim. The caller is responsible for
// PushIfOnline after a successful return.
func (c *ServerTransferClass) InitiateExclusive(serverID, fromUserID, toUserID, initiatorID uint64) (*model.ServerTransfer, error) {
	if s, ok := ServerShared.Get(serverID); ok && !agentSupportsTransfer(s) {
		return nil, ErrAgentTooOldForTransfer
	}
	c.mu.Lock()
	// 最后一道准入检查与 claim 同处临界区；已准入的事务不读取停机状态。
	if c.IsStopping() {
		c.mu.Unlock()
		return nil, ErrServerTransferStopping
	}
	if _, hasPending := c.pending[serverID]; hasPending {
		c.mu.Unlock()
		return nil, ErrServerAlreadyTransferring
	}
	if _, inFlight := c.initiating[serverID]; inFlight {
		c.mu.Unlock()
		return nil, ErrServerAlreadyTransferring
	}
	c.initiating[serverID] = 0
	c.mu.Unlock()

	defer func() {
		c.mu.Lock()
		delete(c.initiating, serverID)
		c.mu.Unlock()
	}()

	var created *model.ServerTransfer
	err := DB.Transaction(func(tx *gorm.DB) error {
		t, err := c.Initiate(tx, serverID, fromUserID, toUserID, initiatorID)
		if err != nil {
			return err
		}
		created = t
		return nil
	})
	if err != nil {
		return nil, err
	}

	if !c.register(created) {
		return nil, fmt.Errorf("server %d: owner or pending transfer was deleted", serverID)
	}
	return created, nil
}

// PushIfOnline best-effort sends an ApplyConfig task carrying the transfer's
// per-transfer HandshakeSecret to the affected agent. The destination user's
// global AgentSecret is intentionally NOT embedded: during Pending the agent
// stream is still authenticated by the OLD owner's secret (auth tolerance),
// and a malicious previous owner who hijacks the stream would otherwise
// recover a secret that grants access to every agent that destination user
// owns. HandshakeSecret is scoped to this single transfer and UUID; even if
// it leaks, the blast radius is one server. If the agent is offline
// (TaskStream nil), the push is skipped — OnAgentReconnect will retry when
// the agent returns. Errors are not surfaced; agent failure to apply is
// detected via the explicit TaskResult or the timeout sweeper.
//
// Stale-transfer guard: callers such as OnAgentReconnect look up the pending
// transfer and then call PushIfOnline, but a concurrent Cancel/MarkFailed/
// MarkTimeout can settle the row between those two steps. The agent treats
// later ApplyConfig tasks as supersedes (last arrival wins inside the 10s
// reload window), so a stale push that races past pushRevertIfOnline would
// commit the rejected secret and lock the agent out. Re-check under the actual
// RequestTask stream mutex, then record the admission before entering Send.
func (c *ServerTransferClass) PushIfOnline(t *model.ServerTransfer) {
	if !c.canPushPendingTransfer(t) {
		return
	}
	s, ok := ServerShared.Get(t.ServerID)
	if !ok || s == nil {
		return
	}
	stream := s.GetTaskStream()
	if stream == nil {
		return
	}

	if !agentSupportsTransfer(s) {
		if _, err := c.MarkFailed(t.ID, ErrAgentTooOldForTransfer.Error()); isServerTransferPersistenceFailure(err) {
			c.recordPersistenceFailure(fmt.Errorf("persist server transfer %d failure for too-old agent %d: %w", t.ID, t.ServerID, err))
		}
		return
	}

	if t.HandshakeSecret == "" {
		// Defence against a legacy Pending row loaded from a pre-fix DB
		// snapshot. Without a handshake secret we have nothing safe to send;
		// the operator must cancel and re-initiate the transfer.
		log.Printf("NEZHA>> ServerTransfer PushIfOnline: transfer %d has empty HandshakeSecret; refusing to fall back to user-global AgentSecret", t.ID)
		return
	}

	payload, err := json.Marshal(map[string]string{
		"client_secret": t.HandshakeSecret,
	})
	if err != nil {
		return
	}

	task := &pb.Task{
		Id:   t.ID,
		Type: model.TaskTypeServerTransferApply,
		Data: string(payload),
	}
	lock := c.applyConfigSendLock(t.ServerID)
	lock.Lock()
	defer lock.Unlock()
	_ = c.sendApplyConfigTask(s, stream, task, func() bool { return c.claimPushPendingTransfer(t) })
}

func (c *ServerTransferClass) canPushPendingTransfer(t *model.ServerTransfer) bool {
	current, ok := c.LookupPending(t.ServerID)
	return ok && current.ID == t.ID && IsUserActive(t.FromUserID) && IsUserActive(t.ToUserID)
}

// claimPushPendingTransfer runs with the actual stream send lock already held.
func (c *ServerTransferClass) claimPushPendingTransfer(t *model.ServerTransfer) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	current, ok := c.pending[t.ServerID]
	if !ok || current.ID != t.ID {
		return false
	}
	// 校验两方和记录准入共用一次叶子读锁：删除标记不能插在两者之间。
	UserLock.RLock()
	defer UserLock.RUnlock()
	_, sourceActive := activeUserInfoLocked(t.FromUserID)
	_, targetActive := activeUserInfoLocked(t.ToUserID)
	if (t.FromUserID != 0 && !sourceActive) || (t.ToUserID != 0 && !targetActive) {
		return false
	}
	if c.dispatchedPending == nil {
		c.dispatchedPending = make(map[uint64]struct{})
	}
	c.dispatchedPending[t.ID] = struct{}{}
	return true
}

// OnAgentReconnect is invoked by the gRPC RequestTask handler right after
// the new TaskStream is attached. If a Pending transfer exists for this
// server, push the ApplyConfig task — the agent reconnected with the old
// secret (the only secret it knows so far), so this is the moment to deliver
// the new one.
func (c *ServerTransferClass) OnAgentReconnect(serverID uint64) {
	t, ok := c.LookupPending(serverID)
	if ok {
		c.PushIfOnline(t)
		return
	}
	if t, ok := c.LookupRevertDelivery(serverID); ok {
		c.pushRevertIfOnline(t)
	}
}

// pushRevertIfOnline best-effort sends an ApplyConfig task carrying the
// transfer's per-transfer RevertHandshakeSecret, instructing the agent to
// either skip or overwrite the swap it was about to perform. The source
// user's global AgentSecret is intentionally NOT embedded: after a Verified
// rollover the stream is authenticated by the NEW owner, and revealing the
// previous owner's user-global secret would compromise every agent that
// user owns. Used by revertTransition (Cancel / MarkFailed / MarkTimeout)
// to keep the agent's view of the credential in sync with the dashboard's
// reverted Server.UserID.
//
// Without this counter-push, an operator who cancels within the agent's 10s
// reload window leaves a permanent split-brain: the agent commits the swap to
// the rejected new secret and immediately fails auth because the dashboard
// has already restored ownership to FromUserID. The agent's ApplyConfig
// supersede behaviour relies on this counter-push to actually be delivered
// during the 10s window — that's the entire reason supersede exists.
//
// Best-effort: agent offline is fine if it never received the original task.
// If it already switched secrets before the revert landed, the reverted
// transfer is kept as a reconnect-delivery until the old secret is restored.
func (c *ServerTransferClass) pushRevertIfOnline(t *model.ServerTransfer) {
	s, ok := ServerShared.Get(t.ServerID)
	if !ok || s == nil {
		return
	}
	stream := s.GetTaskStream()
	if stream == nil {
		return
	}

	if t.RevertHandshakeSecret == "" {
		log.Printf("NEZHA>> ServerTransfer pushRevertIfOnline: transfer %d has empty RevertHandshakeSecret; refusing to fall back to user-global AgentSecret", t.ID)
		return
	}

	payload, err := json.Marshal(map[string]string{
		"client_secret": t.RevertHandshakeSecret,
	})
	if err != nil {
		return
	}

	task := &pb.Task{
		Id:   t.ID,
		Type: model.TaskTypeServerTransferApply,
		Data: string(payload),
	}
	lock := c.applyConfigSendLock(t.ServerID)
	lock.Lock()
	defer lock.Unlock()
	// Re-check revertDelivery currency inside the send lock. Without this, a
	// concurrent Retry can install a new pending transfer (clearing
	// revertDeliveries[serverID]) and have PushIfOnline win the lock first to
	// deliver the new-owner secret; pushRevertIfOnline then acquires the lock
	// next and Sends the old-owner rollback, which the agent's last-arrival
	// supersede commits — silently rolling back the just-applied new secret
	// and leaving the fresh transfer Pending until the 24h timeout sweep.
	// Mirrors the in-lock LookupPending guard PushIfOnline uses at line ~338.
	if current, ok := c.LookupRevertDelivery(t.ServerID); !ok || current.ID != t.ID {
		return
	}
	// Send-success does NOT mean the agent has rotated yet: handleApplyConfigTask
	// schedules the credential swap on a 10s time.AfterFunc, so the agent only
	// reconnects under RevertHandshakeSecret well after Send returns. Clearing
	// the recovery record here would close LookupByRevertHandshakeSecret before
	// that reconnect arrives, falling through to the global-secret table that
	// doesn't know the per-transfer token — and the agent ends up permanently
	// locked out. Leave the record in place; it will be cleared on one of:
	//   (a) auth.go observing a successful reconnect under RevertHandshakeSecret
	//       (the agent has provably finished applying the rollback),
	//   (b) a Retry/Register installing a newer transfer for this server,
	//   (c) the natural defaultRevertDeliveryRecoveryWindow expiry sweep.
	_ = c.sendApplyConfigTask(s, stream, task, nil)
}

func (c *ServerTransferClass) sendApplyConfigTask(s *model.Server, stream pb.NezhaService_RequestTaskServer, task *pb.Task, allow func() bool) error {
	// Keep Send synchronous under the per-server lock. A goroutine+timeout cannot
	// cancel grpc.ServerStream.Send; returning early would let a stale new-secret
	// ApplyConfig complete after a cancel/fail revert and overwrite the rollback.
	//
	// Cron and other tasks share the same RequestTask mutex. A rejected
	// admission is not a send error and must not detach that stream.
	// Keep the captured stream identity for failure cleanup on reconnect.
	if _, err := s.SendTaskIf(task, allow); err != nil {
		log.Printf("NEZHA>> ServerTransfer ApplyConfig send failed: serverID=%d transferID=%d: %v", s.ID, task.Id, err)
		s.ClearTaskStreamIfCurrent(stream)
		return err
	}
	return nil
}

func compareUnconfirmedID(t *model.ServerTransfer, id uint64) int {
	return cmp.Compare(t.ID, id)
}

func (c *ServerTransferClass) unconfirmedByIDLocked(serverID, transferID uint64) *model.ServerTransfer {
	rows := c.unconfirmedDispatched[serverID]
	if i, ok := slices.BinarySearchFunc(rows, transferID, compareUnconfirmedID); ok {
		return rows[i]
	}
	return nil
}

func (c *ServerTransferClass) removeUnconfirmedLocked(serverID uint64, discard func(*model.ServerTransfer) bool) {
	rows := slices.DeleteFunc(c.unconfirmedDispatched[serverID], discard)
	if len(rows) == 0 {
		delete(c.unconfirmedDispatched, serverID)
	} else {
		c.unconfirmedDispatched[serverID] = rows
	}
}

// LookupUnconfirmedDispatched 查找删来源后仍可能送达的节点凭据，但不确认交付。
func (c *ServerTransferClass) LookupUnconfirmedDispatched(secret string) (*model.ServerTransfer, bool) {
	if secret == "" {
		return nil, false
	}
	c.mu.RLock()
	defer c.mu.RUnlock()
	cutoff := DB.NowFunc().Add(-defaultRevertDeliveryRecoveryWindow)
	for _, rows := range c.unconfirmedDispatched {
		for _, t := range rows {
			if !t.UpdatedAt.Before(cutoff) && subtle.ConstantTimeCompare([]byte(secret), []byte(t.HandshakeSecret)) == 1 {
				copy := *t
				return &copy, true
			}
		}
	}
	return nil, false
}

// ConfirmUnconfirmedDispatched 只由已核实节点 UUID 和握手凭据的 RPC 调用。
func (c *ServerTransferClass) ConfirmUnconfirmedDispatched(serverID, transferID uint64) (bool, *model.ServerTransfer, error) {
	c.mu.Lock()
	t := c.unconfirmedByIDLocked(serverID, transferID)
	if t == nil {
		c.mu.Unlock()
		return false, nil, nil
	}
	verified, err := c.confirmUnconfirmedDispatchedLocked(t)
	c.mu.Unlock()
	if verified != nil {
		c.broadcast(verified)
	}
	return verified != nil, verified, err
}

func isUnconfirmedDispatched(t *model.ServerTransfer) bool {
	return t.Status == model.ServerTransferStatusCancelled && t.AckedAt == nil && t.LastError == serverTransferSourceDeletedUnconfirmed
}

func unconfirmedTransferQuery(db *gorm.DB, serverID, transferID uint64) *gorm.DB {
	return db.Model(&model.ServerTransfer{}).Where("id = ? AND server_id = ? AND status = ? AND acked_at IS NULL AND last_error = ?",
		transferID, serverID, model.ServerTransferStatusCancelled, serverTransferSourceDeletedUnconfirmed)
}

func (c *ServerTransferClass) confirmUnconfirmedDispatchedLocked(t *model.ServerTransfer) (*model.ServerTransfer, error) {
	if t.HandshakeSecret == "" {
		c.removeUserTransferLocked(t.ServerID, t.ID)
		return nil, nil
	}
	now := DB.NowFunc()
	err := DB.Transaction(func(tx *gorm.DB) error {
		// 先 CAS 取得写权，再从同一事务读取实际归属。不拿节点生命周期锁或删用户锁。
		res := withoutNewerTransferAck(unconfirmedTransferQuery(tx, t.ServerID, t.ID), t.ServerID, t.ID).
			Where("updated_at >= ?", now.Add(-defaultRevertDeliveryRecoveryWindow)).
			Updates(map[string]any{"status": model.ServerTransferStatusVerified, "acked_at": now, "last_error": "", "updated_at": now})
		if res.Error != nil {
			return res.Error
		}
		if res.RowsAffected != 1 {
			return errUnconfirmedNotEligible
		}
		var server model.Server
		if err := tx.Select("user_id").First(&server, t.ServerID).Error; err != nil {
			if errors.Is(err, gorm.ErrRecordNotFound) {
				return errUnconfirmedNotEligible
			}
			return err
		}
		owner := server.GetUserID()
		if owner != 0 {
			var count int64
			if err := tx.Model(&model.User{}).Where("id = ?", owner).Count(&count).Error; err != nil {
				return err
			}
			if count != 1 {
				return errUnconfirmedNotEligible
			}
			UserLock.RLock()
			_, active := activeUserInfoLocked(owner)
			_, deleting := deletingUsers[owner]
			UserLock.RUnlock()
			if deleting {
				return errTransferUserDeleting
			}
			if !active {
				return errUnconfirmedNotEligible
			}
		}
		if owner == t.ToUserID {
			return nil
		}
		var links []model.ServerTransfer
		if err := retainedTransferLinks(tx).Where("server_id = ? AND id > ?", t.ServerID, t.ID).Find(&links).Error; err != nil {
			return err
		}
		var pending model.ServerTransfer
		if err := tx.Select("id", "from_user_id", "to_user_id").Where("server_id = ? AND id > ? AND status = ?",
			t.ServerID, t.ID, model.ServerTransferStatusPending).Last(&pending).Error; err != nil && !errors.Is(err, gorm.ErrRecordNotFound) {
			return err
		}
		if !transferOwnerReachesLive(t.ToUserID, t.ID, owner, links, &pending) {
			return errUnconfirmedNotEligible
		}
		return nil
	})
	if errors.Is(err, errTransferUserDeleting) {
		// 尚未提交的删除可能回滚，不能因此永久丢掉可恢复的凭据。
		return nil, nil
	}
	if errors.Is(err, errUnconfirmedNotEligible) {
		c.removeUserTransferLocked(t.ServerID, t.ID)
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	verified := *t
	verified.Status, verified.AckedAt, verified.LastError, verified.UpdatedAt = model.ServerTransferStatusVerified, &now, "", now
	c.removePendingTransferLocked(t.ServerID, t.ID)
	c.publishAcknowledgedCredentialLocked(t.ServerID, t.ID, t.HandshakeSecret)
	return &verified, nil
}

// RejectUnconfirmedDispatched 只接受当前节点流报告的同一转移 ID。
func (c *ServerTransferClass) RejectUnconfirmedDispatched(serverID, transferID uint64, _ string) error {
	attempt := func() (*model.ServerTransfer, error) {
		c.mu.Lock()
		defer c.mu.Unlock()
		t := c.unconfirmedByIDLocked(serverID, transferID)
		if t == nil {
			return nil, nil
		}
		return c.rejectUnconfirmedDispatchedLocked(t)
	}
	retained, err := attempt()
	if err != nil {
		// 第一次写入已结束并释放转移锁，才能等待删用户并重查同一条记录。
		userDeleteMu.Lock()
		retained, err = attempt()
		userDeleteMu.Unlock()
	}
	if retained != nil {
		c.broadcast(retained)
	}
	return err
}

// transferAwaitingRejectionForUserDeletion finds only the transfer that the
// failure refers to. An unconfirmed row also covers a standalone sweep that
// finished clearing its deletion mark without removing the source identity.
func (c *ServerTransferClass) transferAwaitingRejectionForUserDeletion(transferID uint64) *model.ServerTransfer {
	c.mu.RLock()
	defer c.mu.RUnlock()
	for _, t := range c.pending {
		if t.ID == transferID && !IsUserActive(t.FromUserID) {
			return t
		}
	}
	for sid := range c.unconfirmedDispatched {
		if t := c.unconfirmedByIDLocked(sid, transferID); t != nil {
			return t
		}
	}
	return nil
}

// rejectPendingDuringUserDeletion orders an explicit failure with deletion
// after its own SQLite transaction has ended, never while holding a DB lock.
func (c *ServerTransferClass) rejectPendingDuringUserDeletion(t *model.ServerTransfer, reason string) (*model.ServerTransfer, error) {
	userDeleteMu.Lock()
	if IsUserActive(t.FromUserID) {
		// 删库回滚或独立清扫未移除用户；释放删用户锁后最多重试一次，按实际行状态处理。
		userDeleteMu.Unlock()
		return c.revertTransitionAttempt(t.ID, model.ServerTransferStatusFailed, reason, false)
	}
	c.mu.Lock()
	retained, err := c.rejectUnconfirmedDispatchedLocked(t)
	c.mu.Unlock()
	userDeleteMu.Unlock()
	if retained != nil {
		c.broadcast(retained)
	}
	return retained, err
}

// persistUnconfirmedRejection 只结算对应转移，不触碰内存；调用方可复用已取得的写权。
func persistUnconfirmedRejection(db *gorm.DB, t *model.ServerTransfer, now time.Time) (*model.ServerTransfer, error) {
	res := unconfirmedTransferQuery(db, t.ServerID, t.ID).
		Updates(map[string]any{"last_error": serverTransferSourceDeletedRetained, "updated_at": now})
	if res.Error != nil || res.RowsAffected != 1 {
		return nil, res.Error
	}
	retained := *t
	retained.Status, retained.AckedAt, retained.LastError, retained.UpdatedAt = model.ServerTransferStatusCancelled, nil, serverTransferSourceDeletedRetained, now
	return &retained, nil
}

func (c *ServerTransferClass) rejectUnconfirmedDispatchedLocked(t *model.ServerTransfer) (*model.ServerTransfer, error) {
	retained, err := persistUnconfirmedRejection(DB, t, DB.NowFunc())
	if err == nil {
		c.removeUserTransferLocked(t.ServerID, t.ID)
	}
	return retained, err
}

// MarkVerified 确认实际带着节点专用凭据重连的 Agent。仅在本调用完成 CAS 时
// 返回 verified=true；普通终态或竞争失败返回 false，存储错误单独回传。
// c.mu 跨越 CAS 与内存发布，使已确认的转移不会继续容忍来源用户全局凭据。
// 如果删来源已提交但内存仍为 Pending，改走未确认凭据的精确 CAS。
func (c *ServerTransferClass) MarkVerified(serverID, transferID uint64) (verified bool, transfer *model.ServerTransfer, err error) {
	c.mu.Lock()

	t, ok := c.pending[serverID]
	if !ok || t.ID != transferID {
		c.mu.Unlock()
		return false, nil, nil
	}

	now := time.Now()
	res := DB.Model(&model.ServerTransfer{}).
		Where("id = ? AND status = ?", t.ID, model.ServerTransferStatusPending).
		Updates(map[string]any{
			"status":   model.ServerTransferStatusVerified,
			"acked_at": &now,
		})
	if res.Error != nil {
		c.mu.Unlock()
		return false, nil, res.Error
	}
	if res.RowsAffected == 0 {
		// 删来源事务可能已提交未确认状态、尚未发布内存槽。只有这次带来 H2
		// 的 RPC 才能通过精确 CAS 转正；普通取消的凭据仍不能通过验证。
		if _, dispatched := c.dispatchedPending[t.ID]; dispatched && !IsUserActive(t.FromUserID) {
			verified, err := c.confirmUnconfirmedDispatchedLocked(t)
			c.mu.Unlock()
			if verified != nil {
				c.broadcast(verified)
			}
			return verified != nil, verified, err
		}
		c.removePendingTransferLocked(t.ServerID, t.ID)
		c.mu.Unlock()
		return false, nil, nil
	}
	verifiedRow := *t
	verifiedRow.Status, verifiedRow.AckedAt = model.ServerTransferStatusVerified, &now

	c.removePendingTransferLocked(t.ServerID, t.ID)
	c.publishAcknowledgedCredentialLocked(t.ServerID, t.ID, t.HandshakeSecret)
	c.mu.Unlock()

	c.broadcast(&verifiedRow)
	return true, &verifiedRow, nil
}

// MarkFailed transitions a pending transfer to Failed with the supplied
// reason and reverts Server.UserID back to FromUserID. Used by the RPC
// handler when an agent reports an explicit failure via TaskResult.
func (c *ServerTransferClass) MarkFailed(transferID uint64, reason string) (*model.ServerTransfer, error) {
	return c.revertTransition(transferID, model.ServerTransferStatusFailed, reason)
}

// MarkTimeout transitions a pending transfer to Timeout and reverts
// Server.UserID. Invoked by the timeout sweeper.
func (c *ServerTransferClass) MarkTimeout(transferID uint64) (*model.ServerTransfer, error) {
	return c.revertTransition(transferID, model.ServerTransferStatusTimeout, "")
}

// Cancel transitions a pending transfer to Cancelled and reverts
// Server.UserID. Permission filtering happens at the HTTP layer; this method
// trusts the caller and only enforces "still Pending" via CAS.
func (c *ServerTransferClass) Cancel(transferID uint64) (*model.ServerTransfer, error) {
	return c.revertTransition(transferID, model.ServerTransferStatusCancelled, "")
}

// Retry creates a new Pending transfer with the same From/To as an existing
// terminal transfer. Used by the dashboard to re-issue after a timeout or
// failure without forcing the operator to retype the target user. Concurrent
// safety against another in-flight transfer is delegated to
// InitiateExclusive (same TOCTOU-free contract batch-move relies on).
//
// 必须校验 s.UserID == prev.FromUserID：操作员在 dashboard 上看到的是
// "prev.FromUserID → prev.ToUserID" 这条记录，如果在 retry 之前有别的并发
// transfer 把 server 划到了第三个用户，旧逻辑会用「当前 owner」当
// FromUserID，悄悄发出一条语义完全不同的 transfer（"new_owner → prev.To"）。
// 强制要求当前 owner 仍是 prev.FromUserID，否则报错让操作员重新发起。
// Retry creates a new Pending transfer with the same From/To as an existing
// terminal transfer. Used by the dashboard to re-issue after a timeout or
// failure without forcing the operator to retype the target user. Concurrent
// safety against another in-flight transfer is delegated to
// InitiateExclusive (same TOCTOU-free contract batch-move relies on).
//
// 不在这里对比 s.UserID == prev.FromUserID：
//   - 非 admin 调用方在 controller 层已经被强制为「current.UserID == caller」，
//     所以走到这里时 s.UserID 必然是 caller 自己，不存在静默漂移；
//   - admin 调用方是 last-resort 回收路径，UX 的契约就是「不管 server 现在归
//     谁，把它推给 prev.ToUserID」，被 TestRetryServerTransferAllowsAdmin 钉死。
//     再加一次 FromUserID 校验会把这条 admin 路径拒掉。
func (c *ServerTransferClass) Retry(prev *model.ServerTransfer, initiatorID uint64) (*model.ServerTransfer, error) {
	if !prev.Status.IsTerminal() {
		return nil, fmt.Errorf("cannot retry a non-terminal transfer (status=%d)", prev.Status)
	}
	var s model.Server
	if err := DB.First(&s, prev.ServerID).Error; err != nil {
		return nil, err
	}
	// This must happen before InitiateExclusive because that call flips ownership
	// in the DB; if the target user was deleted, we must fail before any mutation.
	if !IsUserActive(prev.ToUserID) {
		return nil, fmt.Errorf("target user %d not found", prev.ToUserID)
	}
	if s.UserID == prev.ToUserID {
		return nil, fmt.Errorf("server already belongs to the target user")
	}
	created, err := c.InitiateExclusive(prev.ServerID, s.UserID, prev.ToUserID, initiatorID)
	if err != nil {
		return nil, err
	}
	c.PushIfOnline(created)
	return created, nil
}

// revertTransition is the shared body of MarkFailed/MarkTimeout/Cancel:
// CAS the status, revert Server.UserID, drop from pending index, broadcast.
// Returns the transfer in its post-transition state, or nil if it was no
// longer Pending (silent no-op for idempotency).
//
// In-memory cleanup runs regardless of whether THIS call performed the
// transition. The CAS UPDATE can return RowsAffected=0 because a concurrent
// caller (MarkVerified on the auth path, another revert, the timeout sweep)
// already settled the row before our UPDATE. Self-heal by dropping the
// in-memory pending entry when the DB shows the row as non-Pending.
func (c *ServerTransferClass) revertTransition(transferID uint64, newStatus model.ServerTransferStatus, reason string) (*model.ServerTransfer, error) {
	return c.revertTransitionAttempt(transferID, newStatus, reason, true)
}

func (c *ServerTransferClass) revertTransitionAttempt(transferID uint64, newStatus model.ServerTransferStatus, reason string, canWaitForDeletion bool) (*model.ServerTransfer, error) {
	// 记住已观察到的删除：等待写权超时的同时，删库可能恰好回滚并清除标记。
	var awaitingDeletion *model.ServerTransfer
	if canWaitForDeletion && newStatus == model.ServerTransferStatusFailed {
		awaitingDeletion = c.transferAwaitingRejectionForUserDeletion(transferID)
	}
	var t model.ServerTransfer
	// transitionedByThisCall distinguishes "this call performed the CAS"
	// from "row was already terminal before we got here". Both early-return
	// branches MUST leave it false so the post-tx SetUserID(FromUserID)
	// step below is gated on a real Pending → newStatus transition. Without
	// this, OnUsersDeleted + a late Cancel would re-write Server.UserID
	// back to a possibly-deleted FromUserID (regression pinned by
	// TestOnUserDeleteCancelsPendingTransfersAwayFromDeletedUser).
	var transitionedByThisCall bool
	var rejectedUnconfirmed *model.ServerTransfer
	err := DB.Transaction(func(tx *gorm.DB) error {
		now := tx.NowFunc()
		updates := map[string]any{
			"status":     newStatus,
			"updated_at": now,
		}
		if reason != "" {
			updates["last_error"] = reason
		}
		// 第一条 SQL 直接申请写权，不在另一连接持写锁时先取得读快照再升级。
		res := tx.Model(&model.ServerTransfer{}).
			Where("id = ? AND status = ?", transferID, model.ServerTransferStatusPending).
			Updates(updates)
		if res.Error != nil {
			return res.Error
		}
		if err := tx.First(&t, transferID).Error; err != nil {
			return err
		}
		if res.RowsAffected == 0 {
			if newStatus == model.ServerTransferStatusFailed && isUnconfirmedDispatched(&t) {
				// 复用 Pending CAS 已取得的 SQLite 写权，不给下一笔删除插入抢锁窗口。
				var err error
				rejectedUnconfirmed, err = persistUnconfirmedRejection(tx, &t, now)
				return err
			}
			return nil
		}
		if IsUserDeleting(t.FromUserID) || IsUserDeleting(t.ToUserID) {
			// 删用户已经打标，由其事务决定去留；回滚本次 CAS，不覆盖归属或凭据。
			return errTransferUserDeleting
		}
		// As in Initiate: require RowsAffected==1 so a vanished server row
		// aborts the revert instead of silently flipping in-memory state to
		// FromUserID for a row that no longer exists.
		revertRes := tx.Model(&model.Server{}).
			Where("id = ?", t.ServerID).
			Update("user_id", t.FromUserID)
		if revertRes.Error != nil {
			return revertRes.Error
		}
		if revertRes.RowsAffected == 0 {
			return fmt.Errorf("server %d: revert ownership update affected 0 rows (want 1): %w", t.ServerID, errTransferServerMissing)
		}
		if revertRes.RowsAffected != 1 {
			return fmt.Errorf("server %d: revert ownership update affected %d rows (want 1)", t.ServerID, revertRes.RowsAffected)
		}
		transitionedByThisCall = true
		return nil
	})
	if errors.Is(err, errTransferUserDeleting) {
		if newStatus != model.ServerTransferStatusFailed {
			return nil, nil
		}
		if canWaitForDeletion {
			return c.rejectPendingDuringUserDeletion(&t, reason)
		}
	}
	if err != nil {
		if canWaitForDeletion && newStatus == model.ServerTransferStatusFailed {
			if awaitingDeletion == nil {
				awaitingDeletion = c.transferAwaitingRejectionForUserDeletion(transferID)
			}
			if awaitingDeletion != nil {
				return c.rejectPendingDuringUserDeletion(awaitingDeletion, reason)
			}
		}
		return nil, err
	}
	if rejectedUnconfirmed != nil {
		c.mu.Lock()
		c.removeUserTransferLocked(rejectedUnconfirmed.ServerID, rejectedUnconfirmed.ID)
		c.mu.Unlock()
		c.broadcast(rejectedUnconfirmed)
		return rejectedUnconfirmed, nil
	}

	// Ordering invariant: when this call actually performed the revert
	// (newStatus reached), the in-memory Server.UserID must be reverted
	// to FromUserID BEFORE any other state becomes observable, so auth
	// no longer admits the destination user's global AgentSecret via
	// ServerShared.GetUserID() == userId on the happy "owner match" path.
	if transitionedByThisCall {
		ServerShared.setUserID(t.ServerID, t.FromUserID)
	}

	// Self-heal: any non-Pending DB status invalidates the in-memory entry —
	// but only if that entry is THIS transfer. Without the id check a stale
	// terminal id (e.g. Cancel against a transfer that already failed and
	// has been superseded via Retry by a new Pending row for the same server)
	// would silently wipe the new entry's auth-tolerance window and re-open
	// `HasPending` so a duplicate Initiate could land. cancelServerTransfer
	// does not gate on `t.Status == Pending`, so the stale-id path is
	// reachable from operator UI and replayed API calls; the id match is the
	// only thing keeping the in-memory pending index honest here. The DB row
	// we read (t) is never the live entry's row in that case, so converging
	// the cache to t.Status would be the wrong direction anyway.
	if t.Status != model.ServerTransferStatusPending {
		c.mu.Lock()
		if newStatus != model.ServerTransferStatusFailed && isUnconfirmedDispatched(&t) {
			// 管理取消/超时不是 Agent 拒绝，不关闭已提交的待确认凭据。
			c.publishUnconfirmedDispatchedLocked(t)
		} else {
			c.removePendingTransferLocked(t.ServerID, t.ID)
		}
		c.mu.Unlock()
	}

	// Gate ALL post-tx side effects on transitionedByThisCall, not on
	// `t.Status == newStatus`. A stale terminal-id Cancel against a row
	// that is already Cancelled has t.Status == newStatus too, so the
	// older `!= newStatus` gate let the fall-through re-register the OLD
	// transfer's revertDelivery / terminalSecretRecovery and re-push its
	// RevertHandshakeSecret. After a Retry installed a NEW Pending
	// transfer and delivered its forward HandshakeSecret, the stale
	// rollback supersedes the new credential inside the agent's 10s
	// reload window and strands the new transfer until the 24h timeout
	// sweep. Only the call that actually performed Pending -> newStatus
	// is allowed to drive rollback delivery, recovery registration, stream
	// revocation, broadcast, and push.
	if !transitionedByThisCall {
		return nil, nil
	}
	c.registerRevertDelivery(&t)
	c.registerTerminalSecretRecovery(&t)

	// Ownership rotated back to FromUserID — close any IOStream the
	// destination user opened while they briefly held the server, so the
	// rolled-back FromUserID is not exposed to live sessions from the
	// would-be ToUserID.
	ServerTransferRevokeStreamsForServer(t.ServerID)

	c.broadcast(&t)
	c.pushRevertIfOnline(&t)
	return &t, nil
}

// OnServersDeleted finalizes any in-flight transfers for servers that have
// just been deleted. Without this hook, revertTransition cannot complete
// (its UPDATE on the gone server row fails the RowsAffected==1 invariant
// and aborts), so a Pending row would stay Pending forever, HasPending
// would keep returning true for the doomed server id, and the timeout
// sweeper would log errors every 30s without making progress.
//
// We must NOT touch model.Server here — it is already gone. We CAS each
// Pending row that the listing returned and only invalidate in-memory map
// slots whose (serverID, transferID) match a row we authoritatively
// terminated, so a concurrent Retry that landed a brand-new pending
// transfer in the same slot is not collateral damage.
func (c *ServerTransferClass) OnServersDeleted(serverIDs []uint64) {
	if len(serverIDs) == 0 {
		return
	}

	const reason = "server deleted"
	terminated := make([]model.ServerTransfer, 0, len(serverIDs))
	for _, sid := range serverIDs {
		var pending []model.ServerTransfer
		if err := DB.Where("server_id = ? AND status = ?", sid, model.ServerTransferStatusPending).Find(&pending).Error; err != nil {
			log.Printf("NEZHA>> ServerTransfer OnServersDeleted: list pending for server %d: %v", sid, err)
			continue
		}
		now := time.Now()
		for i := range pending {
			t := pending[i]
			res := DB.Model(&model.ServerTransfer{}).
				Where("id = ? AND status = ?", t.ID, model.ServerTransferStatusPending).
				Updates(map[string]any{
					"status":     model.ServerTransferStatusCancelled,
					"updated_at": now,
					"last_error": reason,
				})
			if res.Error != nil {
				log.Printf("NEZHA>> ServerTransfer OnServersDeleted: cancel transfer %d: %v", t.ID, res.Error)
				continue
			}
			if res.RowsAffected == 0 {
				continue
			}
			t.Status = model.ServerTransferStatusCancelled
			t.LastError = reason
			t.UpdatedAt = now
			terminated = append(terminated, t)
		}
	}

	c.mu.Lock()
	for i := range terminated {
		t := &terminated[i]
		c.removePendingTransferLocked(t.ServerID, t.ID)
		if existing, ok := c.revertDeliveries[t.ServerID]; ok && existing.ID == t.ID {
			delete(c.revertDeliveries, t.ServerID)
		}
	}
	// terminalSecretRecovery is keyed by serverID and can outlive an
	// id-matched Cancel/Fail/Timeout that ran before this point — the
	// server itself is gone, so drop unconditionally to prevent a recycled
	// id from inheriting a stale per-transfer credential.
	for _, sid := range serverIDs {
		delete(c.terminalSecretRecovery, sid)
		delete(c.unconfirmedDispatched, sid)
		delete(c.verifiedHandshakes, sid)
	}
	c.mu.Unlock()

	for _, sid := range serverIDs {
		ServerTransferRevokeStreamsForServer(sid)
	}

	for i := range terminated {
		c.broadcast(&terminated[i])
	}
}

// dispatchedTransfersForUserDeletion snapshots admissions after all deletion
// marks are set, but before SQLite's writer lock is held. No new send involving
// those users can be admitted. Terminal DB statuses still win over this set.
func (c *ServerTransferClass) dispatchedTransfersForUserDeletion(userIDs []uint64) map[uint64]struct{} {
	c.mu.RLock()
	defer c.mu.RUnlock()
	var eligible map[uint64]struct{}
	for _, t := range c.pending {
		if _, dispatched := c.dispatchedPending[t.ID]; !dispatched || t.HandshakeSecret == "" ||
			!slices.Contains(userIDs, t.FromUserID) || slices.Contains(userIDs, t.ToUserID) ||
			!IsUserActive(t.ToUserID) {
			continue
		}
		if eligible == nil {
			eligible = make(map[uint64]struct{})
		}
		eligible[t.ID] = struct{}{}
	}
	return eligible
}

const transferUserDeletedReason = "user deleted"

func transferHasSurvivingTarget(t model.ServerTransfer, deleting []uint64) bool {
	return slices.Contains(deleting, t.FromUserID) && !slices.Contains(deleting, t.ToUserID) && IsUserActive(t.ToUserID)
}

// OnUsersDeleted independently settles transfers for the specified users;
// the caller owns deletion of the user, server, and other resource rows.
func (c *ServerTransferClass) OnUsersDeleted(userIDs []uint64) {
	if len(userIDs) == 0 {
		return
	}
	userDeleteMu.Lock()
	defer userDeleteMu.Unlock()
	markUsersDeleting(userIDs)
	defer clearUsersDeleting(userIDs)
	dispatched := c.dispatchedTransfersForUserDeletion(userIDs)
	var settlements userTransferSettlements
	err := DB.Transaction(func(tx *gorm.DB) error {
		// 先用主键写语句取得 SQLite 写权。自动生成的 ID 不会匹配，不改动历史行。
		if err := tx.Exec("UPDATE server_transfers SET updated_at = updated_at WHERE id = -1").Error; err != nil {
			return err
		}
		var err error
		settlements, err = settleTransfersForUserDeletion(tx, userIDs, userIDs, nil, dispatched)
		return err
	})
	if err != nil {
		log.Printf("NEZHA>> ServerTransfer OnUsersDeleted: settle transfers: %v", err)
		return
	}
	c.publishUserTransferSettlements(settlements)
	c.clearStaleUserTransfers(userIDs)
}

// sweepUserTransfers keeps all surviving outbound rows for the user deletion
// transaction, including transfers whose new credentials have never been sent.
func (c *ServerTransferClass) sweepUserTransfers(userIDs []uint64) {
	if len(userIDs) == 0 {
		return
	}
	var pending, cancelled []model.ServerTransfer
	if err := DB.Where("status = ? AND (from_user_id IN ? OR to_user_id IN ?)",
		model.ServerTransferStatusPending, userIDs, userIDs).Find(&pending).Error; err != nil {
		log.Printf("NEZHA>> ServerTransfer OnUsersDeleted: list pending for users %v: %v", userIDs, err)
	} else {
		now := time.Now()
		for _, t := range pending {
			if transferHasSurvivingTarget(t, userIDs) {
				continue
			}
			res := DB.Model(&model.ServerTransfer{}).
				Where("id = ? AND status = ?", t.ID, model.ServerTransferStatusPending).
				Updates(map[string]any{
					"status":     model.ServerTransferStatusCancelled,
					"updated_at": now,
					"last_error": transferUserDeletedReason,
				})
			if res.Error != nil {
				log.Printf("NEZHA>> ServerTransfer OnUsersDeleted: cancel transfer %d: %v", t.ID, res.Error)
				continue
			}
			if res.RowsAffected == 0 {
				continue
			}
			t.Status, t.UpdatedAt, t.LastError = model.ServerTransferStatusCancelled, now, transferUserDeletedReason
			cancelled = append(cancelled, t)
		}
	}

	c.forgetDeletedUserTransfers(cancelled)
	for i := range cancelled {
		c.broadcast(&cancelled[i])
	}
}

func (c *ServerTransferClass) clearStaleUserTransfers(userIDs []uint64) {
	c.mu.Lock()
	defer c.mu.Unlock()
	// 只清已撤销身份关联的残余 Pending，不动存活节点的凭据槽。
	for sid, t := range c.pending {
		for _, uid := range userIDs {
			if (t.FromUserID == uid || t.ToUserID == uid) && !hasUserIdentity(uid) {
				c.removeUserTransferLocked(sid, t.ID)
				break
			}
		}
	}
}

// clearDeletedUserTransferLocked also tombstones an exact ID whose publisher
// has not released its InitiateExclusive claim yet.
func (c *ServerTransferClass) clearDeletedUserTransferLocked(t model.ServerTransfer) {
	if _, inFlight := c.initiating[t.ServerID]; inFlight {
		c.initiating[t.ServerID] = t.ID
	}
	c.removeUserTransferLocked(t.ServerID, t.ID)
}

// publishUnconfirmedDispatchedLocked moves only the matching Pending. A
// reconnect or failure racing post-commit publication may have consumed it.
func (c *ServerTransferClass) publishUnconfirmedDispatchedLocked(t model.ServerTransfer) bool {
	current, ok := c.pending[t.ServerID]
	if !ok || current.ID != t.ID {
		return false
	}
	c.clearDeletedUserTransferLocked(t)
	rows := c.unconfirmedDispatched[t.ServerID]
	if i, found := slices.BinarySearchFunc(rows, t.ID, compareUnconfirmedID); !found {
		c.unconfirmedDispatched[t.ServerID] = slices.Insert(rows, i, &t)
	}
	return true
}

func (c *ServerTransferClass) publishUserTransferSettlements(settlements userTransferSettlements) {
	c.publishUnconfirmedDispatched(settlements.unconfirmed)
	c.forgetDeletedUserTransfers(settlements.retained)
	c.forgetDeletedUserTransfers(settlements.removed)
	for i := range settlements.retained {
		c.broadcast(&settlements.retained[i])
	}
}

func (c *ServerTransferClass) publishUnconfirmedDispatched(rows []model.ServerTransfer) {
	var published []model.ServerTransfer
	c.mu.Lock()
	for _, t := range rows {
		if c.publishUnconfirmedDispatchedLocked(t) {
			published = append(published, t)
		}
	}
	c.mu.Unlock()
	for i := range published {
		c.broadcast(&published[i])
	}
}

// forgetDeletedUserTransfers 由删用户事务提交后调用：记录精确 ID，
// 已被删除但还没发布的事务不会把 Pending 重新放进缓存。
func (c *ServerTransferClass) forgetDeletedUserTransfers(rows []model.ServerTransfer) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, t := range rows {
		c.clearDeletedUserTransferLocked(t)
	}
}

func (c *ServerTransferClass) removePendingTransferLocked(serverID, transferID uint64) {
	delete(c.dispatchedPending, transferID)
	if t, ok := c.pending[serverID]; ok && t.ID == transferID {
		delete(c.pending, serverID)
	}
}

func (c *ServerTransferClass) removeUserTransferLocked(serverID, transferID uint64) {
	c.removePendingTransferLocked(serverID, transferID)
	c.removeUnconfirmedLocked(serverID, func(t *model.ServerTransfer) bool { return t.ID == transferID })
	if t, ok := c.revertDeliveries[serverID]; ok && t.ID == transferID {
		delete(c.revertDeliveries, serverID)
	}
	if t, ok := c.terminalSecretRecovery[serverID]; ok && t.ID == transferID {
		delete(c.terminalSecretRecovery, serverID)
	}
}

// timeoutSweepLoop 在收到 tick 时清扫超过 c.timeout 的待转移记录。
func (c *ServerTransferClass) timeoutSweepLoop(interval time.Duration) {
	defer close(c.sweepDone)
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-c.stopCh:
			return
		case <-ticker.C:
			// tick 与停止信号同时就绪时，不开启新的一轮。
			if c.IsStopping() {
				return
			}
			c.sweepTimeouts()
		}
	}
}

func (c *ServerTransferClass) sweepTimeouts() {
	deadline := time.Now().Add(-c.timeout)
	cutoff := DB.NowFunc().Add(-defaultRevertDeliveryRecoveryWindow)
	c.mu.Lock()
	for sid := range c.unconfirmedDispatched {
		c.removeUnconfirmedLocked(sid, func(t *model.ServerTransfer) bool { return t.UpdatedAt.Before(cutoff) })
	}
	candidates := make([]uint64, 0, len(c.pending))
	for _, t := range c.pending {
		if t.CreatedAt.Before(deadline) {
			candidates = append(candidates, t.ID)
		}
	}
	c.mu.Unlock()

	// Fan out per-candidate: MarkTimeout's pushRevertIfOnline does a
	// synchronous grpc.ServerStream.Send under the per-server
	// applyConfigSendLock. A single wedged agent would otherwise stall every
	// later candidate in this tick — and because the ticker drops on a busy
	// channel, every subsequent tick too — freezing timeout detection across
	// all tenants. Per-server send ordering is preserved by
	// applyConfigSendLocks; cross-server parallelism is safe. We Wait so the
	// sweep is a synchronous unit, which keeps tests deterministic.
	var wg sync.WaitGroup
	for _, id := range candidates {
		wg.Go(func() {
			if _, err := c.MarkTimeout(id); isServerTransferPersistenceFailure(err) {
				c.recordPersistenceFailure(fmt.Errorf("persist server transfer %d timeout: %w", id, err))
			}
		})
	}
	wg.Wait()
}

// Subscribe registers a channel that will receive every transfer transition
// event from this point forward. The caller MUST Unsubscribe when done or
// the broker will block forever if the channel is unbuffered or full.
func (c *ServerTransferClass) Subscribe() (uint64, <-chan *model.ServerTransfer) {
	c.subMu.Lock()
	defer c.subMu.Unlock()

	id := atomic.AddUint64(&c.nextSubID, 1)
	ch := make(chan *model.ServerTransfer, 16)
	c.subs[id] = ch
	return id, ch
}

func (c *ServerTransferClass) Unsubscribe(id uint64) {
	c.subMu.Lock()
	ch, ok := c.subs[id]
	delete(c.subs, id)
	c.subMu.Unlock()
	if ok {
		close(ch)
	}
}

// broadcast fans the given event out to all subscribers without blocking.
// A subscriber whose buffer is full silently drops the event — the WS layer
// is expected to re-sync via REST when the user revisits a stale view.
func (c *ServerTransferClass) broadcast(t *model.ServerTransfer) {
	snapshot := *t

	c.subMu.Lock()
	defer c.subMu.Unlock()
	for _, ch := range c.subs {
		select {
		case ch <- &snapshot:
		default:
		}
	}
}
