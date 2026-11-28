package singleton

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"gorm.io/gorm"

	"github.com/nezhahq/nezha/model"
	pb "github.com/nezhahq/nezha/proto"
)

func TestOnUserDeleteDoesNotDeadlockWithServiceReportOrAlert(t *testing.T) {
	// 锁环一旦复发，不能在同一进程中恢复全局锁，因此用有超时的子进程隔离。
	const modeEnv = "NEZHA_TEST_USER_DELETE_LOCK"
	if mode := os.Getenv(modeEnv); mode != "" {
		testOnUserDeleteLockOrder(t, mode)
		return
	}
	for _, mode := range []string{"service report", "alert evaluation"} {
		t.Run(mode, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 8*time.Second)
			defer cancel()
			child := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestOnUserDeleteDoesNotDeadlockWithServiceReportOrAlert$", "-test.v")
			child.Env = append(os.Environ(), modeEnv+"="+mode)
			out, err := child.CombinedOutput()
			require.NoError(t, ctx.Err(), "user deletion and %s deadlocked:\n%s", mode, out)
			require.NoError(t, err, "%s", out)
		})
	}
}

func TestOnUserDeleteRejectsTransferAfterMarkingTarget(t *testing.T) {
	transfers, cleanup := setupOnUserDeleteFixture(t)
	defer cleanup()
	const target uint64 = 200
	seedTransferUser(t, 100)
	seedTransferUser(t, target)
	seedServerForTransfer(t, 1, 100)
	seedServerForTransfer(t, 2, target)

	marked, release, returned := make(chan struct{}), make(chan struct{}), make(chan struct{})
	unblock := sync.OnceFunc(func() { close(release) })
	// OnUsersDeleted 的首次查询位于标记之后、删库事务之前。After 回调
	// 已释放 SQLite 的读取语句，使并发转移能独立尝试占用写锁。
	pause := sync.OnceFunc(func() { close(marked); <-release })
	require.NoError(t, DB.Callback().Query().After("gorm:after_query").Register("test:pause_user_cleanup", func(tx *gorm.DB) {
		if _, ok := tx.Statement.Dest.(*[]model.ServerTransfer); ok {
			pause()
		}
	}))
	var deleteErr error
	go func() {
		defer close(returned)
		deleteErr = OnUserDelete([]uint64{target}, fmt.Errorf)
	}()
	defer func() { unblock(); <-returned }()
	awaitCronLifecycleSignal(t, marked, "user deletion did not reach the pre-transaction barrier")
	require.True(t, IsUserDeleting(target))
	require.False(t, IsUserActive(target))
	_, visible := lookupServerOwner(target)
	require.False(t, visible)
	created, err := transfers.InitiateExclusive(1, 100, target, 1)
	require.ErrorContains(t, err, "target user 200 not found")
	require.Nil(t, created)
	created, err = transfers.InitiateExclusive(2, target, 100, 1)
	require.ErrorContains(t, err, "source user 200 not found")
	require.Nil(t, created)
	var pending int64
	require.NoError(t, DB.Model(&model.ServerTransfer{}).Count(&pending).Error)
	require.Zero(t, pending, "rejected transfer must roll back its write reservation")
	unblock()
	awaitCronLifecycleSignal(t, returned, "user deletion did not finish after releasing the barrier")
	require.NoError(t, deleteErr)
	require.False(t, IsUserDeleting(target))
	require.False(t, IsUserActive(target))
	require.False(t, transfers.HasPending(1))
	var kept model.Server
	require.NoError(t, DB.First(&kept, 1).Error)
	require.EqualValues(t, 100, kept.GetUserID())
}

func TestOnUserDeleteFindsCommittedOwnershipAndDatabaseOnlyResources(t *testing.T) {
	transfers, cleanup := setupOnUserDeleteFixture(t)
	defer cleanup()
	seedTransferUser(t, 100)
	seedTransferUser(t, 200)
	seedServerForTransfer(t, 1, 100)
	seedServerForTransfer(t, 2, 200)

	// Both ownership transfers committed immediately before deletion; neither
	// has been published in memory. Keep the outgoing node, remove the incoming
	// node and the just-registered DB-only node, regardless of their cache state.
	var incoming, outgoing *model.ServerTransfer
	require.NoError(t, DB.Transaction(func(tx *gorm.DB) error {
		var err error
		incoming, err = transfers.Initiate(tx, 1, 100, 200, 1)
		if err != nil {
			return err
		}
		outgoing, err = transfers.Initiate(tx, 2, 200, 100, 1)
		return err
	}))
	registered := &model.Server{Common: model.Common{ID: 3, UserID: 200}, Name: "db-only", UUID: "db-only-user-delete"}
	require.NoError(t, DB.Create(registered).Error)
	require.NoError(t, DB.Create(&model.Cron{
		Common: model.Common{ID: 7, UserID: 200}, Name: "db-only", TaskType: model.CronTypeTriggerTask,
	}).Error)
	require.NoError(t, DB.Create(&model.ServerGroupServer{ServerId: registered.ID, ServerGroupId: 1}).Error)
	require.NoError(t, DB.Create(&model.Transfer{ServerID: registered.ID, In: 12}).Error)

	require.NoError(t, OnUserDelete([]uint64{200}, fmt.Errorf))
	transfers.Register(incoming) // 已删除的节点不能重新发布 Pending。
	require.False(t, ServerShared.PublishAgentRegistration(registered), "late registration publication must not revive a deleted row")
	for _, id := range []uint64{1, 3} {
		require.ErrorIs(t, DB.First(&model.Server{}, id).Error, gorm.ErrRecordNotFound)
		_, exists := ServerShared.Get(id)
		require.False(t, exists)
		require.False(t, transfers.HasPending(id))
	}
	for _, entry := range []any{&model.ServerGroupServer{}, &model.Transfer{}} {
		var count int64
		require.NoError(t, DB.Model(entry).Where("server_id = ?", registered.ID).Count(&count).Error)
		require.Zero(t, count)
	}
	require.ErrorIs(t, DB.First(&model.Cron{}, 7).Error, gorm.ErrRecordNotFound)
	var row model.Server
	require.NoError(t, DB.First(&row, 2).Error)
	require.EqualValues(t, 100, row.GetUserID())
	var pending int64
	require.NoError(t, DB.Model(&model.ServerTransfer{}).Where("id IN ? AND status = ?", []uint64{incoming.ID, outgoing.ID}, model.ServerTransferStatusPending).Count(&pending).Error)
	require.Zero(t, pending)
}

func TestOnUserDeleteDoesNotRepublishCancelledTransferToSurvivor(t *testing.T) {
	transfers, cleanup := setupOnUserDeleteFixture(t)
	defer cleanup()
	seedTransferUser(t, 100)
	seedTransferUser(t, 200)
	seedServerForTransfer(t, 1, 200)

	// 首轮清扫必须跳过存活目标；主事务保留归属衔接但关闭 Pending。
	// 生命周期锁把 InitiateExclusive 卡在提交后、发布前，不拦 SQLite 写权。
	require.NoError(t, DB.Exec(`CREATE TRIGGER reject_early_transfer_cleanup BEFORE UPDATE ON server_transfers
		WHEN NEW.last_error = 'user deleted' BEGIN SELECT RAISE(ABORT, 'fixture initial cleanup failed'); END`).Error)
	written := make(chan struct{})
	require.NoError(t, DB.Callback().Update().After("gorm:update").Register("test:transfer_moved_before_user_delete", func(tx *gorm.DB) {
		if tx.Statement.Table == "servers" && tx.RowsAffected == 1 {
			close(written)
		}
	}))
	servers := ServerShared
	servers.lockLifecycleRead()
	unblock := sync.OnceFunc(servers.unlockLifecycleRead)
	returned := make(chan struct{})
	var createErr error
	go func() {
		defer close(returned)
		_, createErr = transfers.InitiateExclusive(1, 200, 100, 1)
	}()
	defer func() { unblock(); <-returned }()
	awaitCronLifecycleSignal(t, written, "transfer never wrote the new owner")
	var persisted model.Server
	require.NoError(t, DB.First(&persisted, 1).Error) // 唯一连接保证已提交。
	require.EqualValues(t, 100, persisted.GetUserID())
	require.False(t, transfers.HasPending(1), "the transfer has not reached cache publication")

	require.NoError(t, OnUserDelete([]uint64{200}, fmt.Errorf))
	var retained model.ServerTransfer
	require.NoError(t, DB.Where("server_id = ?", 1).First(&retained).Error)
	require.Equal(t, model.ServerTransferStatusCancelled, retained.Status)
	require.Equal(t, serverTransferSourceDeletedRetained, retained.LastError)
	require.Nil(t, retained.AckedAt)
	unblock()
	awaitCronLifecycleSignal(t, returned, "the interrupted transfer did not return")
	require.ErrorContains(t, createErr, "pending transfer was deleted")
	require.False(t, transfers.HasPending(1))
	cached, ok := servers.Get(1)
	require.True(t, ok, "a server already transferred to a live user must remain")
	require.EqualValues(t, 100, cached.GetUserID())
}

type userDeleteTaskStreamBarrier struct {
	*fakeTaskStream
	blockedType uint64
	entered     chan struct{}
	release     <-chan struct{}
	once        sync.Once
}

func (s *userDeleteTaskStreamBarrier) Send(task *pb.Task) error {
	if task.Type == s.blockedType {
		s.once.Do(func() {
			close(s.entered)
			<-s.release
		})
	}
	return s.fakeTaskStream.Send(task)
}

func TestOnUserDeleteBlocksQueuedPushWaitingOnTaskStreamLock(t *testing.T) {
	transfers, cleanup := setupOnUserDeleteFixture(t)
	defer cleanup()
	const serverID, previousOwner, source, target = uint64(1), uint64(100), uint64(200), uint64(300)
	seedServerForTransfer(t, serverID, previousOwner)
	previous := initiateAndRegister(t, transfers, serverID, previousOwner, source, previousOwner)
	verified, _, err := transfers.MarkVerified(serverID, previous.ID)
	require.NoError(t, err)
	require.True(t, verified)
	transfer := initiateAndRegister(t, transfers, serverID, source, target, source)
	server, ok := ServerShared.Get(serverID)
	require.True(t, ok)
	release := make(chan struct{})
	stream := &userDeleteTaskStreamBarrier{
		fakeTaskStream: newFakeTaskStream(), blockedType: model.TaskTypeKeepalive,
		entered: make(chan struct{}), release: release,
	}
	server.SetTaskStream(stream)
	var workers sync.WaitGroup
	unblock := sync.OnceFunc(func() { close(release) })
	defer func() { unblock(); workers.Wait() }()

	keepaliveDone := make(chan error, 1)
	workers.Go(func() { keepaliveDone <- server.SendTask(&pb.Task{Type: model.TaskTypeKeepalive}) })
	awaitCronLifecycleSignal(t, stream.entered, "keepalive did not acquire the stream send lock")
	pushDone := make(chan struct{})
	workers.Go(func() { transfers.PushIfOnline(transfer); close(pushDone) })

	// 要观察的是同一 goroutine 已进入 model 的流锁等待，不是仅启动了 goroutine。
	stacks := make([]byte, 64<<10)
	require.Eventually(t, func() bool {
		for {
			n := runtime.Stack(stacks, true)
			if n < len(stacks) {
				for block := range strings.SplitSeq(string(stacks[:n]), "\n\n") {
					if strings.Contains(block, "[sync.Mutex.Lock]") &&
						strings.Contains(block, "singleton.(*ServerTransferClass).PushIfOnline(") &&
						strings.Contains(block, "model.(*Server).SendTask") {
						return true
					}
				}
				return false
			}
			stacks = make([]byte, 2*len(stacks))
		}
	}, lifecycleTestTimeout, time.Millisecond, "PushIfOnline did not enter the stream send mutex wait")

	deleted := make(chan struct{})
	var deleteErr error
	workers.Go(func() { deleteErr = OnUserDelete([]uint64{source}, fmt.Errorf); close(deleted) })
	awaitCronLifecycleSignal(t, deleted, "user deletion must not wait for the blocked stream")
	require.NoError(t, deleteErr)
	unblock()
	awaitCronLifecycleSignal(t, pushDone, "queued push did not return after releasing the stream")
	require.NoError(t, <-keepaliveDone)
	require.Equal(t, 1, stream.sendCount(), "only the keepalive may reach the stream")
	require.EqualValues(t, model.TaskTypeKeepalive, stream.sent[0].Type)
	require.ErrorIs(t, DB.First(&model.User{}, source).Error, gorm.ErrRecordNotFound)
	var retained model.ServerTransfer
	require.NoError(t, DB.First(&retained, transfer.ID).Error)
	require.Equal(t, model.ServerTransferStatusCancelled, retained.Status)
	require.Equal(t, serverTransferSourceDeletedRetained, retained.LastError)
	require.Nil(t, retained.AckedAt)
	assertUserDeleteTransferSurvivor(t, serverID, target)
	reloaded := NewServerTransferClass()
	defer func() { _, _ = reloaded.Shutdown(context.Background()) }()
	for _, svc := range []*ServerTransferClass{transfers, reloaded} {
		_, ok = svc.LookupPending(serverID)
		require.False(t, ok)
		_, ok = svc.LookupUnconfirmedDispatched(transfer.HandshakeSecret)
		require.False(t, ok)
		_, ok = svc.LookupServerByVerifiedHandshakeSecret(transfer.HandshakeSecret)
		require.False(t, ok)
		cid, ok := svc.LookupServerByVerifiedHandshakeSecret(previous.HandshakeSecret)
		require.True(t, ok)
		require.Equal(t, serverID, cid)
	}
}

func TestOnUserDeletePreservesVerifiedHandshakeForInFlightDispatchedPush(t *testing.T) {
	transfers, cleanup := setupOnUserDeleteFixture(t)
	defer cleanup()
	const serverID, source, target = uint64(1), uint64(100), uint64(200)
	seedServerForTransfer(t, serverID, source)
	transfer := initiateAndRegister(t, transfers, serverID, source, target, source)
	server, ok := ServerShared.Get(serverID)
	require.True(t, ok)
	release := make(chan struct{})
	stream := &userDeleteTaskStreamBarrier{
		fakeTaskStream: newFakeTaskStream(), blockedType: model.TaskTypeServerTransferApply,
		entered: make(chan struct{}), release: release,
	}
	server.SetTaskStream(stream)
	var workers sync.WaitGroup
	unblock := sync.OnceFunc(func() { close(release) })
	defer func() { unblock(); workers.Wait() }()

	pushDone := make(chan struct{})
	workers.Go(func() { transfers.PushIfOnline(transfer); close(pushDone) })
	awaitCronLifecycleSignal(t, stream.entered, "the transfer did not enter the stream's Send")
	deleted := make(chan struct{})
	var deleteErr error
	workers.Go(func() { deleteErr = OnUserDelete([]uint64{source}, fmt.Errorf); close(deleted) })
	awaitCronLifecycleSignal(t, deleted, "user deletion must complete while ApplyConfig is still blocked in Send")
	require.NoError(t, deleteErr)
	select {
	case <-pushDone:
		t.Fatal("ApplyConfig returned before its Send was released")
	default:
	}
	unblock()
	awaitCronLifecycleSignal(t, pushDone, "admitted push did not finish after releasing Send")
	require.Equal(t, 1, stream.sendCount())
	require.EqualValues(t, model.TaskTypeServerTransferApply, stream.sent[0].Type)
	require.Contains(t, stream.sent[0].Data, transfer.HandshakeSecret)
	require.ErrorIs(t, DB.First(&model.User{}, source).Error, gorm.ErrRecordNotFound)
	assertUserDeleteTransferSurvivor(t, serverID, target)
	require.False(t, transfers.HasPending(serverID))
	_, ok = transfers.LookupServerByVerifiedHandshakeSecret(transfer.HandshakeSecret)
	require.False(t, ok, "Send alone does not verify the credential")
	found, ok := transfers.LookupUnconfirmedDispatched(transfer.HandshakeSecret)
	require.True(t, ok)
	require.Equal(t, serverID, found.ServerID)
	var row model.ServerTransfer
	require.NoError(t, DB.First(&row, transfer.ID).Error)
	require.Equal(t, model.ServerTransferStatusCancelled, row.Status)
	require.Equal(t, serverTransferSourceDeletedUnconfirmed, row.LastError)
	require.Nil(t, row.AckedAt)

	reloaded := NewServerTransferClass()
	defer func() { _, _ = reloaded.Shutdown(context.Background()) }()
	found, ok = reloaded.LookupUnconfirmedDispatched(transfer.HandshakeSecret)
	require.True(t, ok, "a new transfer class must recover the unconfirmed secret from SQLite")
	require.Equal(t, serverID, found.ServerID)
	require.False(t, reloaded.HasPending(serverID))
	updated, _, err := reloaded.ConfirmUnconfirmedDispatched(serverID, found.ID)
	require.NoError(t, err)
	require.True(t, updated)
	cid, ok := reloaded.LookupServerByVerifiedHandshakeSecret(transfer.HandshakeSecret)
	require.True(t, ok)
	require.Equal(t, serverID, cid)
	require.NoError(t, DB.First(&row, transfer.ID).Error)
	require.Equal(t, model.ServerTransferStatusVerified, row.Status)
	require.NotNil(t, row.AckedAt)
}

func TestOnUserDeleteRecoveredHandshakeCanReconnectBeforeCachePublication(t *testing.T) {
	for _, action := range []string{"reconnect", "cancel", "reject"} {
		t.Run(action, func(t *testing.T) {
			transfers, cleanup := setupOnUserDeleteFixture(t)
			defer cleanup()
			const serverID, source, target = uint64(1), uint64(100), uint64(200)
			seedServerForTransfer(t, serverID, source)
			transfer := initiateAndRegister(t, transfers, serverID, source, target, source)
			server, ok := ServerShared.Get(serverID)
			require.True(t, ok)
			stream := newFakeTaskStream()
			server.SetTaskStream(stream)
			transfers.PushIfOnline(transfer)
			require.Equal(t, 1, stream.sendCount())

			committed, release, deleted := make(chan struct{}), make(chan struct{}), make(chan struct{})
			unblock := sync.OnceFunc(func() { close(release) })
			var deleteErr error
			go func() {
				defer close(deleted)
				deleteErr = onUserDelete([]uint64{source}, fmt.Errorf, func(uint64) {
					close(committed)
					<-release
				})
			}()
			defer func() { unblock(); <-deleted }()
			awaitCronLifecycleSignal(t, committed, "deletion did not commit recovery before publishing it")
			pending, ok := transfers.LookupByHandshakeSecret(transfer.HandshakeSecret)
			require.True(t, ok, "the in-memory transfer is still Pending")
			switch action {
			case "cancel":
				result, err := transfers.Cancel(pending.ID)
				require.NoError(t, err)
				require.Nil(t, result, "a late management cancel cannot discard the unconfirmed credential")
			case "reject":
				result, err := transfers.MarkFailed(pending.ID, "fixture rejection")
				require.NoError(t, err)
				require.NotNil(t, result)
				require.Equal(t, serverTransferSourceDeletedRetained, result.LastError)
				assertUserDeleteTransferSurvivor(t, serverID, target)
			default:
				updated, _, err := transfers.MarkVerified(serverID, pending.ID)
				require.NoError(t, err)
				require.True(t, updated, "only the reconnect, not user deletion, performs the verification CAS")
			}
			assertCredentials := func() {
				t.Helper()
				id, verified := transfers.LookupServerByVerifiedHandshakeSecret(transfer.HandshakeSecret)
				require.Equal(t, action == "reconnect", verified)
				if verified {
					require.Equal(t, serverID, id)
				}
				_, unconfirmed := transfers.LookupUnconfirmedDispatched(transfer.HandshakeSecret)
				require.Equal(t, action == "cancel", unconfirmed)
			}
			assertCredentials()
			unblock()
			awaitCronLifecycleSignal(t, deleted, "user deletion did not finish")
			require.NoError(t, deleteErr)
			require.False(t, transfers.HasPending(serverID))
			assertCredentials()
		})
	}
}

func TestOnUserDeleteRecordsFailureArrivingBeforeSettlement(t *testing.T) {
	transfers, cleanup := setupOnUserDeleteFixture(t)
	defer cleanup()
	const sid, source, target = uint64(1), uint64(200), uint64(300)
	seedServerForTransfer(t, sid, 100)
	previous := initiateAndRegister(t, transfers, sid, 100, source, 100)
	verified, _, err := transfers.MarkVerified(sid, previous.ID)
	require.NoError(t, err)
	require.True(t, verified)
	tr := initiateAndRegister(t, transfers, sid, source, target, source)
	server, ok := ServerShared.Get(sid)
	require.True(t, ok)
	server.SetTaskStream(newFakeTaskStream())
	transfers.PushIfOnline(tr)
	marked, release, reverted := make(chan struct{}), make(chan struct{}), make(chan struct{})
	unblock := sync.OnceFunc(func() { close(release) })
	pause := sync.OnceFunc(func() { close(marked); <-release })
	require.NoError(t, DB.Callback().Query().After("gorm:after_query").Register("test:before_user_settlement", func(tx *gorm.DB) {
		if _, ok := tx.Statement.Dest.(*[]model.ServerTransfer); ok {
			pause()
		}
	}))
	require.NoError(t, DB.Callback().Update().After("gorm:update").Register("test:observe_pending_failure", func(tx *gorm.DB) {
		if fields, ok := tx.Statement.Dest.(map[string]any); tx.Statement.Table == "server_transfers" && ok && fields["status"] == model.ServerTransferStatusFailed {
			close(reverted)
		}
	}))
	var workers sync.WaitGroup
	defer func() { unblock(); workers.Wait() }()
	deleted, failed := make(chan error, 1), make(chan error, 1)
	workers.Go(func() { deleted <- OnUserDelete([]uint64{source}, fmt.Errorf) })
	awaitCronLifecycleSignal(t, marked, "deletion did not mark the user before settling the transfer")
	workers.Go(func() { _, err := transfers.MarkFailed(tr.ID, "fixture early rejection"); failed <- err })
	awaitCronLifecycleSignal(t, reverted, "failure did not enter its Pending transaction")
	unblock()
	require.NoError(t, <-deleted)
	require.NoError(t, <-failed)
	assertUserDeleteTransferSurvivor(t, sid, target)
	var row model.ServerTransfer
	require.NoError(t, DB.First(&row, tr.ID).Error)
	require.Equal(t, model.ServerTransferStatusCancelled, row.Status)
	require.Equal(t, serverTransferSourceDeletedRetained, row.LastError)
	require.Nil(t, row.AckedAt)
	_, ok = transfers.LookupUnconfirmedDispatched(tr.HandshakeSecret)
	require.False(t, ok)
	id, ok := transfers.LookupServerByVerifiedHandshakeSecret(previous.HandshakeSecret)
	require.True(t, ok)
	require.Equal(t, sid, id)
}

func TestOnUserDeletePersistsRejectionAcrossSQLiteConnections(t *testing.T) {
	for _, tc := range []struct {
		name       string
		busyMS     int
		standalone bool
		rollBack   bool
	}{
		{name: "wait for deletion writer", busyMS: 5000},
		{name: "retry after busy timeout", busyMS: 100},
		{name: "standalone sweep holds writer", busyMS: 100, standalone: true},
		{name: "retry after deletion rolls back", busyMS: 100, rollBack: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			const sid, ownerA, ownerB, ownerC = uint64(1), uint64(100), uint64(200), uint64(300)
			path := filepath.ToSlash(filepath.Join(t.TempDir(), "panel.sqlite"))
			dsn := fmt.Sprintf("%s?_busy_timeout=%d&_pragma=busy_timeout%%28%d%%29", path, tc.busyMS, tc.busyMS)
			transfers, cleanup := setupTransferFixtureWithSQLite(t, dsn, 2)
			defer cleanup()
			require.NoError(t, DB.AutoMigrate(&model.Cron{}, &model.Transfer{}, &model.ServerGroupServer{}))
			originalCron := CronShared
			CronShared = &CronClass{class: class[uint64, *model.Cron]{list: map[uint64]*model.Cron{}}}
			defer func() { CronShared = originalCron }()
			pool, err := DB.DB()
			require.NoError(t, err)
			conn1, err := pool.Conn(t.Context())
			require.NoError(t, err)
			defer conn1.Close()
			conn2, err := pool.Conn(t.Context())
			require.NoError(t, err)
			defer conn2.Close()
			var timeout1, timeout2 int
			require.NoError(t, conn1.QueryRowContext(t.Context(), "PRAGMA busy_timeout").Scan(&timeout1))
			require.NoError(t, conn2.QueryRowContext(t.Context(), "PRAGMA busy_timeout").Scan(&timeout2))
			require.Equal(t, tc.busyMS, timeout1)
			require.Equal(t, tc.busyMS, timeout2)
			require.NoError(t, conn1.Close())
			require.NoError(t, conn2.Close())

			seedServerForTransfer(t, sid, ownerA)
			first := initiateAndRegister(t, transfers, sid, ownerA, ownerB, ownerA)
			verified, _, err := transfers.MarkVerified(sid, first.ID)
			require.NoError(t, err)
			require.True(t, verified)
			second := initiateAndRegister(t, transfers, sid, ownerB, ownerC, ownerB)
			server, ok := ServerShared.Get(sid)
			require.True(t, ok)
			stream := newFakeTaskStream()
			server.SetTaskStream(stream)
			transfers.PushIfOnline(second)
			require.Equal(t, 1, stream.sendCount())
			if tc.rollBack {
				require.NoError(t, DB.Exec(`CREATE TRIGGER fixture_block_user_settlement BEFORE UPDATE OF status ON server_transfers
					WHEN NEW.last_error = 'source user deleted; delivery unconfirmed' BEGIN SELECT RAISE(ABORT, 'fixture settlement failed'); END`).Error)
			}

			writerHeld, release, atUpdate := make(chan struct{}), make(chan struct{}), make(chan struct{})
			attempt := make(chan error, 1)
			unblock := sync.OnceFunc(func() { close(release) })
			pause := sync.OnceFunc(func() { close(writerHeld); <-release })
			if tc.standalone {
				require.NoError(t, DB.Callback().Raw().After("gorm:raw").Register("test:pause_sweep_with_writer", func(tx *gorm.DB) {
					if tx.Error == nil && strings.HasPrefix(tx.Statement.SQL.String(), "UPDATE server_transfers SET ") {
						pause()
					}
				}))
			} else {
				require.NoError(t, DB.Callback().Delete().After("gorm:delete").Register("test:pause_delete_with_writer", func(tx *gorm.DB) {
					if tx.Statement.Table == "users" && tx.Error == nil && tx.RowsAffected == 1 {
						pause()
					}
				}))
			}
			isRejection := func(tx *gorm.DB) bool {
				fields, ok := tx.Statement.Dest.(map[string]any)
				return tx.Statement.Table == "server_transfers" && ok && fields["status"] == model.ServerTransferStatusFailed
			}
			observe := sync.OnceFunc(func() { close(atUpdate) })
			require.NoError(t, DB.Callback().Update().Before("gorm:update").Register("test:rejection_enters_write", func(tx *gorm.DB) {
				if isRejection(tx) {
					observe()
				}
			}))
			var observeAttempt sync.Once
			require.NoError(t, DB.Callback().Update().After("gorm:update").Register("test:rejection_write_returns", func(tx *gorm.DB) {
				if isRejection(tx) {
					observeAttempt.Do(func() { attempt <- tx.Error })
				}
			}))
			var workers sync.WaitGroup
			defer func() { unblock(); workers.Wait() }()
			deleted, failed := make(chan error, 1), make(chan error, 1)
			workers.Go(func() {
				if tc.standalone {
					transfers.OnUsersDeleted([]uint64{ownerB})
					deleted <- nil
					return
				}
				deleted <- OnUserDelete([]uint64{ownerB}, fmt.Errorf)
			})
			awaitCronLifecycleSignal(t, writerHeld, "deletion did not execute its first SQL write")
			workers.Go(func() { _, err := transfers.MarkFailed(second.ID, "agent apply failed"); failed <- err })
			awaitCronLifecycleSignal(t, atUpdate, "rejection did not reach its write on the other connection")
			require.Equal(t, 2, pool.Stats().OpenConnections)
			if tc.busyMS == 5000 {
				select {
				case err := <-attempt:
					t.Fatalf("rejection write returned before the deletion writer released its lock: %v", err)
				case <-time.After(30 * time.Millisecond):
				}
			} else {
				select {
				case err := <-attempt:
					require.ErrorContains(t, err, "database is locked", "fixture must exhaust the second connection's busy timeout")
				case <-time.After(lifecycleTestTimeout):
					t.Fatal("rejection write did not reach the busy timeout")
				}
			}
			unblock()
			deleteErr := <-deleted
			require.NoError(t, <-failed)
			if tc.rollBack {
				var row model.ServerTransfer
				require.NoError(t, DB.First(&row, second.ID).Error)
				require.Nil(t, row.AckedAt)
				require.ErrorContains(t, deleteErr, "fixture settlement failed")
				require.True(t, IsUserActive(ownerB))
				assertUserDeleteTransferSurvivor(t, sid, ownerB)
				require.Equal(t, model.ServerTransferStatusFailed, row.Status, "after a rolled-back deletion the rejection follows the ordinary rollback path")
				require.Equal(t, "agent apply failed", row.LastError)
				return
			}
			require.NoError(t, deleteErr)
			assertUserDeleteTransferSurvivor(t, sid, ownerC)
			assertPersistedTransferRejection(t, transfers, first, second)
		})
	}
}

func assertPersistedTransferRejection(t *testing.T, transfers *ServerTransferClass, previous, rejected *model.ServerTransfer) {
	t.Helper()
	var row model.ServerTransfer
	require.NoError(t, DB.First(&row, rejected.ID).Error)
	require.Equal(t, model.ServerTransferStatusCancelled, row.Status)
	require.Equal(t, serverTransferSourceDeletedRetained, row.LastError)
	require.Nil(t, row.AckedAt)
	reloaded := NewServerTransferClass()
	defer func() { _, _ = reloaded.Shutdown(context.Background()) }()
	for _, svc := range []*ServerTransferClass{transfers, reloaded} {
		_, pending := svc.LookupByHandshakeSecret(rejected.HandshakeSecret)
		_, unconfirmed := svc.LookupUnconfirmedDispatched(rejected.HandshakeSecret)
		_, _, terminal := svc.LookupByTerminalSecretRecovery(rejected.HandshakeSecret)
		_, verified := svc.LookupServerByVerifiedHandshakeSecret(rejected.HandshakeSecret)
		require.False(t, pending || unconfirmed || terminal || verified, "rejected H2 must have no authentication path")
		id, ok := svc.LookupServerByVerifiedHandshakeSecret(previous.HandshakeSecret)
		require.True(t, ok, "the rejection leaves H1 valid")
		require.Equal(t, rejected.ServerID, id)
	}
}

func TestOnUserDeleteFinalRejectionAcrossSQLiteConnections(t *testing.T) {
	for _, entry := range []string{"MarkFailed", "RejectUnconfirmedDispatched"} {
		t.Run(entry, func(t *testing.T) {
			const sid, ownerA, ownerB, ownerC, unrelated = uint64(1), uint64(100), uint64(200), uint64(300), uint64(400)
			const busyMS = 100
			path := filepath.ToSlash(filepath.Join(t.TempDir(), "panel.sqlite"))
			dsn := fmt.Sprintf("%s?_busy_timeout=%d&_pragma=busy_timeout%%28%d%%29", path, busyMS, busyMS)
			transfers, cleanup := setupTransferFixtureWithSQLite(t, dsn, 2)
			defer cleanup()
			require.NoError(t, DB.AutoMigrate(&model.Cron{}, &model.Transfer{}, &model.ServerGroupServer{}))
			originalCron := CronShared
			CronShared = &CronClass{class: class[uint64, *model.Cron]{list: map[uint64]*model.Cron{}}}
			defer func() { CronShared = originalCron }()
			pool, err := DB.DB()
			require.NoError(t, err)
			var configuredTimeout int
			require.NoError(t, DB.Raw("PRAGMA busy_timeout").Scan(&configuredTimeout).Error)
			require.Equal(t, busyMS, configuredTimeout)
			seedTransferUser(t, unrelated)
			seedServerForTransfer(t, sid, ownerA)
			first := initiateAndRegister(t, transfers, sid, ownerA, ownerB, ownerA)
			verified, _, err := transfers.MarkVerified(sid, first.ID)
			require.NoError(t, err)
			require.True(t, verified)
			second := initiateAndRegister(t, transfers, sid, ownerB, ownerC, ownerB)
			server, ok := ServerShared.Get(sid)
			require.True(t, ok)
			stream := newFakeTaskStream()
			server.SetTaskStream(stream)
			transfers.PushIfOnline(second)
			require.Equal(t, 1, stream.sendCount())

			firstCommitted, releaseFirst := make(chan struct{}), make(chan struct{})
			secondBatch, beforeSecondWrite, allowSecondWrite := make(chan struct{}), make(chan struct{}), make(chan struct{})
			secondWriter, releaseSecond := make(chan struct{}), make(chan struct{})
			unblockFirst := sync.OnceFunc(func() { close(releaseFirst) })
			startSecondWrite := sync.OnceFunc(func() { close(allowSecondWrite) })
			unblockSecond := sync.OnceFunc(func() { close(releaseSecond) })
			inSecondBatch := func(tx *gorm.DB) bool {
				select {
				case <-secondBatch:
					return tx.Statement.Table == "users"
				default:
					return false
				}
			}
			require.NoError(t, DB.Callback().Delete().Before("gorm:delete").Register("test:before_second_user_write", func(tx *gorm.DB) {
				if inSecondBatch(tx) {
					close(beforeSecondWrite)
					<-allowSecondWrite
				}
			}))
			require.NoError(t, DB.Callback().Delete().After("gorm:delete").Register("test:pause_second_user_writer", func(tx *gorm.DB) {
				if inSecondBatch(tx) && tx.Error == nil && tx.RowsAffected == 1 {
					close(secondWriter)
					<-releaseSecond
				}
			}))
			reachedFinal := make(chan bool, 1)
			firstFinalWrite := make(chan error, 1)
			isFinal := func(tx *gorm.DB) bool {
				fields, ok := tx.Statement.Dest.(map[string]any)
				return tx.Statement.Table == "server_transfers" && ok && fields["last_error"] == serverTransferSourceDeletedRetained
			}
			var beforeFinal, afterFinal sync.Once
			require.NoError(t, DB.Callback().Update().Before("gorm:begin_transaction").Register("test:before_final_rejection", func(tx *gorm.DB) {
				if isFinal(tx) {
					beforeFinal.Do(func() {
						_, inTransaction := tx.Statement.ConnPool.(gorm.TxCommitter)
						reachedFinal <- inTransaction
						if !inTransaction {
							// 首个写事务已退出时，让正在等待的删除先拿到写权。
							startSecondWrite()
							select {
							case <-secondWriter:
							case <-releaseSecond:
							}
						}
					})
				}
			}))
			require.NoError(t, DB.Callback().Update().After("gorm:update").Register("test:after_final_rejection", func(tx *gorm.DB) {
				if isFinal(tx) {
					afterFinal.Do(func() { firstFinalWrite <- tx.Error })
				}
			}))
			deleted, rejected := make(chan error, 1), make(chan error, 1)
			var workers sync.WaitGroup
			defer func() { unblockFirst(); startSecondWrite(); unblockSecond(); workers.Wait() }()
			workers.Go(func() {
				err := onUserDelete([]uint64{ownerB}, fmt.Errorf, func(uint64) {
					close(firstCommitted)
					<-releaseFirst
				})
				if err == nil {
					close(secondBatch)
					err = OnUserDelete([]uint64{unrelated}, fmt.Errorf)
				}
				deleted <- err
			})
			awaitCronLifecycleSignal(t, firstCommitted, "the first deletion must commit before the rejection")
			var row model.ServerTransfer
			require.NoError(t, DB.First(&row, second.ID).Error)
			require.Equal(t, model.ServerTransferStatusCancelled, row.Status)
			require.Equal(t, serverTransferSourceDeletedUnconfirmed, row.LastError)
			require.Nil(t, row.AckedAt)
			if entry == "MarkFailed" {
				// RequestTask may have selected the Pending path before the first deletion published its cache.
				require.True(t, transfers.HasPending(sid))
			}
			unblockFirst()
			awaitCronLifecycleSignal(t, beforeSecondWrite, "the next deletion did not reach its write barrier")
			_, ok = transfers.LookupUnconfirmedDispatched(second.HandshakeSecret)
			require.True(t, ok, "the first deletion must have published H2")
			if entry == "RejectUnconfirmedDispatched" {
				startSecondWrite()
				awaitCronLifecycleSignal(t, secondWriter, "the next deletion must hold SQLite's writer lock")
			}
			workers.Go(func() {
				if entry == "MarkFailed" {
					_, err := transfers.MarkFailed(second.ID, "agent apply failed")
					rejected <- err
					return
				}
				rejected <- transfers.RejectUnconfirmedDispatched(sid, second.ID, "agent apply failed")
			})
			var inTransaction bool
			select {
			case inTransaction = <-reachedFinal:
			case <-time.After(lifecycleTestTimeout):
				t.Fatal("the rejection did not reach its final UPDATE")
			}
			select {
			case err := <-firstFinalWrite:
				if inTransaction {
					require.NoError(t, err, "the final UPDATE must reuse the first writer reservation")
				} else {
					require.ErrorContains(t, err, "database is locked", "the final UPDATE must encounter a real busy timeout")
					require.Equal(t, 2, pool.Stats().OpenConnections)
				}
			case <-time.After(lifecycleTestTimeout):
				t.Fatal("the final UPDATE did not finish under the controlled writer contention")
			}
			startSecondWrite()
			awaitCronLifecycleSignal(t, secondWriter, "the second user deletion did not execute its write")
			unblockSecond()
			require.NoError(t, <-deleted)
			require.NoError(t, <-rejected)
			require.Equal(t, entry == "MarkFailed", inTransaction, "only MarkFailed may reuse its initial write transaction")
			assertUserDeleteTransferSurvivor(t, sid, ownerC)
			assertPersistedTransferRejection(t, transfers, first, second)
		})
	}
}

func TestOnUserDeleteRollbackDoesNotPromoteAdmittedTransfer(t *testing.T) {
	transfers, cleanup := setupOnUserDeleteFixture(t)
	defer cleanup()
	const serverID, source, target = uint64(1), uint64(100), uint64(200)
	seedServerForTransfer(t, serverID, source)
	transfer := initiateAndRegister(t, transfers, serverID, source, target, source)
	server, ok := ServerShared.Get(serverID)
	require.True(t, ok)
	stream := newFakeTaskStream()
	server.SetTaskStream(stream)
	transfers.PushIfOnline(transfer)
	require.Equal(t, 1, stream.sendCount())

	// Wait until the deletion mark is set, then attempt the normal Cancel.
	marked, release, deleted := make(chan struct{}), make(chan struct{}), make(chan struct{})
	unblock := sync.OnceFunc(func() { close(release) })
	pause := sync.OnceFunc(func() { close(marked); <-release })
	require.NoError(t, DB.Callback().Query().After("gorm:after_query").Register("test:pause_delete_before_failed_promotion", func(tx *gorm.DB) {
		if _, ok := tx.Statement.Dest.(*[]model.ServerTransfer); ok {
			pause()
		}
	}))
	require.NoError(t, DB.Exec(`CREATE TRIGGER fail_delete_recovery BEFORE UPDATE OF status ON server_transfers
		WHEN NEW.last_error = 'source user deleted; delivery unconfirmed' BEGIN SELECT RAISE(ABORT, 'fixture recovery write failed'); END`).Error)
	var deleteErr error
	go func() { defer close(deleted); deleteErr = OnUserDelete([]uint64{source}, fmt.Errorf) }()
	defer func() { unblock(); <-deleted }()
	awaitCronLifecycleSignal(t, marked, "deletion did not reach its pre-transaction barrier")
	transitioned, err := transfers.Cancel(transfer.ID)
	require.NoError(t, err)
	require.Nil(t, transitioned, "a late Cancel must leave the admitted transfer to the deleting transaction")
	assertUserDeleteTransferSurvivor(t, serverID, target)
	unblock()
	awaitCronLifecycleSignal(t, deleted, "failed recovery did not abort user deletion")
	require.ErrorContains(t, deleteErr, "fixture recovery write failed")
	require.True(t, IsUserActive(source))
	require.NoError(t, DB.First(&model.User{}, source).Error)
	var row model.ServerTransfer
	require.NoError(t, DB.First(&row, transfer.ID).Error)
	require.Equal(t, model.ServerTransferStatusPending, row.Status)
	require.Nil(t, row.AckedAt)
	require.True(t, transfers.HasPending(serverID))
	_, ok = transfers.LookupServerByVerifiedHandshakeSecret(transfer.HandshakeSecret)
	require.False(t, ok)
	require.Equal(t, 1, stream.sendCount(), "no rollback or extra send may escape the failed deletion")
}

func assertUserDeleteTransferSurvivor(t *testing.T, serverID, ownerID uint64) {
	t.Helper()
	var node model.Server
	require.NoError(t, DB.First(&node, serverID).Error)
	require.Equal(t, ownerID, node.GetUserID())
	cached, ok := ServerShared.Get(serverID)
	require.True(t, ok)
	require.Equal(t, ownerID, cached.GetUserID())
}

func TestOnUserDeleteAfterCommitBeforeInvalidationRejectsTransferPublicationAndPush(t *testing.T) {
	transfers, cleanup := setupOnUserDeleteFixture(t)
	defer cleanup()
	const source, target = uint64(200), uint64(100)
	const waitingID, pendingID = uint64(1), uint64(2)
	seedTransferUser(t, source)
	seedTransferUser(t, target)
	seedServerForTransfer(t, waitingID, source)
	seedServerForTransfer(t, pendingID, source)

	var waiting *model.ServerTransfer
	require.NoError(t, DB.Transaction(func(tx *gorm.DB) error {
		var err error
		waiting, err = transfers.Initiate(tx, waitingID, source, target, target)
		return err
	})) // 转移已提交，接下来有意暂不调用 register。
	cachedPending := initiateAndRegister(t, transfers, pendingID, source, target, target)
	waitingServer, ok := ServerShared.Get(waitingID)
	require.True(t, ok)
	pendingServer, ok := ServerShared.Get(pendingID)
	require.True(t, ok)
	waitingStream, pendingStream := newFakeTaskStream(), newFakeTaskStream()
	waitingServer.SetTaskStream(waitingStream)
	pendingServer.SetTaskStream(pendingStream)
	// 保留活跃 Pending 的准入前提，不实际下发；已进入 Send 的恢复另有屏障用例。
	require.True(t, transfers.canPushPendingTransfer(cachedPending))

	for _, tr := range []*model.ServerTransfer{waiting, cachedPending} {
		var row model.ServerTransfer
		require.NoError(t, DB.First(&row, tr.ID).Error)
		require.Equal(t, model.ServerTransferStatusPending, row.Status)
	}
	// 模拟首轮清扫看到较早读视图；主事务仍须关闭两条 Pending，但保留归属衔接。
	missed := false
	require.NoError(t, DB.Callback().Query().After("gorm:after_query").Register("test:miss_initial_transfer_sweep", func(tx *gorm.DB) {
		if rows, ok := tx.Statement.Dest.(*[]model.ServerTransfer); ok && !missed {
			*rows = nil
			missed = true
		}
	}))

	// 保留真实占位语义，明确证明放行时失效 ID 还未被登记。
	transfers.mu.Lock()
	transfers.initiating[waitingID] = 0
	transfers.mu.Unlock()
	defer func() {
		transfers.mu.Lock()
		delete(transfers.initiating, waitingID)
		transfers.mu.Unlock()
	}()

	committed, release, returned := make(chan struct{}), make(chan struct{}), make(chan struct{})
	unblock := sync.OnceFunc(func() { close(release) })
	var deleteErr error
	go func() {
		defer close(returned)
		deleteErr = onUserDelete([]uint64{source}, fmt.Errorf, func(uint64) {
			close(committed)
			<-release
		})
	}()
	defer func() { unblock(); <-returned }()
	awaitCronLifecycleSignal(t, committed, "user deletion did not reach its post-commit barrier")

	require.True(t, missed)
	require.ErrorIs(t, DB.First(&model.User{}, source).Error, gorm.ErrRecordNotFound)
	for _, tr := range []*model.ServerTransfer{waiting, cachedPending} {
		var row model.ServerTransfer
		require.NoError(t, DB.First(&row, tr.ID).Error)
		require.Equal(t, model.ServerTransferStatusCancelled, row.Status)
		require.Equal(t, serverTransferSourceDeletedRetained, row.LastError)
		require.Nil(t, row.AckedAt)
		_, ok := transfers.LookupUnconfirmedDispatched(tr.HandshakeSecret)
		require.False(t, ok)
	}
	require.True(t, hasUserIdentity(source), "identity index has not been revoked yet")
	require.False(t, IsUserActive(source), "the deletion mark must cover the pre-invalidation window")
	transfers.mu.RLock()
	invalidatedID := transfers.initiating[waitingID]
	transfers.mu.RUnlock()
	require.Zero(t, invalidatedID, "the transfer ID has not been marked invalid yet")
	require.True(t, transfers.HasPending(pendingID), "existing Pending has not been cleaned yet")

	published := transfers.register(waiting)
	transfers.PushIfOnline(waiting)
	transfers.OnAgentReconnect(waitingID)
	transfers.PushIfOnline(cachedPending)
	transfers.OnAgentReconnect(pendingID)
	require.False(t, published, "a committed deletion must prevent late publication before invalidation")
	_, ok = transfers.LookupPending(waitingID)
	require.False(t, ok)
	require.Zero(t, waitingStream.sendCount(), "late publication must not send ApplyConfig")
	require.Zero(t, pendingStream.sendCount(), "a stale cached Pending must not send ApplyConfig either")
	for _, id := range []uint64{waitingID, pendingID} {
		var persisted model.Server
		require.NoError(t, DB.First(&persisted, id).Error)
		require.Equal(t, target, persisted.GetUserID())
		cached, ok := ServerShared.Get(id)
		require.True(t, ok)
		require.Equal(t, target, cached.GetUserID(), "the surviving owner must be published even when Pending is rejected")
	}

	unblock()
	awaitCronLifecycleSignal(t, returned, "user deletion did not finish after the post-commit barrier")
	require.NoError(t, deleteErr)
	require.False(t, IsUserDeleting(source))
	require.False(t, transfers.HasPending(waitingID))
	require.False(t, transfers.HasPending(pendingID))
	require.Zero(t, waitingStream.sendCount())
	require.Zero(t, pendingStream.sendCount())
}

func testOnUserDeleteLockOrder(t *testing.T, mode string) {
	ss := newServiceMonitorSecurityHarness(t)
	require.NoError(t, DB.AutoMigrate(&model.User{}, &model.Cron{}, &model.Transfer{}, &model.ServerGroupServer{}, &model.ServerTransfer{}, &model.AlertRule{}))
	previousTransfers := ServerTransferShared
	transfers, err := loadServerTransferClassWithSweepInterval(time.Hour)
	require.NoError(t, err)
	ServerTransferShared = transfers
	t.Cleanup(func() {
		_, _ = transfers.Shutdown(context.Background())
		ServerTransferShared = previousTransfers
	})

	const adminID, adminServerID, reporterID, checkID = uint64(100), uint64(1), uint64(2), uint64(10)
	admin := &model.User{Common: model.Common{ID: adminID}, Username: "test-admin", Role: model.RoleAdmin, AgentSecret: "fixture-admin-secret"}
	require.NoError(t, DB.Create(admin).Error)
	UserLock.Lock()
	oldUsers, oldSecrets := UserInfoMap, AgentSecretToUserId
	UserInfoMap, AgentSecretToUserId = make(map[uint64]model.UserInfo), make(map[string]uint64)
	UserLock.Unlock()
	t.Cleanup(func() {
		UserLock.Lock()
		UserInfoMap, AgentSecretToUserId = oldUsers, oldSecrets
		UserLock.Unlock()
	})
	OnUserUpdate(admin)
	require.True(t, userIsAdmin(adminID))
	seedServerForTransfer(t, adminServerID, adminID)
	seedServerForTransfer(t, reporterID, 200)

	inside, release := make(chan struct{}), make(chan struct{})
	unblock := sync.OnceFunc(func() { close(release) })
	defer unblock()
	var drain func(context.Context) error
	switch mode {
	case "service report":
		addServiceMonitorSecurityService(t, ss, &model.Service{
			Common: model.Common{ID: checkID, UserID: adminID}, Name: "test monitor", Type: model.TaskTypeTCPPing,
			Duration: 3600, Cover: model.ServiceCoverIgnoreAll, SkipServers: map[uint64]bool{reporterID: true},
		})
		ss.serviceReportValidatedHook = func(uint64) {
			close(inside) // 跨所有者报告已通过首次授权，仍持 lifecycleMu.RLock。
			<-release
		}
		require.True(t, ss.Dispatch(serviceMonitorResult(reporterID, checkID, model.TaskTypeTCPPing, true)))
		drain = func(ctx context.Context) error {
			_, err := ss.Shutdown(ctx)
			return err
		}
	case "alert evaluation":
		enabled := true
		require.NoError(t, DB.Create(&model.AlertRule{
			Common: model.Common{ID: checkID, UserID: adminID}, Name: "test alert", Enable: &enabled,
			Rules: []*model.Rule{{Type: "ip_change", Cover: model.RuleCoverIgnoreAll, Ignore: map[uint64]bool{reporterID: true}}},
		}).Error)
		setAlertSentinelLifecycleForTest(t, 0, time.Millisecond, func() {
			close(inside) // 本轮持 AlertsLock.RLock，尚未读取规则所属用户。
			<-release
		})
		go AlertSentinelStart()
		drain = ShutdownAlertSentinel
	default:
		t.Fatalf("unknown lock regression case: %q", mode)
	}
	awaitCronLifecycleSignal(t, inside, "the check did not reach its locked barrier")

	deleteSQL, deleted := make(chan struct{}), make(chan struct{})
	require.NoError(t, DB.Callback().Delete().After("gorm:delete").Register("test:user_delete_transaction", func(tx *gorm.DB) {
		if tx.Statement.Table == "users" {
			close(deleteSQL)
		}
	}))
	var deleteErr error
	go func() {
		defer close(deleted)
		deleteErr = OnUserDelete([]uint64{adminID}, fmt.Errorf)
	}()
	t.Cleanup(func() { <-deleted })
	awaitCronLifecycleSignal(t, deleteSQL, "user deletion did not reach its SQLite transaction")

	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	var count int64
	require.NoError(t, DB.WithContext(ctx).Model(&model.User{}).Where("id = ?", adminID).Count(&count).Error)
	require.Zero(t, count, "the transaction must commit before waiting for in-memory cleanup")
	require.Eventually(t, func() bool {
		if !UserLock.TryRLock() {
			return false
		}
		defer UserLock.RUnlock()
		_, hasUser := UserInfoMap[adminID]
		_, hasSecret := AgentSecretToUserId[admin.AgentSecret]
		return !hasUser && !hasSecret
	}, lifecycleTestTimeout, time.Millisecond, "identity must already be revoked while the other subsystem lock is held")
	select {
	case <-deleted:
		t.Fatal("user deletion skipped in-memory cleanup guarded by the held lock")
	default:
	}

	BeginDashboardShutdown()
	t.Cleanup(ResetDashboardShutdownForTest)
	require.ErrorIs(t, drain(contextWithCanceledParent(t)), context.Canceled)
	unblock()
	require.NoError(t, drain(ctx))
	awaitCronLifecycleSignal(t, deleted, "deletion did not finish after releasing the evaluation")
	require.NoError(t, deleteErr)
	require.False(t, userIsAdmin(adminID))
	_, exists := ServerShared.Get(adminServerID)
	require.False(t, exists)
	if mode == "service report" {
		assertNoServiceHistory(t, checkID, reporterID) // 已删除的管理员不能再通过报告中的权限复检。
	} else {
		require.Empty(t, alertsStore[checkID][reporterID], "deleted admin's alert evaluated another user's node")
	}
}
