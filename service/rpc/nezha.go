package rpc

import (
	"context"
	"errors"
	"fmt"
	"log"
	"sync"
	"time"

	"github.com/nezhahq/nezha/pkg/tsdb"

	"github.com/nezhahq/nezha/model"
	pb "github.com/nezhahq/nezha/proto"
	"github.com/nezhahq/nezha/service/singleton"
)

var _ pb.NezhaServiceServer = (*NezhaHandler)(nil)

var NezhaHandlerSingleton *NezhaHandler

// ErrRequestTaskStreamSuperseded is returned when a RequestTask result arrives
// after its stream is no longer the live stream for the authenticated server.
var ErrRequestTaskStreamSuperseded = errors.New("request task stream superseded")

type NezhaHandler struct {
	Auth                   *authHandler
	ioStreams              map[string]*ioStreamContext
	ioStreamMutex          *sync.RWMutex
	ioStreamGeneration     uint64
	ioStreamNotify         chan struct{}
	ioStreamWaitLockedHook func()
	ioStreamStopping       bool // guarded by ioStreamMutex
	ioStreamShutdown       func() error
	// Capability authorization and exact stream deletion share ioStreamMutex to avoid TOCTOU.
	agentCompatCapabilities agentCompatCapabilityState
	persistenceMu           sync.Mutex
	shutdownStarted         bool
	historicalCount         uint64
	historicalErr           error // 只保留首个错误及计数，每次失败仍单独记录日志。
	shutdownErr             error
}

type serverMetricsWriter func(*tsdb.ServerMetrics) error

var writeServerMetrics serverMetricsWriter = writeServerMetricsToTSDB

func writeServerMetricsToTSDB(metrics *tsdb.ServerMetrics) error {
	if !singleton.TSDBEnabled() {
		return nil
	}
	return singleton.TSDBShared.WriteServerMetrics(metrics)
}

func NewNezhaHandler() *NezhaHandler {
	handler := &NezhaHandler{
		Auth:           &authHandler{},
		ioStreamMutex:  new(sync.RWMutex),
		ioStreams:      make(map[string]*ioStreamContext),
		ioStreamNotify: make(chan struct{}),
	}
	handler.initializeAgentCompatCapabilities()
	handler.ioStreamShutdown = sync.OnceValue(handler.shutdownIOStreams)
	return handler
}

// attachRequestTaskStream resolves the server for clientID and publishes the
// task stream. It mirrors the !ok || server == nil guard the other RPC entry
// points use: the server can be deleted between CheckRequestTask and this
// lookup, in which case Get returns a nil *Server and SetTaskStream would
// panic.
func attachRequestTaskStream(clientID uint64, stream pb.NezhaService_RequestTaskServer) (*model.Server, bool) {
	server, ok := singleton.ServerShared.Get(clientID)
	if !ok || server == nil {
		return nil, false
	}
	server.SetTaskStream(stream)
	return server, true
}

// clearRequestTaskStream detaches the dropped stream from whichever *Server is
// currently published for clientID. Edit and transfer rotation publish a new
// *Server that adopts the same stream holder, so cleanup must target the live
// map entry; the captured server is only the fallback for a removed entry.
func clearRequestTaskStream(clientID uint64, captured *model.Server, stream pb.NezhaService_RequestTaskServer) {
	if current, ok := singleton.ServerShared.Get(clientID); ok && current != nil {
		current.ClearTaskStreamIfCurrent(stream)
		return
	}
	captured.ClearTaskStreamIfCurrent(stream)
}

// currentRequestTaskServer authorizes a received result against the live
// ServerShared entry. Server pointer replacement is valid when it inherited
// the same task stream holder; only a missing entry or different stream makes
// a received result stale.
func currentRequestTaskServer(clientID uint64, stream pb.NezhaService_RequestTaskServer) (*model.Server, error) {
	current, ok := singleton.ServerShared.Get(clientID)
	if !ok || current == nil || current.GetTaskStream() != stream {
		return nil, ErrRequestTaskStreamSuperseded
	}
	return current, nil
}

func (s *NezhaHandler) recordPersistenceFailure(err error) {
	s.persistenceMu.Lock()
	if s.shutdownStarted || singleton.IsDashboardShuttingDown() {
		if s.shutdownErr == nil {
			s.shutdownErr = err
		}
	} else {
		s.historicalCount++
		if s.historicalErr == nil {
			s.historicalErr = err
		}
	}
	s.persistenceMu.Unlock()
	log.Printf("NEZHA>> %v", err)
}

// BeginShutdown 标记之后的持久化失败属于当前排空，不改变 RPC 准入。
func (s *NezhaHandler) BeginShutdown() {
	if s == nil {
		return
	}
	s.persistenceMu.Lock()
	s.shutdownStarted = true
	s.persistenceMu.Unlock()
}

// PersistenceError 由进程所有者在 RPC handler 全部结束后读取。
// 全局和局部均未标记停机时，保留返回首个已记录错误的语义。
func (s *NezhaHandler) PersistenceError() error {
	s.persistenceMu.Lock()
	started := s.shutdownStarted || singleton.IsDashboardShuttingDown()
	count, historical, shutdownErr := s.historicalCount, s.historicalErr, s.shutdownErr
	s.persistenceMu.Unlock()
	if !started {
		return historical
	}
	if historical != nil {
		log.Printf("NEZHA>> Warning: %d historical RPC persistence failures before shutdown; first: %v", count, historical)
	}
	return shutdownErr
}

func (s *NezhaHandler) recordCronTaskResult(cr *model.Cron, server *model.Server, result *pb.TaskResult) {
	successful := result.GetSuccessful()
	// 不继承断线/停机取消：Recv 已交付并通过授权的结果必须先做完写入。
	executedAt := time.Now().Add(-time.Second * time.Duration(result.GetDelay()))
	if err := singleton.CronShared.RecordResult(cr.ID, executedAt, successful); err != nil {
		s.recordPersistenceFailure(fmt.Errorf("persist cron result %d: %w", cr.ID, err))
	}
	if successful && !cr.PushSuccessful {
		return
	}

	status := "Scheduled Task Executed Failed"
	if successful {
		status = "Scheduled Task Executed Successfully"
	}
	msg := fmt.Sprintf("[%s] %s, %s\n%s", singleton.Localizer.T(status), cr.Name, server.Name, result.GetData())
	// 只在需要发通知时快照；网络发送不进入 RPC/存储排空边界。
	snapshot := server.RuntimeCopy(server.RuntimeSnapshot())
	go singleton.NotificationShared.SendNotification(cr.NotificationGroupID, msg, "", snapshot)
}

func (s *NezhaHandler) RequestTask(stream pb.NezhaService_RequestTaskServer) error {
	var clientID uint64
	var err error
	if clientID, err = s.Auth.CheckRequestTask(stream.Context()); err != nil {
		return err
	}

	server, ok := attachRequestTaskStream(clientID, stream)
	if !ok {
		return nil
	}
	defer clearRequestTaskStream(clientID, server, stream)
	// If a transfer is mid-flight for this server, the agent has just brought
	// up a fresh bidi stream — this is the moment to (re)deliver the
	// ApplyConfig task carrying the new owner's AgentSecret. Pushes from
	// dashboard mutation time are best-effort; this hook is the reliable
	// re-delivery point that closes the offline-during-transfer gap.
	if singleton.ServerTransferShared != nil {
		singleton.ServerTransferShared.OnAgentReconnect(clientID)
	}
	var result *pb.TaskResult
	for {
		result, err = stream.Recv()
		if err != nil {
			log.Printf("NEZHA>> RequestTask error: %v, clientID: %d\n", err, clientID)
			return err
		}
		server, err = currentRequestTaskServer(clientID, stream)
		if err != nil {
			return err
		}
		switch result.GetType() {
		case model.TaskTypeCommand:
			// 处理上报的计划任务
			cr, _ := singleton.CronShared.Get(result.GetId())
			// 任务结果 ID 来自 agent，必须确认该 cron 本应派发给当前 reporter。
			if singleton.CanReportCronResult(cr, server) {
				s.recordCronTaskResult(cr, server, result)
			}
		case model.TaskTypeReportConfig:
			var config any = result.GetData()
			if !result.GetSuccessful() {
				config = errors.New(result.GetData())
			}
			// 只保留一个未消费结果。先 len 后阻塞发送会与新流的发送竞争，
			// 在等待方被停机取消后可能永远卡住旧 RPC。
			select {
			case server.ConfigCache <- config:
			default:
			}
		case model.TaskTypeServerTransferApply:
			// Authorization: TaskResult.Id is attacker-controlled. Without
			// the pending.ID == result.Id check below, agent A could cancel
			// server B's in-flight transfer by spoofing B's transfer ID —
			// same class of bug as commit 02129f1 in the cron path.
			// Successful=true here is best-effort only; the authoritative
			// verification is the agent's reconnect under the new secret.
			if singleton.ServerTransferShared == nil {
				continue
			}
			pending, ok := singleton.ServerTransferShared.LookupPending(clientID)
			if !ok || pending.ID != result.GetId() {
				if !result.GetSuccessful() {
					if err := singleton.ServerTransferShared.RejectUnconfirmedDispatched(clientID, result.GetId(), result.GetData()); err != nil {
						s.recordPersistenceFailure(fmt.Errorf("persist rejected unconfirmed transfer %d: %w", result.GetId(), err))
					}
				}
				continue
			}
			if result.GetSuccessful() {
				continue
			}
			if _, err := singleton.ServerTransferShared.MarkFailed(result.GetId(), result.GetData()); err != nil {
				s.recordPersistenceFailure(fmt.Errorf("persist failed transfer %d: %w", result.GetId(), err))
			}
		default:
			if model.IsMCPRPCResult(result.GetType()) {
				deliverMCPResultFromReporter(result, clientID)
				continue
			}
			if model.IsServiceSentinelNeeded(result.GetType()) && !singleton.ServiceSentinelShared.Dispatch(singleton.ReportData{
				Data: result, Reporter: clientID,
			}) {
				return errors.New("service monitor is shutting down")
			}
		}
	}
}

func (s *NezhaHandler) ReportSystemState(stream pb.NezhaService_ReportSystemStateServer) error {
	clientID, err := s.Auth.Check(stream.Context())
	if err != nil {
		return err
	}
	server, ok := singleton.ServerShared.Get(clientID)
	if !ok || server == nil {
		return errors.New("server not found")
	}
	lease := server.AttachStateStream(stream)
	defer lease.Clear()
	var state *pb.State
	var stateCount uint64
	for {
		state, err = stream.Recv()
		if err != nil {
			log.Printf("NEZHA>> ReportSystemState error: %v, clientID: %d\n", err, clientID)
			return err
		}
		stateCount++
		innerState := model.PB2State(state)

		lastActive := time.Now()
		accepted := lease.UpdateStateWithSideEffect(&innerState, lastActive, func() error {
			{
				maxTemp := 0.0
				for _, t := range innerState.Temperatures {
					if t.Temperature > maxTemp {
						maxTemp = t.Temperature
					}
				}
				maxGPU := 0.0
				for _, g := range innerState.GPU {
					if g > maxGPU {
						maxGPU = g
					}
				}
				if err := writeServerMetrics(&tsdb.ServerMetrics{
					ServerID:       clientID,
					Timestamp:      lastActive,
					CPU:            innerState.CPU,
					MemUsed:        innerState.MemUsed,
					SwapUsed:       innerState.SwapUsed,
					DiskUsed:       innerState.DiskUsed,
					NetInSpeed:     innerState.NetInSpeed,
					NetOutSpeed:    innerState.NetOutSpeed,
					NetInTransfer:  innerState.NetInTransfer,
					NetOutTransfer: innerState.NetOutTransfer,
					Load1:          innerState.Load1,
					Load5:          innerState.Load5,
					Load15:         innerState.Load15,
					TCPConnCount:   innerState.TcpConnCount,
					UDPConnCount:   innerState.UdpConnCount,
					ProcessCount:   innerState.ProcessCount,
					Temperature:    maxTemp,
					Uptime:         innerState.Uptime,
					GPU:            maxGPU,
				}); err != nil {
					s.recordPersistenceFailure(fmt.Errorf("write server %d metrics to TSDB: %w", clientID, err))
				}
			}
			return nil
		})
		if !accepted {
			return errors.New("state stream superseded")
		}

		if err := notifyStateReceived(clientID, server.UUID, lease.Generation(), stateCount); err != nil {
			return err
		}
		if err := notifyReceiptAccepted(clientID, server.UUID, lease.Generation(), stateCount); err != nil {
			return err
		}
		if err = stream.Send(&pb.Receipt{Proced: true}); err != nil {
			return err
		}
	}
}

func (s *NezhaHandler) onReportSystemInfo(c context.Context, r *pb.Host) (model.HostReportResult, error) {
	var clientID uint64
	var err error
	if clientID, err = s.Auth.Check(c); err != nil {
		return model.HostReportResult{}, err
	}
	host := model.PB2Host(r)

	server, ok := singleton.ServerShared.Get(clientID)
	if !ok || server == nil {
		return model.HostReportResult{}, errors.New("server not found")
	}

	/**
	 * 这里的 singleton 中的数据都是关机前的旧数据
	 * 当 agent 重启时，bootTime 变大，agent 端会先上报 host 信息，然后上报 state 信息
	 * 这时可以借助上报顺序的空档，立即记录停机前的数据并重置 Prev* 数据，并由接下来的 state 方法重新赋值
	 */
	return server.RuntimeHandle().ApplyHostReport(&host, time.Now(), func(transfer model.Transfer) error {
		if err := singleton.PersistTransfer(transfer); err != nil {
			s.recordPersistenceFailure(fmt.Errorf("persist traffic on server %d boot transition: %w", clientID, err))
			return err
		}
		return nil
	})
}

func (s *NezhaHandler) ReportSystemInfo(c context.Context, r *pb.Host) (*pb.Receipt, error) {
	if _, err := s.onReportSystemInfo(c, r); err != nil {
		return nil, err
	}
	return &pb.Receipt{Proced: true}, nil
}

func (s *NezhaHandler) ReportSystemInfo2(c context.Context, r *pb.Host) (*pb.Uint64Receipt, error) {
	result, err := s.onReportSystemInfo(c, r)
	if err != nil {
		return nil, err
	}
	if err := notifyInfo2(result.ServerID, result.UUID); err != nil {
		return nil, err
	}
	return &pb.Uint64Receipt{Data: singleton.DashboardBootTime}, nil
}
