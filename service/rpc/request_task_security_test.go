package rpc

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"gorm.io/driver/sqlite"
	"gorm.io/gorm"

	"github.com/nezhahq/nezha/model"
	"github.com/nezhahq/nezha/pkg/i18n"
	pb "github.com/nezhahq/nezha/proto"
	"github.com/nezhahq/nezha/service/singleton"
)

type requestTaskSecurityStream struct {
	ctx      context.Context
	results  []*pb.TaskResult
	onRecv   func()
	onResult func()
	onSend   func(*pb.Task)
	sendErr  error
}

func (s *requestTaskSecurityStream) Send(task *pb.Task) error {
	if s.onSend != nil {
		s.onSend(task)
	}
	return s.sendErr
}

func (s *requestTaskSecurityStream) Recv() (*pb.TaskResult, error) {
	if len(s.results) == 0 {
		if s.onRecv != nil {
			s.onRecv()
		}
		return nil, context.Canceled
	}
	result := s.results[0]
	s.results = s.results[1:]
	if s.onResult != nil {
		onResult := s.onResult
		s.onResult = nil
		onResult()
	}
	return result, nil
}

func (s *requestTaskSecurityStream) SetHeader(metadata.MD) error  { return nil }
func (s *requestTaskSecurityStream) SendHeader(metadata.MD) error { return nil }
func (s *requestTaskSecurityStream) SetTrailer(metadata.MD)       {}
func (s *requestTaskSecurityStream) Context() context.Context     { return s.ctx }
func (s *requestTaskSecurityStream) SendMsg(any) error            { return nil }
func (s *requestTaskSecurityStream) RecvMsg(any) error            { return context.Canceled }

func TestRequestTaskSkipsCronResultOwnedByAnotherUser(t *testing.T) {
	reporter := requestTaskSecurityServer(7, 200, "11111111-1111-1111-1111-111111111111")
	victimCron := requestTaskSecurityCron(42, 100, model.CronCoverAll, nil)
	setupRequestTaskSecurityFixture(t, []*model.Server{reporter}, []*model.Cron{victimCron}, map[uint64]model.UserInfo{
		100: {Role: model.RoleMember},
		200: {Role: model.RoleMember},
	}, map[string]uint64{"reporter-secret": 200})

	runRequestTaskSecurityResult(t, "reporter-secret", reporter.UUID, cronTaskResult(victimCron.ID, true))

	if cronLastResult(t, victimCron.ID) {
		t.Fatal("foreign cron result must not update victim cron status")
	}
}

func TestRequestTaskSkipsCronResultOutsideReporterCover(t *testing.T) {
	reporter := requestTaskSecurityServer(7, 200, "22222222-2222-2222-2222-222222222222")
	coveredServerID := uint64(8)
	cronTask := requestTaskSecurityCron(42, 200, model.CronCoverIgnoreAll, []uint64{coveredServerID})
	setupRequestTaskSecurityFixture(t, []*model.Server{reporter}, []*model.Cron{cronTask}, map[uint64]model.UserInfo{
		200: {Role: model.RoleMember},
	}, map[string]uint64{"reporter-secret": 200})

	runRequestTaskSecurityResult(t, "reporter-secret", reporter.UUID, cronTaskResult(cronTask.ID, true))

	if cronLastResult(t, cronTask.ID) {
		t.Fatal("cron result from a server outside cron cover must not update cron status")
	}
}

func TestRequestTaskSkipsCronCoverAllExcludedReporter(t *testing.T) {
	reporter := requestTaskSecurityServer(7, 200, "88888888-8888-8888-8888-888888888888")
	cronTask := requestTaskSecurityCron(42, 200, model.CronCoverAll, []uint64{reporter.ID})
	setupRequestTaskSecurityFixture(t, []*model.Server{reporter}, []*model.Cron{cronTask}, map[uint64]model.UserInfo{
		200: {Role: model.RoleMember},
	}, map[string]uint64{"reporter-secret": 200})

	runRequestTaskSecurityResult(t, "reporter-secret", reporter.UUID, cronTaskResult(cronTask.ID, true))

	if cronLastResult(t, cronTask.ID) {
		t.Fatal("cron result from a server excluded by CronCoverAll must not update cron status")
	}
}

func TestRequestTaskAllowsCronCoverAllReporter(t *testing.T) {
	reporter := requestTaskSecurityServer(7, 200, "99999999-9999-9999-9999-999999999999")
	cronTask := requestTaskSecurityCron(42, 200, model.CronCoverAll, []uint64{8})
	setupRequestTaskSecurityFixture(t, []*model.Server{reporter}, []*model.Cron{cronTask}, map[uint64]model.UserInfo{
		200: {Role: model.RoleMember},
	}, map[string]uint64{"reporter-secret": 200})

	runRequestTaskSecurityResult(t, "reporter-secret", reporter.UUID, cronTaskResult(cronTask.ID, true))

	if !cronLastResult(t, cronTask.ID) {
		t.Fatal("CronCoverAll reporter not in the exclusion list must update cron status")
	}
}

func TestRequestTaskPersistsCronFailureAfterTransportCancellation(t *testing.T) {
	reporter := requestTaskSecurityServer(7, 200, "99999999-9999-9999-9999-999999999998")
	cronTask := requestTaskSecurityCron(42, 200, model.CronCoverIgnoreAll, []uint64{reporter.ID})
	cronTask.LastResult = true
	setupRequestTaskSecurityFixture(t, []*model.Server{reporter}, []*model.Cron{cronTask}, map[uint64]model.UserInfo{
		200: {Role: model.RoleMember},
	}, map[string]uint64{"reporter-secret": 200})

	start := time.Now().Add(-time.Minute)
	cachedBefore, _ := singleton.CronShared.Get(cronTask.ID)
	stream := requestTaskSecurityAuthedStream("reporter-secret", reporter.UUID)
	ctx, cancel := context.WithCancel(stream.ctx)
	defer cancel()
	stream.ctx = ctx
	stream.results = []*pb.TaskResult{cronTaskResult(cronTask.ID, false)}
	stream.onResult = cancel // 已收到结果，取消只影响下一次接收。
	if err := NewNezhaHandler().RequestTask(stream); !errors.Is(err, context.Canceled) {
		t.Fatalf("RequestTask returned %v", err)
	}
	if cronLastResult(t, cronTask.ID) {
		t.Fatal("previous successful result persisted after failed execution")
	}
	cached, found := singleton.CronShared.Get(cronTask.ID)
	if !found || cached.LastResult || cached.LastExecutedAt.Before(start) || cachedBefore == cached || !cachedBefore.LastResult {
		t.Fatalf("in-memory result was not published as an independent snapshot: %+v", cached)
	}
}

func TestRequestTaskPersistenceErrorSeparatesShutdownFromHistory(t *testing.T) {
	reporter := requestTaskSecurityServer(7, 200, "99999999-9999-9999-9999-999999999997")
	task := requestTaskSecurityCron(42, 200, model.CronCoverIgnoreAll, []uint64{reporter.ID})
	setupRequestTaskSecurityFixture(t, []*model.Server{reporter}, []*model.Cron{task}, map[uint64]model.UserInfo{
		200: {Role: model.RoleMember},
	}, map[string]uint64{"reporter-secret": 200})

	handler := NewNezhaHandler()
	var writeErr error
	const callback = "test:cron_result_persistence_failure"
	if err := singleton.DB.Callback().Update().Before("gorm:update").Register(callback, func(tx *gorm.DB) {
		if tx.Statement.Table == "crons" && writeErr != nil {
			_ = tx.AddError(writeErr)
		}
	}); err != nil {
		t.Fatal(err)
	}
	defer singleton.DB.Callback().Update().Remove(callback)

	var logs bytes.Buffer
	previousLog := log.Writer()
	defer log.SetOutput(previousLog)
	log.SetOutput(&logs)

	report := func() {
		t.Helper()
		stream := requestTaskSecurityAuthedStream("reporter-secret", reporter.UUID)
		stream.results = []*pb.TaskResult{cronTaskResult(task.ID, true)}
		if err := handler.RequestTask(stream); !errors.Is(err, context.Canceled) {
			t.Fatalf("RequestTask returned %v", err)
		}
	}
	historical := errors.New("historical cron write failed")
	writeErr = historical
	report()
	if err := handler.PersistenceError(); !errors.Is(err, historical) {
		t.Fatalf("before shutdown: %v", err)
	}

	handler.BeginShutdown()
	writeErr = nil
	report()
	if err := handler.PersistenceError(); err != nil || !cronLastResult(t, task.ID) {
		t.Fatalf("historical failure blocked a clean shutdown: %v", err)
	}
	log.SetOutput(previousLog) // 先解除捕获，再读取缓冲，避免并发日志写入。
	if got := logs.String(); !strings.Contains(got, "historical RPC persistence") || !strings.Contains(got, historical.Error()) {
		t.Fatalf("missing historical warning: %s", got)
	}

	current := errors.New("shutdown cron write failed")
	writeErr = current
	report()
	handler.BeginShutdown() // 重复调用不能清掉已经记录的排空错误。
	if err := handler.PersistenceError(); !errors.Is(err, current) || errors.Is(err, historical) {
		t.Fatalf("during shutdown: %v", err)
	}
}

func TestTransferAuthPersistenceFailureAfterGlobalCutoff(t *testing.T) {
	for _, rollback := range []bool{false, true} {
		name := "MarkVerified"
		if rollback {
			name = "MarkRevertDelivered"
		}
		t.Run(name, func(t *testing.T) {
			singleton.ResetDashboardShutdownForTest()
			defer singleton.ResetDashboardShutdownForTest()
			reporter := requestTaskSecurityServer(7, 100, "99999999-9999-9999-9999-999999999996")
			setupApplyConfigAuthzFixture(t, []*model.Server{reporter}, map[uint64]model.UserInfo{
				100: {Role: model.RoleMember},
				200: {Role: model.RoleMember},
			}, map[string]uint64{})
			transfer := initiateAndRegisterPendingTransfer(t, reporter.ID, 100, 200, 100)
			secret := transfer.HandshakeSecret
			if rollback {
				_, err := singleton.ServerTransferShared.Cancel(transfer.ID)
				require.NoError(t, err)
				secret = transfer.RevertHandshakeSecret
			}

			handler := NewNezhaHandler()
			previous := NezhaHandlerSingleton
			NezhaHandlerSingleton = handler
			defer func() { NezhaHandlerSingleton = previous }()
			db := singleton.DB
			require.NoError(t, db.Exec(`CREATE TRIGGER fail_transfer_auth BEFORE UPDATE ON server_transfers
				BEGIN SELECT RAISE(ABORT, 'fixture transfer auth write failed'); END`).Error)
			entered, release, returned := make(chan struct{}), make(chan struct{}), make(chan struct{})
			unblock := sync.OnceFunc(func() { close(release) })
			require.NoError(t, db.Callback().Update().Before("gorm:update").Register("test:pause_transfer_auth_write", func(tx *gorm.DB) {
				if tx.Statement.Table == "server_transfers" {
					close(entered)
					<-release
				}
			}))
			var id uint64
			var authErr error
			go func() {
				defer close(returned)
				id, authErr = handler.Auth.Check(requestTaskSecurityAuthedStream(secret, reporter.UUID).Context())
			}()
			defer func() {
				unblock()
				<-returned
			}()
			ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
			defer cancel()
			select {
			case <-entered:
			case <-ctx.Done():
				t.Fatal("transfer auth did not reach its SQLite write")
			}
			singleton.BeginDashboardShutdown() // 不调用 handler.BeginShutdown，验证共用分界。
			unblock()
			select {
			case <-returned:
			case <-ctx.Done():
				t.Fatal("transfer auth did not finish after the write failed")
			}
			if rollback {
				require.NoError(t, authErr, "认证结果不变，但本次停机必须反映回滚确认写入失败")
				require.Equal(t, reporter.ID, id)
			} else {
				require.Equal(t, codes.Unauthenticated, status.Code(authErr))
				require.Zero(t, id)
			}
			require.ErrorContains(t, handler.PersistenceError(), name)
			require.ErrorContains(t, handler.PersistenceError(), "fixture transfer auth write failed")
			var stored model.ServerTransfer
			require.NoError(t, db.First(&stored, transfer.ID).Error)
			require.Nil(t, stored.AckedAt)
		})
	}
}

func TestTransferAfterSourceDeletionKeepsPreviousRPCIdentity(t *testing.T) {
	const ownerA, ownerB, ownerC = uint64(100), uint64(200), uint64(300)
	const secretB, secretC = "fixture-source-b", "fixture-target-c"
	for _, scenario := range []string{"send interrupted", "late rejection", "confirmed by reconnect"} {
		t.Run(scenario, func(t *testing.T) {
			reporter := requestTaskSecurityServer(7, ownerA, "99999999-9999-9999-9999-999999999989")
			other := requestTaskSecurityServer(8, ownerC, "99999999-9999-9999-9999-999999999990")
			setupApplyConfigAuthzFixture(t, []*model.Server{reporter, other}, map[uint64]model.UserInfo{
				ownerA: {Role: model.RoleMember},
				ownerB: {Role: model.RoleMember, AgentSecret: secretB},
				ownerC: {Role: model.RoleMember, AgentSecret: secretC},
			}, map[string]uint64{secretB: ownerB, secretC: ownerC})
			require.NoError(t, singleton.DB.AutoMigrate(&model.Cron{}, &model.Transfer{}, &model.ServerGroupServer{}))
			oldCron := singleton.CronShared
			singleton.CronShared = singleton.NewCronClass()
			defer func() { singleton.CronShared.Close(); singleton.CronShared = oldCron }()

			handler := NewNezhaHandler()
			assertAuth := func(secret string) {
				t.Helper()
				id, err := handler.Auth.Check(requestTaskSecurityAuthedStream(secret, reporter.UUID).Context())
				require.NoError(t, err)
				require.Equal(t, reporter.ID, id)
			}
			assertDenied := func(secret, uuid string) {
				t.Helper()
				id, err := handler.Auth.Check(requestTaskSecurityAuthedStream(secret, uuid).Context())
				require.Equal(t, codes.Unauthenticated, status.Code(err))
				require.Zero(t, id)
			}
			first := initiateAndRegisterPendingTransfer(t, reporter.ID, ownerA, ownerB, ownerA)
			assertAuth(first.HandshakeSecret) // 通过真实鉴权路径验证 H1。
			second := initiateAndRegisterPendingTransfer(t, reporter.ID, ownerB, ownerC, ownerB)
			server, ok := singleton.ServerShared.Get(reporter.ID)
			require.True(t, ok)
			var sends int
			sender := &requestTaskSecurityStream{onSend: func(task *pb.Task) {
				require.Equal(t, second.ID, task.GetId())
				require.EqualValues(t, model.TaskTypeServerTransferApply, task.GetType())
				sends++
			}}
			if scenario == "send interrupted" {
				sender.sendErr = errors.New("fixture transfer send interrupted")
			}
			server.SetTaskStream(sender)
			singleton.ServerTransferShared.PushIfOnline(second)
			require.Equal(t, 1, sends)
			require.NoError(t, singleton.OnUserDelete([]uint64{ownerB}, fmt.Errorf))

			assertAuth(first.HandshakeSecret) // 不确定 H2 是否送达，H1 仍是长期凭据。
			assertDenied(secretB, reporter.UUID)
			require.Equal(t, ownerC, server.GetUserID())
			assertState := func(want model.ServerTransferStatus, lastError string, acked bool) {
				t.Helper()
				var row model.ServerTransfer
				require.NoError(t, singleton.DB.First(&row, second.ID).Error)
				require.Equal(t, want, row.Status)
				require.Equal(t, lastError, row.LastError)
				require.Equal(t, acked, row.AckedAt != nil)
				require.False(t, singleton.ServerTransferShared.HasPending(reporter.ID))
			}
			reload := func() {
				t.Helper()
				drained, err := singleton.ServerTransferShared.Shutdown(t.Context())
				require.NoError(t, err)
				require.True(t, drained)
				singleton.ServerShared = singleton.NewServerClass()
				singleton.ServerTransferShared = singleton.NewServerTransferClass()
			}
			const unconfirmed = "source user deleted; delivery unconfirmed"
			const retained = "source user deleted; previous credential retained"
			assertState(model.ServerTransferStatusCancelled, unconfirmed, false)
			assertDenied(second.HandshakeSecret, other.UUID)
			assertState(model.ServerTransferStatusCancelled, unconfirmed, false)

			if scenario == "late rejection" {
				result := &pb.TaskResult{Id: second.ID, Type: model.TaskTypeServerTransferApply, Data: "fixture rejected configuration"}
				foreign := requestTaskSecurityAuthedStream(secretC, other.UUID)
				foreign.results = []*pb.TaskResult{result}
				require.ErrorIs(t, handler.RequestTask(foreign), context.Canceled)
				assertState(model.ServerTransferStatusCancelled, unconfirmed, false)
				stream := requestTaskSecurityAuthedStream(first.HandshakeSecret, reporter.UUID)
				stream.results = []*pb.TaskResult{result}
				require.ErrorIs(t, handler.RequestTask(stream), context.Canceled)
				assertState(model.ServerTransferStatusCancelled, retained, false)
				assertDenied(second.HandshakeSecret, reporter.UUID)
				assertAuth(first.HandshakeSecret)
				reload()
				assertAuth(first.HandshakeSecret)
				assertDenied(second.HandshakeSecret, reporter.UUID)
				assertDenied(secretB, reporter.UUID)
				return
			}
			if scenario == "send interrupted" {
				reload()
				assertAuth(first.HandshakeSecret)
				assertDenied(secretB, reporter.UUID)
				assertState(model.ServerTransferStatusCancelled, unconfirmed, false)
			}
			assertAuth(second.HandshakeSecret) // 只有 H2 自己带来的 RPC 能确认。
			assertState(model.ServerTransferStatusVerified, "", true)
			assertDenied(first.HandshakeSecret, reporter.UUID)
			reload()
			assertAuth(second.HandshakeSecret)
			assertDenied(first.HandshakeSecret, reporter.UUID)
			assertDenied(secretB, reporter.UUID)
		})
	}
}

func TestTransferRPCReconnectsAcrossAnUnacknowledgedNextTransfer(t *testing.T) {
	const ownerA, ownerB, ownerC, ownerD = uint64(100), uint64(200), uint64(300), uint64(400)
	const deletedUserSecret = "fixture-cross-generation-source"
	const unconfirmed = "source user deleted; delivery unconfirmed"
	for _, scenario := range []string{
		"pending after runtime reconnect", "pending after rebuild", "forward ACK without H2",
		"rollback ACK without H2", "unacknowledged rollback after rebuild", "rollback ACK after wall clock reversal",
	} {
		t.Run(scenario, func(t *testing.T) {
			reporter := requestTaskSecurityServer(7, ownerA, "99999999-9999-9999-9999-999999999987")
			other := requestTaskSecurityServer(8, ownerD, "99999999-9999-9999-9999-999999999988")
			setupApplyConfigAuthzFixture(t, []*model.Server{reporter, other}, map[uint64]model.UserInfo{
				ownerA: {Role: model.RoleMember}, ownerB: {Role: model.RoleMember, AgentSecret: deletedUserSecret},
				ownerC: {Role: model.RoleMember}, ownerD: {Role: model.RoleMember},
			}, map[string]uint64{deletedUserSecret: ownerB})
			require.NoError(t, singleton.DB.AutoMigrate(&model.Cron{}, &model.Transfer{}, &model.ServerGroupServer{}))
			oldCron := singleton.CronShared
			singleton.CronShared = singleton.NewCronClass()
			defer func() { singleton.CronShared.Close(); singleton.CronShared = oldCron }()
			defer func() { _, _ = singleton.ServerTransferShared.Shutdown(context.Background()) }()

			handler := NewNezhaHandler()
			check := func(secret string) {
				t.Helper()
				id, err := handler.Auth.Check(requestTaskSecurityAuthedStream(secret, reporter.UUID).Context())
				require.NoError(t, err)
				require.Equal(t, reporter.ID, id)
			}
			deny := func(secret, uuid string) {
				t.Helper()
				id, err := handler.Auth.Check(requestTaskSecurityAuthedStream(secret, uuid).Context())
				require.Equal(t, codes.Unauthenticated, status.Code(err))
				require.Zero(t, id)
			}
			state := func(id uint64, want model.ServerTransferStatus, acked bool) model.ServerTransfer {
				t.Helper()
				var row model.ServerTransfer
				require.NoError(t, singleton.DB.First(&row, id).Error)
				require.Equal(t, want, row.Status)
				require.Equal(t, acked, row.AckedAt != nil)
				return row
			}
			reload := func() {
				t.Helper()
				drained, err := singleton.ServerTransferShared.Shutdown(t.Context())
				require.NoError(t, err)
				require.True(t, drained)
				singleton.ServerShared = singleton.NewServerClass()
				singleton.ServerTransferShared = singleton.NewServerTransferClass()
			}
			reconnect := func(secret string, wantTransferID uint64, wantSecret string) {
				t.Helper()
				var sends int
				stream := requestTaskSecurityAuthedStream(secret, reporter.UUID)
				stream.onSend = func(task *pb.Task) {
					sends++
					require.Equal(t, wantTransferID, task.GetId())
					require.EqualValues(t, model.TaskTypeServerTransferApply, task.GetType())
					var cfg map[string]string
					require.NoError(t, json.Unmarshal([]byte(task.GetData()), &cfg))
					require.True(t, cfg["client_secret"] == wantSecret, "ApplyConfig must contain the expected node-specific credential")
				}
				require.ErrorIs(t, handler.RequestTask(stream), context.Canceled)
				require.Equal(t, 1, sends)
			}

			first := initiateAndRegisterPendingTransfer(t, reporter.ID, ownerA, ownerB, ownerA)
			check(first.HandshakeSecret)
			second := initiateAndRegisterPendingTransfer(t, reporter.ID, ownerB, ownerC, ownerB)
			// 实际捕获下发的 H2；之后断线，不用 H2 做任何认证，模拟 Agent 已落盘。
			reconnect(first.HandshakeSecret, second.ID, second.HandshakeSecret)
			require.NoError(t, singleton.OnUserDelete([]uint64{ownerB}, fmt.Errorf))
			require.Equal(t, unconfirmed, state(second.ID, model.ServerTransferStatusCancelled, false).LastError)
			third, err := singleton.ServerTransferShared.InitiateExclusive(reporter.ID, ownerC, ownerD, ownerC)
			require.NoError(t, err)
			deny(second.HandshakeSecret, other.UUID)
			deny(deletedUserSecret, reporter.UUID)
			require.Equal(t, unconfirmed, state(second.ID, model.ServerTransferStatusCancelled, false).LastError)

			var currentSecret string
			switch scenario {
			case "forward ACK without H2":
				reconnect(first.HandshakeSecret, third.ID, third.HandshakeSecret)
				check(third.HandshakeSecret)
				state(third.ID, model.ServerTransferStatusVerified, true)
				currentSecret = third.HandshakeSecret
			case "rollback ACK after wall clock reversal":
				// 通过真实鉴权先确认 H2，再让写入 T3 回退 ACK 的墙钟倒退。
				reconnect(second.HandshakeSecret, third.ID, third.HandshakeSecret)
				h2 := state(second.ID, model.ServerTransferStatusVerified, true)
				state(third.ID, model.ServerTransferStatusPending, false)
				_, err := singleton.ServerTransferShared.Cancel(third.ID)
				require.NoError(t, err)
				reconnect(second.HandshakeSecret, third.ID, third.RevertHandshakeSecret)
				check(third.RevertHandshakeSecret)
				// ACK 由真实 RPC 产生；仅在隔离测试库把它的时间改为回拨后的值。
				ackAt := h2.AckedAt.Add(-20 * time.Minute)
				res := singleton.DB.Model(&model.ServerTransfer{}).Where("id = ? AND acked_at IS NOT NULL", third.ID).UpdateColumn("acked_at", ackAt)
				require.NoError(t, res.Error)
				require.EqualValues(t, 1, res.RowsAffected)
				r3 := state(third.ID, model.ServerTransferStatusCancelled, true)
				require.Greater(t, r3.ID, h2.ID)
				require.True(t, r3.AckedAt.Before(*h2.AckedAt), "the newer generation must have an earlier persisted ACK timestamp")
				currentSecret = third.RevertHandshakeSecret
			case "rollback ACK without H2", "unacknowledged rollback after rebuild":
				_, err := singleton.ServerTransferShared.Cancel(third.ID)
				require.NoError(t, err)
				state(third.ID, model.ServerTransferStatusCancelled, false)
				if scenario == "rollback ACK without H2" {
					reconnect(first.HandshakeSecret, third.ID, third.RevertHandshakeSecret)
					check(third.RevertHandshakeSecret)
					state(third.ID, model.ServerTransferStatusCancelled, true)
					currentSecret = third.RevertHandshakeSecret
				} else {
					reload()
					reconnect(second.HandshakeSecret, third.ID, third.RevertHandshakeSecret)
					state(second.ID, model.ServerTransferStatusVerified, true)
					state(third.ID, model.ServerTransferStatusCancelled, false)
					currentSecret = second.HandshakeSecret
				}
			default:
				if scenario == "pending after rebuild" {
					reload()
				}
				check(first.HandshakeSecret)
				reconnect(second.HandshakeSecret, third.ID, third.HandshakeSecret)
				state(second.ID, model.ServerTransferStatusVerified, true)
				deny(first.HandshakeSecret, reporter.UUID)
				pending, ok := singleton.ServerTransferShared.LookupPending(reporter.ID)
				require.True(t, ok)
				require.Equal(t, third.ID, pending.ID)
				state(third.ID, model.ServerTransferStatusPending, false)
				check(third.HandshakeSecret)
				state(third.ID, model.ServerTransferStatusVerified, true)
				currentSecret = third.HandshakeSecret
			}
			assertFinalIdentity := func() {
				t.Helper()
				check(currentSecret)
				deny(first.HandshakeSecret, reporter.UUID)
				deny(deletedUserSecret, reporter.UUID)
				if currentSecret != second.HandshakeSecret {
					deny(second.HandshakeSecret, reporter.UUID)
					_, unconfirmed := singleton.ServerTransferShared.LookupUnconfirmedDispatched(second.HandshakeSecret)
					_, verified := singleton.ServerTransferShared.LookupServerByVerifiedHandshakeSecret(second.HandshakeSecret)
					require.False(t, unconfirmed || verified, "H2 cannot return through either credential index after a newer ACK")
				}
				if scenario == "forward ACK without H2" || scenario == "rollback ACK without H2" {
					require.Equal(t, unconfirmed, state(second.ID, model.ServerTransferStatusCancelled, false).LastError,
						"a newer ACK, not a rewrite of T2, permanently closes the H2 recovery path")
				}
			}
			assertFinalIdentity()
			reload()
			assertFinalIdentity()
		})
	}
}

func TestAgentRegistrationPersistsAfterRequestCanceledDuringSQLiteWrite(t *testing.T) {
	const ownerID uint64 = 100
	setupApplyConfigAuthzFixture(t, nil, map[uint64]model.UserInfo{}, map[string]uint64{})
	owner := &model.User{Common: model.Common{ID: ownerID}, Username: "fixture-registration-owner", AgentSecret: "fixture-registration-secret"}
	require.NoError(t, singleton.DB.Create(owner).Error)
	singleton.OnUserUpdate(owner)
	ctx, cancel := context.WithCancel(requestTaskSecurityAuthedStream("fixture-registration-secret", "99999999-9999-9999-9999-999999999995").Context())
	defer cancel()
	require.NoError(t, singleton.DB.Callback().Create().After("gorm:begin_transaction").Before("gorm:create").Register("test:cancel_agent_registration", func(tx *gorm.DB) {
		if tx.Statement.Table == "servers" {
			cancel()
		}
	}))
	id, err := NewNezhaHandler().Auth.Check(ctx)
	require.ErrorIs(t, ctx.Err(), context.Canceled)
	require.NoError(t, err)
	stored, ok := singleton.ServerShared.Get(id)
	require.True(t, ok)
	require.Equal(t, ownerID, stored.GetUserID())
	var row model.Server
	require.NoError(t, singleton.DB.First(&row, id).Error)
	require.Equal(t, stored.UUID, row.UUID)
}

func TestAgentRegistrationRejectsDeletingOrMissingOwner(t *testing.T) {
	for _, scenario := range []string{"delete already marked", "registration already writing", "identity only in cache"} {
		t.Run(scenario, func(t *testing.T) {
			const unknownUUID = "99999999-9999-9999-9999-999999999994"
			owner := &model.User{Common: model.Common{ID: 200}, Username: "fixture-deleting-owner", AgentSecret: "fixture-deleting-secret"}
			setupRequestTaskSecurityFixture(t, nil, nil, map[uint64]model.UserInfo{}, map[string]uint64{})
			db := singleton.DB
			require.NoError(t, db.AutoMigrate(&model.User{}, &model.Transfer{}, &model.ServerGroupServer{}, &model.ServerTransfer{}))
			if scenario != "identity only in cache" {
				require.NoError(t, db.Create(owner).Error)
			}
			singleton.OnUserUpdate(owner)
			previousTransfers := singleton.ServerTransferShared
			transfers := singleton.NewServerTransferClass()
			singleton.ServerTransferShared = transfers
			defer func() {
				_, _ = transfers.Shutdown(context.Background())
				singleton.ServerTransferShared = previousTransfers
			}()

			ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
			defer cancel()
			registrationCtx := metadata.NewIncomingContext(ctx, metadata.Pairs("client_secret", owner.AgentSecret, "client_uuid", unknownUUID))
			var id uint64
			var authErr error
			if scenario == "identity only in cache" {
				id, authErr = NewNezhaHandler().Auth.Check(registrationCtx)
			} else {
				marked, releaseDelete := make(chan struct{}), make(chan struct{})
				allowDelete := sync.OnceFunc(func() { close(releaseDelete) })
				observeDelete := sync.OnceFunc(func() { close(marked); <-releaseDelete })
				// Raw 查询回调在尝试取连接前看到删用户清扫，即使 Agent 事务持有唯一连接。
				require.NoError(t, db.Callback().Query().Before("gorm:query").Register("test:agent_registration_observe_delete", func(tx *gorm.DB) {
					if _, ok := tx.Statement.Dest.(*[]model.ServerTransfer); ok {
						observeDelete()
					}
				}))
				enteredWrite, releaseWrite := make(chan struct{}), make(chan struct{})
				allowWrite := sync.OnceFunc(func() { close(releaseWrite) })
				if scenario == "registration already writing" {
					require.NoError(t, db.Callback().Create().After("gorm:create").Register("test:agent_registration_pause_after_insert", func(tx *gorm.DB) {
						if _, ok := tx.Statement.Dest.(*model.Server); ok && tx.Error == nil {
							close(enteredWrite)
							<-releaseWrite
						}
					}))
				}
				startAuth := func() <-chan struct{} {
					done := make(chan struct{})
					go func() {
						defer close(done)
						id, authErr = NewNezhaHandler().Auth.Check(registrationCtx)
					}()
					return done
				}
				wait := func(ch <-chan struct{}, label string) {
					t.Helper()
					select {
					case <-ch:
					case <-ctx.Done():
						t.Fatal(label)
					}
				}
				var authDone <-chan struct{}
				if scenario == "registration already writing" {
					authDone = startAuth()
					defer func() { allowWrite(); <-authDone }()
					wait(enteredWrite, "registration did not enter its SQLite write")
				}
				deleteDone := make(chan error, 1)
				go func() { deleteDone <- singleton.OnUserDelete([]uint64{owner.ID}, fmt.Errorf) }()
				defer func() { allowDelete(); allowWrite(); <-deleteDone }()
				wait(marked, "delete did not mark the owner before entering SQLite")
				require.True(t, singleton.IsUserDeleting(owner.ID))
				require.False(t, singleton.IsUserActive(owner.ID))
				if authDone == nil {
					authDone = startAuth()
					defer func() { allowDelete(); <-authDone }()
				}
				allowWrite()
				wait(authDone, "registration did not reject the marked owner")
				var orphan int64
				require.NoError(t, db.Model(&model.Server{}).Where("uuid = ?", unknownUUID).Count(&orphan).Error)
				require.Zero(t, orphan, "registration must roll back before deletion is allowed to clean up")
				allowDelete()
				select {
				case err := <-deleteDone:
					deleteDone <- err // teardown always joins the worker.
					require.NoError(t, err)
				case <-ctx.Done():
					t.Fatal("user deletion did not finish")
				}
				require.False(t, singleton.IsUserDeleting(owner.ID))
			}
			require.Equal(t, codes.Unauthenticated, status.Code(authErr))
			require.Zero(t, id)
			_, published := singleton.ServerShared.UUIDToID(unknownUUID)
			require.False(t, published)
			var count int64
			require.NoError(t, db.Model(&model.Server{}).Where("uuid = ?", unknownUUID).Count(&count).Error)
			require.Zero(t, count)
		})
	}
}

func TestAgentRegistrationAllowsLegacyUserZeroWithoutUserRow(t *testing.T) {
	const serverUUID = "99999999-9999-9999-9999-999999999993"
	setupApplyConfigAuthzFixture(t, nil, nil, map[string]uint64{"fixture-global-agent": 0})
	id, err := NewNezhaHandler().Auth.Check(requestTaskSecurityAuthedStream("fixture-global-agent", serverUUID).Context())
	require.NoError(t, err)
	var server model.Server
	require.NoError(t, singleton.DB.First(&server, id).Error)
	require.Equal(t, serverUUID, server.UUID)
	require.Zero(t, server.GetUserID())
}

func TestRequestTaskAllowsCronResultForCoveredOwnerServer(t *testing.T) {
	reporter := requestTaskSecurityServer(7, 200, "33333333-3333-3333-3333-333333333333")
	cronTask := requestTaskSecurityCron(42, 200, model.CronCoverIgnoreAll, []uint64{reporter.ID})
	setupRequestTaskSecurityFixture(t, []*model.Server{reporter}, []*model.Cron{cronTask}, map[uint64]model.UserInfo{
		200: {Role: model.RoleMember},
	}, map[string]uint64{"reporter-secret": 200})

	runRequestTaskSecurityResult(t, "reporter-secret", reporter.UUID, cronTaskResult(cronTask.ID, true))

	if !cronLastResult(t, cronTask.ID) {
		t.Fatal("covered owner cron result must update cron status")
	}
}

func TestRequestTaskAllowsCronResultForCoveredAdminOwnedCron(t *testing.T) {
	reporter := requestTaskSecurityServer(7, 200, "44444444-4444-4444-4444-444444444444")
	cronTask := requestTaskSecurityCron(42, 1, model.CronCoverIgnoreAll, []uint64{reporter.ID})
	setupRequestTaskSecurityFixture(t, []*model.Server{reporter}, []*model.Cron{cronTask}, map[uint64]model.UserInfo{
		1:   {Role: model.RoleAdmin},
		200: {Role: model.RoleMember},
	}, map[string]uint64{"reporter-secret": 200})

	runRequestTaskSecurityResult(t, "reporter-secret", reporter.UUID, cronTaskResult(cronTask.ID, true))

	if !cronLastResult(t, cronTask.ID) {
		t.Fatal("covered admin-owned cron result must update cron status")
	}
}

func TestRequestTaskSkipsAlertTriggerCronResultFromUntriggeredReporter(t *testing.T) {
	reporter := requestTaskSecurityServer(7, 200, "55555555-5555-5555-5555-555555555555")
	triggerServer := requestTaskSecurityServer(8, 200, "66666666-6666-6666-6666-666666666666")
	cronTask := requestTaskSecurityCron(42, 200, model.CronCoverAlertTrigger, nil)
	setupRequestTaskSecurityFixture(t, []*model.Server{reporter, triggerServer}, []*model.Cron{cronTask}, map[uint64]model.UserInfo{
		200: {Role: model.RoleMember},
	}, map[string]uint64{"reporter-secret": 200, "trigger-secret": 200})
	connectRequestTaskSecurityTaskStream(t, triggerServer.ID)
	singleton.CronTrigger(cronTask, triggerServer.ID)()

	runRequestTaskSecurityResult(t, "reporter-secret", reporter.UUID, cronTaskResult(cronTask.ID, true))

	if cronLastResult(t, cronTask.ID) {
		t.Fatal("alert-trigger cron result from a non-triggered server must not update cron status")
	}
}

func TestRequestTaskAllowsAlertTriggerCronResultForTriggeredReporter(t *testing.T) {
	reporter := requestTaskSecurityServer(7, 200, "77777777-7777-7777-7777-777777777777")
	cronTask := requestTaskSecurityCron(42, 200, model.CronCoverAlertTrigger, nil)
	setupRequestTaskSecurityFixture(t, []*model.Server{reporter}, []*model.Cron{cronTask}, map[uint64]model.UserInfo{
		200: {Role: model.RoleMember},
	}, map[string]uint64{"reporter-secret": 200})
	connectRequestTaskSecurityTaskStream(t, reporter.ID)
	singleton.CronTrigger(cronTask, reporter.ID)()

	runRequestTaskSecurityResult(t, "reporter-secret", reporter.UUID, cronTaskResult(cronTask.ID, true))

	if !cronLastResult(t, cronTask.ID) {
		t.Fatal("alert-trigger cron result from the triggered server must update cron status")
	}
}

func TestRequestTaskAllowsAlertTriggerCronResultReportedDuringSend(t *testing.T) {
	reporter := requestTaskSecurityServer(7, 200, "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa")
	cronTask := requestTaskSecurityCron(42, 200, model.CronCoverAlertTrigger, nil)
	setupRequestTaskSecurityFixture(t, []*model.Server{reporter}, []*model.Cron{cronTask}, map[uint64]model.UserInfo{
		200: {Role: model.RoleMember},
	}, map[string]uint64{"reporter-secret": 200})
	connectRequestTaskSecurityTaskStreamWithSendHook(t, reporter.ID, nil, func(task *pb.Task) {
		if task.GetId() != cronTask.ID {
			t.Fatalf("expected alert-trigger task %d, got %d", cronTask.ID, task.GetId())
		}
		runRequestTaskSecurityResult(t, "reporter-secret", reporter.UUID, cronTaskResult(cronTask.ID, true))
	})

	singleton.CronTrigger(cronTask, reporter.ID)()

	if !cronLastResult(t, cronTask.ID) {
		t.Fatal("alert-trigger cron result reported during Send must update cron status")
	}
}

func TestRequestTaskSkipsAlertTriggerCronResultAfterSendFailure(t *testing.T) {
	reporter := requestTaskSecurityServer(7, 200, "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb")
	cronTask := requestTaskSecurityCron(42, 200, model.CronCoverAlertTrigger, nil)
	setupRequestTaskSecurityFixture(t, []*model.Server{reporter}, []*model.Cron{cronTask}, map[uint64]model.UserInfo{
		200: {Role: model.RoleMember},
	}, map[string]uint64{"reporter-secret": 200})
	connectRequestTaskSecurityTaskStreamWithSendHook(t, reporter.ID, errors.New("send failed"), nil)
	singleton.CronTrigger(cronTask, reporter.ID)()

	runRequestTaskSecurityResult(t, "reporter-secret", reporter.UUID, cronTaskResult(cronTask.ID, true))

	if cronLastResult(t, cronTask.ID) {
		t.Fatal("alert-trigger cron result after failed dispatch must not update cron status")
	}
}

func TestRequestTaskClearsTaskStreamOnRecvError(t *testing.T) {
	reporter := requestTaskSecurityServer(7, 200, "cccccccc-cccc-cccc-cccc-cccccccccccc")
	setupRequestTaskSecurityFixture(t, []*model.Server{reporter}, nil, map[uint64]model.UserInfo{
		200: {Role: model.RoleMember},
	}, map[string]uint64{"reporter-secret": 200})

	stream := requestTaskSecurityAuthedStream("reporter-secret", reporter.UUID)
	err := NewNezhaHandler().RequestTask(stream)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("expected RequestTask to finish after Recv error, got %v", err)
	}

	server, ok := singleton.ServerShared.Get(reporter.ID)
	if !ok {
		t.Fatalf("server %d not found", reporter.ID)
	}
	if got := server.GetTaskStream(); got != nil {
		t.Fatalf("dead RequestTask stream must be cleared, got %T", got)
	}
}

func TestRequestTaskKeepsNewerTaskStreamOnOldRecvError(t *testing.T) {
	reporter := requestTaskSecurityServer(7, 200, "dddddddd-dddd-dddd-dddd-dddddddddddd")
	setupRequestTaskSecurityFixture(t, []*model.Server{reporter}, nil, map[uint64]model.UserInfo{
		200: {Role: model.RoleMember},
	}, map[string]uint64{"reporter-secret": 200})

	server, ok := singleton.ServerShared.Get(reporter.ID)
	if !ok {
		t.Fatalf("server %d not found", reporter.ID)
	}
	newer := &requestTaskSecurityStream{ctx: context.Background()}
	old := requestTaskSecurityAuthedStream("reporter-secret", reporter.UUID)
	old.onRecv = func() {
		server.SetTaskStream(newer)
	}

	err := NewNezhaHandler().RequestTask(old)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("expected RequestTask to finish after Recv error, got %v", err)
	}
	if got := server.GetTaskStream(); got != newer {
		t.Fatalf("old stream cleanup must keep newer stream, got %T", got)
	}
}

func setupRequestTaskSecurityFixture(t *testing.T, servers []*model.Server, crons []*model.Cron, users map[uint64]model.UserInfo, agentSecrets map[string]uint64) {
	t.Helper()

	originalDB := singleton.DB
	originalConf := singleton.Conf
	originalLoc := singleton.Loc
	originalLocalizer := singleton.Localizer
	originalNotification := singleton.NotificationShared
	originalServerShared := singleton.ServerShared
	originalServiceSentinel := singleton.ServiceSentinelShared
	originalCronShared := singleton.CronShared
	originalUserInfoMap := singleton.UserInfoMap
	originalAgentSecretToUserID := singleton.AgentSecretToUserId

	db, err := gorm.Open(sqlite.Open(":memory:"), &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	sqlDB, err := db.DB()
	if err != nil {
		t.Fatal(err)
	}
	sqlDB.SetMaxOpenConns(1)

	singleton.DB = db
	singleton.Conf = &singleton.ConfigClass{Config: &model.Config{}}
	singleton.Loc = time.UTC
	singleton.Localizer = i18n.NewLocalizer("en_US", "nezha", "translations", i18n.Translations)
	singleton.NotificationShared = singleton.NewEmptyNotificationClassForTest()
	if err := singleton.DB.AutoMigrate(model.Server{}, model.Cron{}); err != nil {
		t.Fatal(err)
	}
	for _, server := range servers {
		if err := singleton.DB.Create(server).Error; err != nil {
			t.Fatal(err)
		}
	}
	for _, cronTask := range crons {
		if err := singleton.DB.Create(cronTask).Error; err != nil {
			t.Fatal(err)
		}
	}

	singleton.UserLock.Lock()
	singleton.UserInfoMap = users
	singleton.AgentSecretToUserId = agentSecrets
	singleton.UserLock.Unlock()
	singleton.ServerShared = singleton.NewServerClass()
	singleton.CronShared = singleton.NewCronClass()

	t.Cleanup(func() {
		singleton.CronShared.Close()
		_ = sqlDB.Close()
		singleton.DB = originalDB
		singleton.Conf = originalConf
		singleton.Loc = originalLoc
		singleton.Localizer = originalLocalizer
		singleton.NotificationShared = originalNotification
		singleton.ServiceSentinelShared = originalServiceSentinel
		singleton.ServerShared = originalServerShared
		singleton.CronShared = originalCronShared
		singleton.UserLock.Lock()
		singleton.UserInfoMap = originalUserInfoMap
		singleton.AgentSecretToUserId = originalAgentSecretToUserID
		singleton.UserLock.Unlock()
	})
}

func requestTaskSecurityServer(id, userID uint64, uuid string) *model.Server {
	return &model.Server{
		Common: model.Common{ID: id, UserID: userID},
		UUID:   uuid,
		Name:   "request-task-security-server",
	}
}

func requestTaskSecurityCron(id, userID uint64, cover uint8, servers []uint64) *model.Cron {
	return &model.Cron{
		Common:    model.Common{ID: id, UserID: userID},
		Name:      "request-task-security-cron",
		Command:   "id",
		Scheduler: "@every 1h",
		Cover:     cover,
		Servers:   servers,
	}
}

func cronTaskResult(cronID uint64, successful bool) *pb.TaskResult {
	return &pb.TaskResult{
		Id:         cronID,
		Type:       model.TaskTypeCommand,
		Delay:      1,
		Data:       "cron result",
		Successful: successful,
	}
}

func connectRequestTaskSecurityTaskStream(t *testing.T, serverID uint64) {
	t.Helper()

	connectRequestTaskSecurityTaskStreamWithSendHook(t, serverID, nil, nil)
}

func connectRequestTaskSecurityTaskStreamWithSendHook(t *testing.T, serverID uint64, sendErr error, onSend func(*pb.Task)) {
	t.Helper()

	server, ok := singleton.ServerShared.Get(serverID)
	if !ok {
		t.Fatalf("server %d not found", serverID)
	}
	server.SetTaskStream(&requestTaskSecurityStream{ctx: context.Background(), sendErr: sendErr, onSend: onSend})
}

func runRequestTaskSecurityResult(t *testing.T, secret string, uuid string, result *pb.TaskResult) {
	t.Helper()

	stream := requestTaskSecurityAuthedStream(secret, uuid)
	stream.results = []*pb.TaskResult{result}
	err := NewNezhaHandler().RequestTask(stream)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("expected RequestTask to finish after test result, got %v", err)
	}
}

func requestTaskSecurityAuthedStream(secret string, uuid string) *requestTaskSecurityStream {
	return &requestTaskSecurityStream{
		ctx: metadata.NewIncomingContext(context.Background(), metadata.Pairs(
			"client_secret", secret,
			"client_uuid", uuid,
		)),
	}
}

func cronLastResult(t *testing.T, cronID uint64) bool {
	t.Helper()

	var cronTask model.Cron
	if err := singleton.DB.First(&cronTask, cronID).Error; err != nil {
		t.Fatal(err)
	}
	return cronTask.LastResult
}
