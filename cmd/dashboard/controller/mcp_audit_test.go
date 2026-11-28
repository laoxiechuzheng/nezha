package controller

import (
	"bytes"
	"context"
	"crypto/sha256"
	"fmt"
	"log"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"

	"github.com/nezhahq/nezha/model"
	pb "github.com/nezhahq/nezha/proto"
	"github.com/nezhahq/nezha/service/singleton"
)

func resetAuditTestState(t *testing.T) {
	t.Helper()
	singleton.ResetDashboardShutdownForTest()
	ResetMCPAuditStateForTest()
	t.Cleanup(func() {
		_, _ = ShutdownMCPAudit(context.Background())
		ResetMCPAuditStateForTest()
		singleton.ResetDashboardShutdownForTest()
	})
}

func TestShutdownMCPAuditDrainsInFlightWrite(t *testing.T) {
	cleanup, _ := setupMCPTest(t)
	defer cleanup()
	mcpAuditSync = false
	db := singleton.DB

	entered := make(chan struct{})
	release := make(chan struct{})
	unblock := sync.OnceFunc(func() { close(release) })
	require.NoError(t, db.Callback().Create().Before("gorm:create").Register("test:block_mcp_audit", func(tx *gorm.DB) {
		if _, ok := tx.Statement.Dest.(*model.MCPAuditLog); ok {
			close(entered)
			<-release
		}
	}))

	enqueued := make(chan struct{})
	args := []byte(`{"example":"synthetic audit data"}`)
	go func() {
		defer close(enqueued)
		mcpAuditWrite(model.MCPAuditLog{Tool: "test.audit", ArgsPeek: "must not persist"}, args)
	}()
	defer func() {
		unblock()
		<-enqueued
		_, _ = ShutdownMCPAudit(context.Background())
	}()
	select {
	case <-entered:
	case <-time.After(2 * time.Second):
		t.Fatal("the audit did not reach the database write barrier")
	}
	select {
	case <-enqueued:
	case <-time.After(2 * time.Second):
		t.Fatal("mcpAuditWrite waited for the database write")
	}

	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Millisecond)
	defer cancel()
	drained, err := ShutdownMCPAudit(ctx)
	require.False(t, drained)
	require.ErrorIs(t, err, context.DeadlineExceeded)

	unblock()
	waitCtx, cancelWait := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancelWait()
	drained, err = ShutdownMCPAudit(waitCtx)
	require.True(t, drained)
	require.NoError(t, err)

	var saved model.MCPAuditLog
	require.NoError(t, db.First(&saved).Error)
	require.Equal(t, "test.audit", saved.Tool)
	require.Equal(t, fmt.Sprintf("%x", sha256.Sum256(args)), saved.ArgsHash)
	require.Empty(t, saved.ArgsPeek)
	require.False(t, saved.CreatedAt.IsZero())
}

func TestShutdownMCPAuditReportsInFlightSQLiteFailures(t *testing.T) {
	for _, synchronous := range []bool{false, true} {
		t.Run(fmt.Sprintf("sync=%t", synchronous), func(t *testing.T) {
			cleanup, _ := setupMCPTest(t)
			defer cleanup()
			resetAuditTestState(t)
			mcpAuditSync = false
			db := singleton.DB

			var logs bytes.Buffer
			previousLog := log.Writer()
			defer log.SetOutput(previousLog)
			log.SetOutput(&logs)
			require.NoError(t, db.Exec(`CREATE TRIGGER fail_audit BEFORE INSERT ON mcp_audit_logs
				BEGIN SELECT RAISE(ABORT, 'fixture audit write failed'); END`).Error)
			mcpAuditWriteSync(model.MCPAuditLog{Tool: "test.historical.audit"})
			drained, err := ShutdownMCPAudit(t.Context())
			require.True(t, drained)
			require.NoError(t, err)
			require.Contains(t, logs.String(), "historical MCP audit write failures")

			entered, release, returned := make(chan struct{}), make(chan struct{}), make(chan struct{})
			unblock := sync.OnceFunc(func() { close(release) })
			blockFirst := sync.OnceFunc(func() {
				close(entered)
				<-release
			})
			require.NoError(t, db.Callback().Create().Before("gorm:create").Register("test:pause_audit_write", func(tx *gorm.DB) {
				if _, ok := tx.Statement.Dest.(*model.MCPAuditLog); ok {
					blockFirst()
				}
			}))
			go func() {
				defer close(returned)
				entry := model.MCPAuditLog{Tool: "test.inflight.audit"}
				if synchronous {
					mcpAuditWriteSync(entry)
				} else {
					mcpAuditWrite(entry, nil)
				}
			}()
			defer func() {
				unblock()
				<-returned
				_, _ = ShutdownMCPAudit(context.Background())
			}()
			ctx, cancelWait := context.WithTimeout(t.Context(), 2*time.Second)
			defer cancelWait()
			select {
			case <-entered:
			case <-ctx.Done():
				t.Fatal("the audit did not reach the SQLite write")
			}
			singleton.BeginDashboardShutdown()
			short, cancel := context.WithCancel(ctx)
			cancel()
			drained, err = ShutdownMCPAudit(short)
			require.False(t, drained)
			require.ErrorIs(t, err, context.Canceled)
			unblock()
			drained, first := ShutdownMCPAudit(ctx)
			require.True(t, drained)
			require.ErrorContains(t, first, "fixture audit write failed")
			require.ErrorContains(t, first, "mcp audit write failed")
			require.NoError(t, db.Exec("DROP TRIGGER fail_audit").Error)
			require.NoError(t, db.Exec(`CREATE TRIGGER fail_audit_again BEFORE INSERT ON mcp_audit_logs
				BEGIN SELECT RAISE(ABORT, 'later audit failure'); END`).Error)
			mcpAuditWriteSync(model.MCPAuditLog{Tool: "test.later.failure"})
			drained, err = ShutdownMCPAudit(short)
			require.True(t, drained, "completion takes priority over cancellation")
			require.Same(t, first, err, "a later failure must not replace the first shutdown failure")
		})
	}
}

func TestBatchMoveStopsBeforeUnstartedEntries(t *testing.T) {
	for _, cause := range []string{"dashboard shutdown", "transfer stop", "request cancellation"} {
		t.Run(cause, func(t *testing.T) {
			singleton.ResetDashboardShutdownForTest()
			defer singleton.ResetDashboardShutdownForTest()
			c := newAdminValidationContext(t)
			require.NoError(t, singleton.DB.AutoMigrate(&model.ServerTransfer{}, &model.User{}))
			require.NoError(t, singleton.DB.Create(&model.User{
				Common: model.Common{ID: 200}, Username: "fixture-transfer-target", Role: model.RoleMember,
			}).Error)
			source := &model.User{
				Common: model.Common{ID: 100}, Username: "fixture-transfer-source", Role: model.RoleMember,
			}
			require.NoError(t, singleton.DB.Create(source).Error)
			singleton.UserLock.Lock()
			singleton.UserInfoMap[source.ID] = model.UserInfo{Role: source.Role, Username: source.Username, AgentSecret: source.AgentSecret}
			singleton.UserLock.Unlock()
			seedServer(t, 1, 100)
			seedServer(t, 2, 100)
			previousTransfers := singleton.ServerTransferShared
			transfers := singleton.NewServerTransferClass()
			singleton.ServerTransferShared = transfers
			defer func() {
				_, _ = transfers.Shutdown(context.Background())
				singleton.ServerTransferShared = previousTransfers
			}()
			requestCtx, cancelRequest := context.WithCancel(t.Context())
			defer cancelRequest()
			c.Request = httptest.NewRequestWithContext(requestCtx, http.MethodPost, "/batch-move/server", strings.NewReader(`{"ids":[1,2],"to_user":200}`))
			c.Request.Header.Set("Content-Type", "application/json")

			entered, release, returned := make(chan struct{}), make(chan struct{}), make(chan struct{})
			unblock := sync.OnceFunc(func() { close(release) })
			require.NoError(t, singleton.DB.Callback().Create().Before("gorm:create").Register("test:pause_first_transfer", func(tx *gorm.DB) {
				if tr, ok := tx.Statement.Dest.(*model.ServerTransfer); ok && tr.ServerID == 1 {
					close(entered)
					<-release
				}
			}))
			var results []model.BatchMoveServerResult
			var err error
			go func() {
				defer close(returned)
				results, err = batchMoveServer(c)
			}()
			defer func() {
				unblock()
				<-returned
			}()
			ctx, cancelWait := context.WithTimeout(t.Context(), 2*time.Second)
			defer cancelWait()
			select {
			case <-entered:
			case <-ctx.Done():
				t.Fatal("the first transfer did not enter its transaction")
			}
			switch cause {
			case "dashboard shutdown":
				singleton.BeginDashboardShutdown()
			case "transfer stop":
				transfers.Stop()
			case "request cancellation":
				cancelRequest()
			}
			unblock()
			select {
			case <-returned:
			case <-ctx.Done():
				t.Fatal("batch move did not return after releasing the first write")
			}
			require.ErrorIs(t, err, errServerTransferBatchInterrupted)
			require.Len(t, results, 1)
			require.Equal(t, model.BatchMoveServerResultPending, results[0].Status)
			var rows []model.ServerTransfer
			require.NoError(t, singleton.DB.Find(&rows).Error)
			require.Len(t, rows, 1)
			require.EqualValues(t, 1, rows[0].ServerID)
			require.Equal(t, rows[0].ID, results[0].TransferID)
			var first, second model.Server
			require.NoError(t, singleton.DB.First(&first, 1).Error)
			require.NoError(t, singleton.DB.First(&second, 2).Error)
			require.EqualValues(t, 200, first.GetUserID())
			require.EqualValues(t, 100, second.GetUserID())
		})
	}
}

type cronShutdownPermissionBarrier struct {
	*model.APIToken
	checks int
	pause  func()
}

func (t *cronShutdownPermissionBarrier) CanAccessServer(id uint64) bool {
	t.checks++
	if t.checks == 2 {
		// 第二次检查位于 HasPermission 之后的 PAT 派发范围校验。
		t.pause()
	}
	return t.APIToken.CanAccessServer(id)
}

type cronShutdownControllerStream struct {
	pb.NezhaService_RequestTaskServer
	count int
}

func (s *cronShutdownControllerStream) Send(*pb.Task) error {
	s.count++
	return nil
}

func TestManualTriggerCronRejectsCutoffDuringPermissionCheck(t *testing.T) {
	singleton.ResetDashboardShutdownForTest()
	defer singleton.ResetDashboardShutdownForTest()
	setupCronDispatchPATFixture(t)
	cronID := insertCronForDispatchTest(t, model.CronCoverIgnoreAll, []uint64{1})
	server, ok := singleton.ServerShared.Get(1)
	require.True(t, ok)
	stream := &cronShutdownControllerStream{}
	server.SetTaskStream(stream)

	token := &model.APIToken{ID: 1, UserID: 100}
	token.SetServerIDs([]uint64{1})
	path := "/api/v1/cron/" + strconv.FormatUint(cronID, 10) + "/manual"
	// 同一权限、Cron 和 stream 在健康状态确实能发送任务。
	before := httptest.NewRecorder()
	newCronDispatchRouter(t, token).ServeHTTP(before, httptest.NewRequest(http.MethodPost, path, nil))
	success, msg := decodeCommonResponseError(t, before.Body.Bytes())
	require.True(t, success, msg)
	require.Equal(t, 1, stream.count)
	stream.count = 0

	entered, release, returned := make(chan struct{}), make(chan struct{}), make(chan struct{})
	unblock := sync.OnceFunc(func() { close(release) })
	barrier := &cronShutdownPermissionBarrier{APIToken: token, pause: func() {
		close(entered)
		<-release
	}}
	router := newCronDispatchRouter(t, nil)
	// 使用实际处理器和响应包装器，只替换请求的权限访问器。
	router.POST("/test/cron/:id/manual", func(c *gin.Context) {
		c.Set(model.CtxKeyAPIToken, barrier)
		commonHandler(manualTriggerCron)(c)
	})
	after := httptest.NewRecorder()
	go func() {
		defer close(returned)
		router.ServeHTTP(after, httptest.NewRequest(http.MethodPost, "/test/cron/"+strconv.FormatUint(cronID, 10)+"/manual", nil))
	}()
	defer func() { unblock(); <-returned }()
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	select {
	case <-entered:
	case <-ctx.Done():
		t.Fatal("manual cron did not reach the post-permission dispatch boundary")
	}
	singleton.BeginDashboardShutdown()
	unblock()
	select {
	case <-returned:
	case <-ctx.Done():
		t.Fatal("manual cron did not return after shutdown cutoff")
	}
	success, msg = decodeCommonResponseError(t, after.Body.Bytes())
	require.False(t, success)
	require.Equal(t, singleton.ErrCronStopping.Error(), msg)
	require.Zero(t, stream.count, "no dispatch may start after cutoff")
}

func TestShutdownMCPAuditWithoutPendingWrites(t *testing.T) {
	resetAuditTestState(t)
	drained, err := ShutdownMCPAudit(nil)
	require.True(t, drained)
	require.NoError(t, err)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	drained, err = ShutdownMCPAudit(ctx)
	require.True(t, drained, "no pending writes take priority over cancellation")
	require.NoError(t, err)
}
