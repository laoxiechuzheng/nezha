package main

import (
	"context"
	"errors"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/robfig/cron/v3"
	"github.com/stretchr/testify/require"
	"gorm.io/driver/sqlite"
	"gorm.io/gorm"

	"github.com/nezhahq/nezha/cmd/dashboard/controller"
	"github.com/nezhahq/nezha/model"
	"github.com/nezhahq/nezha/pkg/tsdb"
	pb "github.com/nezhahq/nezha/proto"
	"github.com/nezhahq/nezha/service/singleton"
)

// 真正的 flush 会永久关闭进程级告警 stop channel（包括尚未启动告警时）。
// 使用真存储或审计的用例在独立进程执行，避免污染后续用例及重复运行。
func runDashboardInChild(t *testing.T) bool {
	t.Helper()
	const childEnv = "NEZHA_TEST_DASHBOARD_SHUTDOWN_CHILD"
	if os.Getenv(childEnv) == t.Name() {
		return true
	}
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^"+regexp.QuoteMeta(t.Name())+"$", "-test.v")
	cmd.Env = append(os.Environ(), childEnv+"="+t.Name())
	output, err := cmd.CombinedOutput()
	require.NoError(t, err, "storage test child: %s", output)
	return false
}

func TestDashboardStorageFlushPersistsBufferedTSDB(t *testing.T) {
	if !runDashboardInChild(t) {
		return
	}
	previousTSDB, previousServers := singleton.TSDBShared, singleton.ServerShared
	previousCron, previousSentinel, previousSweep := singleton.CronShared, singleton.ServiceSentinelShared, singleton.ServerTransferShared
	ownerIDs, allIDs, isAdmin := model.OwnerServerIDsLookup, model.AllServerIDsLookup, model.OwnerIsAdminLookup
	singleton.ServerShared = singleton.NewEmptyServerClassForTest()
	singleton.CronShared, singleton.ServiceSentinelShared, singleton.ServerTransferShared = nil, nil, nil
	t.Cleanup(func() {
		singleton.TSDBShared, singleton.ServerShared = previousTSDB, previousServers
		singleton.CronShared, singleton.ServiceSentinelShared, singleton.ServerTransferShared = previousCron, previousSentinel, previousSweep
		model.OwnerServerIDsLookup, model.AllServerIDsLookup, model.OwnerIsAdminLookup = ownerIDs, allIDs, isAdmin
	})
	config := &tsdb.Config{
		DataPath: filepath.Join(t.TempDir(), "dashboard-tsdb"), RetentionDays: 1,
		MaxMemoryMB: 32, WriteBufferSize: 1000, WriteBufferFlushInterval: time.Hour,
	}
	db, err := tsdb.Open(config)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	singleton.TSDBShared = db
	if err := db.WriteServerMetrics(&tsdb.ServerMetrics{ServerID: 1, Timestamp: time.Now(), CPU: 37}); err != nil {
		t.Fatal(err)
	}

	if err := flushDashboardStorage(testDashboardBudget, dashboardProducersStopped{http: true}); err == nil || db.IsClosed() {
		t.Fatalf("storage with live RPC: error=%v, closed=%t", err, db.IsClosed())
	}
	if err := flushDashboardStorage(testDashboardBudget, dashboardProducersStopped{rpc: true}); err == nil || db.IsClosed() {
		t.Fatalf("storage with live HTTP handler: error=%v, closed=%t", err, db.IsClosed())
	}
	if err := flushDashboardStorage(testDashboardBudget, dashboardProducersStopped{http: true, rpc: true}); err != nil || !db.IsClosed() {
		t.Fatalf("storage after joined RPC: error=%v, closed=%t", err, db.IsClosed())
	}

	reopened, err := tsdb.Open(config)
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	points, err := reopened.QueryServerMetrics(1, tsdb.MetricServerCPU, tsdb.Period6Hours)
	if err != nil || len(points) != 1 || points[0].Value != 37 {
		t.Fatalf("reopened TSDB lost buffered sample: %v, error=%v", points, err)
	}
}

func TestDashboardStorageDrainsRunningCronBeforeFinalWrites(t *testing.T) {
	if !runDashboardInChild(t) {
		return
	}
	for _, tc := range []struct {
		name      string
		hard      bool
		failWrite bool
	}{
		{name: "soft deadline only"},
		{name: "hard deadline", hard: true},
		{name: "service report persistence failed", failWrite: true},
		{name: "service report exceeded hard deadline", hard: true, failWrite: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			work := t.TempDir()
			db, err := gorm.Open(sqlite.Open(filepath.Join(work, "fixture.sqlite")), &gorm.Config{})
			require.NoError(t, err)
			sqlDB, err := db.DB()
			require.NoError(t, err)
			defer sqlDB.Close()
			require.NoError(t, db.AutoMigrate(&model.Cron{}, &model.Transfer{}, &model.Service{}, &model.ServiceHistory{}))
			require.NoError(t, db.Create(&model.Cron{Common: model.Common{ID: 9}, Name: "shutdown-fixture"}).Error)
			if tc.failWrite {
				require.NoError(t, db.Create(&model.Service{
					Common: model.Common{ID: 33}, Type: model.TaskTypeTCPPing, Duration: 3600,
					Cover: model.ServiceCoverIgnoreAll, SkipServers: map[uint64]bool{72: true},
				}).Error)
				require.NoError(t, db.Exec(`CREATE TRIGGER fail_service_history BEFORE INSERT ON service_histories
					BEGIN SELECT RAISE(ABORT, 'fixture service history SQLite insert failed'); END`).Error)
			}
			config := &tsdb.Config{DataPath: filepath.Join(work, "metrics"), RetentionDays: 1,
				MaxMemoryMB: 32, WriteBufferSize: 1000, WriteBufferFlushInterval: time.Hour}
			metrics, err := tsdb.Open(config)
			require.NoError(t, err)
			defer metrics.Close()

			previousDB, previousTSDB, previousServers, previousLoc := singleton.DB, singleton.TSDBShared, singleton.ServerShared, singleton.Loc
			previousCron, previousSentinel, previousSweep := singleton.CronShared, singleton.ServiceSentinelShared, singleton.ServerTransferShared
			ownerIDs, allIDs, isAdmin := model.OwnerServerIDsLookup, model.AllServerIDsLookup, model.OwnerIsAdminLookup
			singleton.ResetDashboardShutdownForTest()
			defer singleton.ResetDashboardShutdownForTest()
			defer func() {
				singleton.DB, singleton.TSDBShared, singleton.ServerShared, singleton.Loc = previousDB, previousTSDB, previousServers, previousLoc
				singleton.CronShared, singleton.ServiceSentinelShared, singleton.ServerTransferShared = previousCron, previousSentinel, previousSweep
				model.OwnerServerIDsLookup, model.AllServerIDsLookup, model.OwnerIsAdminLookup = ownerIDs, allIDs, isAdmin
			}()
			scheduler := &singleton.CronClass{Cron: cron.New(cron.WithSeconds())}
			singleton.DB, singleton.TSDBShared = db, metrics
			singleton.CronShared, singleton.ServiceSentinelShared, singleton.ServerTransferShared = scheduler, nil, nil
			singleton.ServerShared = singleton.NewEmptyServerClassForTest()
			const node = uint64(71)
			singleton.ServerShared.InsertForTest(&model.Server{Common: model.Common{ID: node},
				State: &model.HostState{NetInTransfer: 2600, NetOutTransfer: 1300}, PrevTransferInSnapshot: 1000, PrevTransferOutSnapshot: 500})

			entered, allowWrite := make(chan struct{}), make(chan struct{})
			jobFinished := make(chan error, 1)
			release := sync.OnceFunc(func() { close(allowWrite) })
			defer func() {
				release()
				scheduler.Close()
				singleton.ServiceSentinelShared.Close()
			}()
			if tc.failWrite {
				singleton.ServerShared.InsertForTest(&model.Server{Common: model.Common{ID: 72}})
				require.NoError(t, metrics.WriteServerMetrics(&tsdb.ServerMetrics{ServerID: node, Timestamp: time.Now(), CPU: 37}))
				singleton.Loc = time.UTC
				singleton.ServiceSentinelShared, err = singleton.NewServiceSentinel(make(chan *model.Service))
				require.NoError(t, err)
				require.NoError(t, db.Callback().Create().Before("gorm:create").Register("test:pause_service_history", func(tx *gorm.DB) {
					if _, ok := tx.Statement.Dest.(*model.ServiceHistory); ok {
						close(entered)
						<-allowWrite
					}
				}))
				require.True(t, singleton.ServiceSentinelShared.Dispatch(singleton.ReportData{Reporter: 72, Data: &pb.TaskResult{
					Id: 33, Type: model.TaskTypeTCPPing, Successful: true, Delay: 12.5,
				}}))
			} else {
				_, err = scheduler.AddFunc("@every 1s", sync.OnceFunc(func() {
					close(entered)
					<-allowWrite
					jobFinished <- errors.Join(scheduler.RecordResult(9, time.Now(), true), metrics.WriteServerMetrics(&tsdb.ServerMetrics{
						ServerID: node, Timestamp: time.Now(), CPU: 37,
					}))
				}))
				require.NoError(t, err)
				scheduler.Start()
			}
			dashboardTestWait(t, entered)

			softWarning := make(chan struct{})
			warned := sync.OnceFunc(func() { close(softWarning) })
			defer log.SetOutput(log.Writer())
			log.SetOutput(dashboardLogObserver(func(line string) {
				if strings.Contains(line, "Still waiting for dashboard Cron") {
					warned()
				}
			}))
			budget := dashboardShutdownBudget{network: time.Second, storage: 30 * time.Millisecond}
			if tc.hard {
				budget.storageHard = 90 * time.Millisecond
			}
			control := newTestDashboardControl()
			close(control.requests)
			restarted := make(chan struct{}, 1)
			done := make(chan struct{})
			var shutdownErr error
			go func() {
				defer close(done)
				shutdownErr = runDashboardLifecycle(&dashboardExternalStop{Context: t.Context()}, control, func() error {
					restarted <- struct{}{}
					return nil
				}, newDashboardTraffic(), singleton.BeginDashboardShutdown, func() {
					singleton.ServiceSentinelShared.BeginShutdown()
					scheduler.StopScheduling()
				}, noDashboardStreamError, flushDashboardStorage, budget, nil)
			}()
			defer func() {
				release()
				dashboardTestWait(t, done)
			}()

			assertNoExec := func() {
				t.Helper()
				select {
				case <-restarted:
					t.Fatal("exec ran before the accepted write completed successfully")
				default:
				}
			}
			assertNotFinalized := func() {
				t.Helper()
				require.True(t, singleton.IsDashboardShuttingDown(), "the shared cutoff must precede storage drain")
				require.False(t, metrics.IsClosed())
				var count int64
				require.NoError(t, db.Model(&model.Transfer{}).Count(&count).Error)
				require.Zero(t, count, "final SQLite transfer write ran while a background write was still active")
				assertNoExec()
			}
			if tc.hard {
				dashboardTestWait(t, done)
				require.ErrorIs(t, shutdownErr, context.DeadlineExceeded)
				require.ErrorIs(t, shutdownErr, errDashboardRestart)
				require.ErrorContains(t, shutdownErr, "dashboard storage not finalized")
				if tc.failWrite {
					require.ErrorContains(t, shutdownErr, "drain service reports")
					waiting, cancel := context.WithCancel(t.Context())
					cancel()
					drained, err := singleton.ServiceSentinelShared.Shutdown(waiting)
					require.False(t, drained)
					require.ErrorIs(t, err, context.Canceled)
				} else {
					require.ErrorContains(t, shutdownErr, "drain dashboard cron")
				}
				assertNotFinalized()
				release()
				if !tc.failWrite {
					require.NoError(t, dashboardTestWait(t, jobFinished))
				}
				return
			}
			dashboardTestWait(t, softWarning)
			assertNotFinalized()
			select {
			case <-done:
				t.Fatalf("dashboard returned before the admitted write was released: %v", shutdownErr)
			case <-time.After(60 * time.Millisecond):
			}
			release()
			dashboardTestWait(t, done)
			if tc.failWrite {
				require.ErrorIs(t, shutdownErr, errDashboardRestart)
				require.ErrorContains(t, shutdownErr, "fixture service history SQLite insert failed")
				require.ErrorContains(t, shutdownErr, "drain service reports")
				assertNoExec()
			} else {
				require.NoError(t, dashboardTestWait(t, jobFinished))
				require.NoError(t, shutdownErr)
				dashboardTestWait(t, restarted)
				var storedCron model.Cron
				require.NoError(t, db.First(&storedCron, 9).Error)
				require.True(t, storedCron.LastResult)
				require.False(t, storedCron.LastExecutedAt.IsZero())
			}
			assertDashboardFinalData(t, db, metrics, config, node)
		})
	}
}

func startBlockedDashboardMCPAudit(t *testing.T, work string) (*gorm.DB, func()) {
	t.Helper()
	db, err := gorm.Open(sqlite.Open(filepath.Join(work, "fixture.sqlite")), &gorm.Config{})
	require.NoError(t, err)
	sqlDB, err := db.DB()
	require.NoError(t, err)
	t.Cleanup(func() { _ = sqlDB.Close() })
	require.NoError(t, db.AutoMigrate(&model.Transfer{}, &model.User{}, &model.APIToken{}, &model.WAF{}, &model.MCPAuditLog{}))
	user := model.User{Common: model.Common{ID: 100}, Username: "mcp-storage-fixture", Role: model.RoleMember}
	require.NoError(t, db.Create(&user).Error)
	const token = "nzp_mcp_storage_fixture"
	require.NoError(t, db.Create(&model.APIToken{UserID: user.ID, Name: "storage-fixture", TokenHash: model.HashAPIToken(token)}).Error)
	require.NoError(t, db.Exec(`CREATE TRIGGER fail_audit BEFORE INSERT ON mcp_audit_logs
		BEGIN SELECT RAISE(ABORT, 'fixture audit SQLite insert failed'); END`).Error)

	singleton.DB = db
	singleton.Conf = &singleton.ConfigClass{Config: &model.Config{JWTSecretKey: "mcp-storage-test-only", JWTTimeout: 1}}
	singleton.Conf.SetMCPEnabled(true)

	auditEntered, allowAudit := make(chan struct{}), make(chan struct{})
	releaseAudit := sync.OnceFunc(func() { close(allowAudit) })
	t.Cleanup(func() {
		releaseAudit()
		_, _ = controller.ShutdownMCPAudit(context.Background())
	})
	require.NoError(t, db.Callback().Create().Before("gorm:create").Register("test:pause_mcp_audit", func(tx *gorm.DB) {
		if _, ok := tx.Statement.Dest.(*model.MCPAuditLog); ok {
			close(auditEntered)
			<-allowAudit
		}
	}))

	webControl, err := controller.NewDashboardLifecycle(false)
	require.NoError(t, err)
	request := httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"meta.whoami"}}`))
	request.Header.Set("Authorization", "Bearer "+token)
	request.Header.Set("Content-Type", "application/json")
	response := httptest.NewRecorder()
	controller.ServeWeb(frontendDist, webControl).ServeHTTP(response, request)
	require.Equal(t, http.StatusOK, response.Code, "%s", response.Body.String())
	require.Contains(t, response.Body.String(), `"structuredContent"`)
	dashboardTestWait(t, auditEntered)
	return db, releaseAudit
}

func TestDashboardStorageFinalizesAfterMCPAuditFailure(t *testing.T) {
	if !runDashboardInChild(t) {
		return
	}
	work := t.TempDir()
	db, releaseAudit := startBlockedDashboardMCPAudit(t, work)
	config := &tsdb.Config{DataPath: filepath.Join(work, "metrics"), RetentionDays: 1,
		MaxMemoryMB: 32, WriteBufferSize: 1000, WriteBufferFlushInterval: time.Hour}
	metrics, err := tsdb.Open(config)
	require.NoError(t, err)
	defer metrics.Close()
	singleton.TSDBShared = metrics
	singleton.ServerShared = singleton.NewEmptyServerClassForTest()
	const node = uint64(71)
	singleton.ServerShared.InsertForTest(&model.Server{Common: model.Common{ID: node},
		State: &model.HostState{NetInTransfer: 2600, NetOutTransfer: 1300}, PrevTransferInSnapshot: 1000, PrevTransferOutSnapshot: 500})
	require.NoError(t, metrics.WriteServerMetrics(&tsdb.ServerMetrics{ServerID: node, Timestamp: time.Now(), CPU: 37}))

	control := newTestDashboardControl()
	close(control.requests)
	var restarted bool
	shutdownErr := runDashboardLifecycle(&dashboardExternalStop{Context: t.Context()}, control, func() error {
		restarted = true
		return nil
	}, newDashboardTraffic(), singleton.BeginDashboardShutdown, releaseAudit, noDashboardStreamError, flushDashboardStorage, testDashboardBudget, nil)

	require.ErrorIs(t, shutdownErr, errDashboardRestart)
	require.ErrorContains(t, shutdownErr, "drain MCP audit")
	require.ErrorContains(t, shutdownErr, "fixture audit SQLite insert failed")
	require.False(t, restarted, "exec ran after the MCP audit failed to persist")
	assertDashboardFinalData(t, db, metrics, config, node)
}

func assertDashboardFinalData(t *testing.T, db *gorm.DB, metrics *tsdb.TSDB, config *tsdb.Config, node uint64) {
	t.Helper()
	require.True(t, metrics.IsClosed(), "TSDB was not closed after all writers drained")
	var saved []model.Transfer
	require.NoError(t, db.Where("server_id = ?", node).Find(&saved).Error)
	require.Len(t, saved, 1)
	require.Equal(t, uint64(1600), saved[0].In)
	require.Equal(t, uint64(800), saved[0].Out)
	reopened, err := tsdb.Open(config)
	require.NoError(t, err)
	defer reopened.Close()
	points, err := reopened.QueryServerMetrics(node, tsdb.MetricServerCPU, tsdb.Period6Hours)
	require.NoError(t, err)
	require.Len(t, points, 1)
	require.Equal(t, float64(37), points[0].Value)
}
