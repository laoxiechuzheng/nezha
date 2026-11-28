//go:build linux && !agentcompat

// 正式集成门禁必须用 CGO_ENABLED=1 和产品 go.mod 执行；无 cgo 只用于交叉编译校验。
package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"gorm.io/driver/sqlite"
	"gorm.io/gorm"

	"github.com/nezhahq/nezha/cmd/dashboard/controller"
	"github.com/nezhahq/nezha/model"
	"github.com/nezhahq/nezha/pkg/tsdb"
	pb "github.com/nezhahq/nezha/proto"
	"github.com/nezhahq/nezha/service/singleton"
)

const (
	dashboardUUIDIntegrationEnv = "NEZHA_TEST_UUID_RESTART_PROCESS"
	dashboardStorageWarnEnv     = "NEZHA_TEST_STORAGE_WARN_MS"
)

// Linux exec 以原参数再次进入这个测试子进程，执行同一个真实面板入口。
func TestDashboardUUIDRestartProcess(t *testing.T) {
	if os.Getenv(dashboardUUIDIntegrationEnv) != "1" {
		return
	}
	if raw := os.Getenv(dashboardStorageWarnEnv); raw != "" {
		ms, err := strconv.ParseInt(raw, 10, 64)
		require.NoError(t, err)
		require.Positive(t, ms)
		require.LessOrEqual(t, ms, int64((1<<63-1)/time.Millisecond), "storage warning overflows time.Duration")
		dashboardShutdownStorageWarn = time.Duration(ms) * time.Millisecond
	}
	// go test 已解析 test flags；保留原参数供下一代测试入口使用。
	main()
}

func TestDashboardUUIDRealRestart(t *testing.T) {
	const (
		oldUUID        = "510f8716-e917-4ec2-b038-db2770714587"
		agentKey       = "9afe73f920934112958a438073496593" // 仅用于合成夹具。
		nodeID         = uint64(71)
		cronID         = uint64(55)
		cronID2        = uint64(56)
		serviceID      = uint64(33)
		serviceMessage = "fixture-service-drain-barrier"
		serviceDelay   = 12.5
	)
	started := time.Now()
	ctx, cancel := context.WithTimeout(t.Context(), 90*time.Second)
	defer cancel()
	work := t.TempDir()
	require.NoError(t, os.Mkdir(filepath.Join(work, "data"), 0o700))
	database := filepath.Join(work, "data", "sqlite.db")
	now := time.Now().UTC()
	func() {
		db, err := gorm.Open(sqlite.Open(database), &gorm.Config{})
		require.NoError(t, err, "正式 Linux 门禁需要 CGO_ENABLED=1 和发布用 SQLite 驱动")
		sqlDB, err := db.DB()
		require.NoError(t, err)
		defer func() { require.NoError(t, sqlDB.Close()) }()
		require.NoError(t, db.AutoMigrate(&model.Server{}, &model.ServerGroup{}, &model.ServerGroupServer{}, &model.Cron{}, &model.AlertRule{}, &model.Service{}))
		require.NoError(t, db.Create(&model.Server{Common: model.Common{ID: nodeID}, UUID: oldUUID, Name: "restart-fixture", DisplayIndex: 42}).Error)
		require.NoError(t, db.Create(&model.ServerGroup{Common: model.Common{ID: 9}, Name: "fixture group"}).Error)
		require.NoError(t, db.Create(&model.ServerGroupServer{ServerGroupId: 9, ServerId: nodeID}).Error)
		for _, id := range []uint64{cronID, cronID2} {
			require.NoError(t, db.Create(&model.Cron{
				Common: model.Common{ID: id}, Name: fmt.Sprintf("fixture-cron-%d", id), TaskType: model.CronTypeTriggerTask,
				Cover: model.CronCoverIgnoreAll, Servers: []uint64{nodeID},
			}).Error)
		}
		require.NoError(t, db.Create(&model.Service{
			Common: model.Common{ID: serviceID}, Name: "fixture-tcp-service", Type: model.TaskTypeTCPPing,
			Target: "127.0.0.1:1", Duration: 3600, Cover: model.ServiceCoverIgnoreAll,
			SkipServers: map[uint64]bool{nodeID: true}, FailureThreshold: 7,
		}).Error)
		// 小时流量记在整点而不是写入时刻。周期要早于该整点，才能覆盖重启时的保留策略。
		cycleStart := now.Truncate(time.Hour).Add(-time.Hour)
		require.NoError(t, db.Create(&model.AlertRule{Name: "fixture traffic retention", Enable: new(true), Rules: []*model.Rule{{
			Type: "transfer_all_cycle", Cover: model.RuleCoverAll, CycleInterval: 1, CycleUnit: "month", CycleStart: &cycleStart, Max: 1 << 40,
		}}}).Error)
	}()
	// Cron 的整点由配置时区决定。把下一个整点移出最长测试窗口，确保不是周期任务先写入差量。
	location := "UTC"
	if !now.Add(2 * time.Minute).Before(now.Truncate(time.Hour).Add(time.Hour)) {
		location = "Asia/Kolkata"
	}

	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	address := listener.Addr().String()
	port := listener.Addr().(*net.TCPAddr).Port
	defer listener.Close()
	// 用随机站名确认回环请求确实到达此夹具，而不是竞争端口的另一个面板。
	siteName := "UUID-restart-fixture-" + rand.Text()
	config := []byte(fmt.Sprintf(`site_name: %s
listen_host: 127.0.0.1
listen_port: %d
language: en_US
location: %s
agent_secret_key: %s
enable_mcp: false
debug: true
tsdb:
  data_path: data/metrics
  min_free_disk_space_gb: 0.01
  max_memory_mb: 64
  write_buffer_size: 10000
  write_buffer_flush_interval: 120
`, siteName, port, location, agentKey))
	require.NoError(t, os.WriteFile(filepath.Join(work, "data", "config.yaml"), config, 0o600))
	logPath := filepath.Join(work, "dashboard.log")
	logFile, err := os.OpenFile(logPath, os.O_CREATE|os.O_WRONLY, 0o600)
	require.NoError(t, err)
	defer logFile.Close()
	exe, err := os.Executable()
	require.NoError(t, err)
	cmd := exec.CommandContext(ctx, exe, "-test.run=^TestDashboardUUIDRestartProcess$")
	cmd.Dir = work
	cmd.Stdout, cmd.Stderr = logFile, logFile
	// 子进程只接收合成环境，第一代发生 race 时必须在 exec 之前立即失败。
	cmd.Env = []string{dashboardUUIDIntegrationEnv + "=1", dashboardStorageWarnEnv + "=150", "TZ=UTC", "GOMAXPROCS=2",
		"GORACE=halt_on_error=1", "NZ_JWTSECRETKEY=local-fixture-key-for-dashboard-restart-only"}
	require.NoError(t, listener.Close())
	require.NoError(t, cmd.Start())
	finished := make(chan error, 1)
	go func() { finished <- cmd.Wait() }()
	stopped := false
	defer func() {
		if !stopped {
			_ = cmd.Process.Kill()
			<-finished
		}
		if t.Failed() {
			data, _ := os.ReadFile(logPath)
			t.Log(string(data))
		}
	}()
	exitedUnexpectedly := func(err error, stage string) {
		t.Helper()
		stopped = true
		data, _ := os.ReadFile(logPath)
		if strings.Contains(string(data), "address already in use") {
			t.Fatalf("EADDRINUSE: loopback port competition on %s while waiting for %s: %v", address, stage, err)
		}
		t.Fatalf("dashboard exited while waiting for %s: %v", stage, err)
	}

	jar, err := cookiejar.New(nil)
	require.NoError(t, err)
	// -race 全仓并行下 bcrypt 登录校验可能超过 2 秒，单请求超时给足 10 秒，总预算仍受 ctx 90 秒约束。
	client := &http.Client{Jar: jar, Timeout: 10 * time.Second, Transport: &http.Transport{}, CheckRedirect: func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse // 夹具请求只允许回环，不跟随重定向。
	}}
	defer client.CloseIdleConnections()
	base := "http://" + address
	baseURL, err := url.Parse(base)
	require.NoError(t, err)
	var payload model.CommonResponse[json.RawMessage]
	request := func(method, path string, body any, csrfHeader *string) (int, error) {
		payload = model.CommonResponse[json.RawMessage]{}
		var b []byte
		if body != nil {
			var err error
			b, err = json.Marshal(body)
			if err != nil {
				return 0, err
			}
		}
		r, err := http.NewRequestWithContext(ctx, method, base+path, bytes.NewReader(b))
		if err != nil {
			return 0, err
		}
		r.Header.Set("Content-Type", "application/json")
		if csrfHeader != nil {
			if *csrfHeader != "" {
				r.Header.Set("X-CSRF-Token", *csrfHeader)
			}
		} else {
			for _, cookie := range jar.Cookies(r.URL) {
				if cookie.Name == "nz-csrf" {
					r.Header.Set("X-CSRF-Token", cookie.Value)
				}
			}
		}
		resp, err := client.Do(r)
		if err != nil {
			return 0, err
		}
		defer resp.Body.Close()
		return resp.StatusCode, json.NewDecoder(io.LimitReader(resp.Body, 2<<20)).Decode(&payload)
	}
	must := func(method, path string, body any, status int) {
		t.Helper()
		got, err := request(method, path, body, nil)
		require.NoError(t, err)
		require.Equal(t, status, got)
		require.True(t, payload.Success, payload.Error)
	}
	await := func(fn func() bool, label string) {
		t.Helper()
		start := time.Now()
		deadline := start.Add(25 * time.Second)
		for time.Now().Before(deadline) {
			if fn() {
				t.Logf("%s in %s (total %s)", label, time.Since(start), time.Since(started))
				return
			}
			select {
			case err := <-finished:
				exitedUnexpectedly(err, label)
			case <-ctx.Done():
				t.Fatalf("fixture context expired waiting for %s", label)
			case <-time.After(100 * time.Millisecond):
			}
		}
		t.Fatalf("dashboard did not reach %s in %s", label, time.Since(start))
	}

	await(func() bool {
		code, err := request(http.MethodGet, "/api/v1/setting", nil, nil)
		var setting model.SettingResponse
		return err == nil && code == http.StatusOK && payload.Success && json.Unmarshal(payload.Data, &setting) == nil &&
			setting.Config.SiteName == siteName && setting.TSDBEnabled
	}, "initial ready")
	must(http.MethodPost, "/api/v1/login", model.LoginRequest{Username: "admin", Password: "admin"}, http.StatusOK)
	cookies := map[string]bool{}
	for _, cookie := range jar.Cookies(baseURL) {
		cookies[cookie.Name] = cookie.Value != ""
	}
	require.True(t, cookies["nz-jwt"] && cookies["nz-csrf"], "fixture did not obtain both cookies")
	must(http.MethodGet, "/api/v1/dashboard/runtime", nil, http.StatusOK)
	var before, after controller.DashboardRuntime
	require.NoError(t, json.Unmarshal(payload.Data, &before))
	require.True(t, before.RestartSupported)
	require.NotEmpty(t, before.InstanceID)
	require.False(t, before.Restarting)

	uuidForm := map[string]any{"confirm": true, "expected_uuid": oldUUID}
	restartForm := map[string]any{"confirm": true, "expected_instance_id": before.InstanceID}
	var binding singleton.ServerUUIDState
	for _, csrf := range []string{"", "fixture-invalid-csrf-token"} {
		for _, route := range []struct {
			path string
			body any
		}{{"/api/v1/server/71/uuid", uuidForm}, {"/api/v1/dashboard/restart", restartForm}} {
			code, err := request(http.MethodPost, route.path, route.body, &csrf)
			require.NoError(t, err)
			require.Equal(t, http.StatusForbidden, code, route.path)
			require.Contains(t, payload.Error, "missing or invalid CSRF token")
		}
		must(http.MethodGet, "/api/v1/server/71/uuid", nil, http.StatusOK)
		require.NoError(t, json.Unmarshal(payload.Data, &binding))
		require.Equal(t, singleton.ServerUUIDState{UUID: oldUUID, ActiveUUID: oldUUID}, binding)
		must(http.MethodGet, "/api/v1/dashboard/runtime", nil, http.StatusOK)
		require.NoError(t, json.Unmarshal(payload.Data, &after))
		require.Equal(t, before, after)
	}

	conn, err := grpc.NewClient(address, grpc.WithTransportCredentials(insecure.NewCredentials()))
	require.NoError(t, err)
	defer conn.Close()
	agent := pb.NewNezhaServiceClient(conn)
	agentCtx := func(identity string) context.Context {
		return metadata.NewOutgoingContext(ctx, metadata.Pairs("client-secret", agentKey, "client-uuid", identity))
	}
	_, err = agent.ReportSystemInfo2(agentCtx(oldUUID), &pb.Host{BootTime: 100})
	require.NoError(t, err)
	stream, err := agent.ReportSystemState(agentCtx(oldUUID))
	require.NoError(t, err)
	defer stream.CloseSend()
	// 首代上报确立基线和 1600 / 800 字节差量；精确区分同代两个 CPU 点。
	sendDashboardStatePair(t, stream,
		&pb.State{Cpu: 37, NetInTransfer: 1000, NetOutTransfer: 500},
		&pb.State{Cpu: 39, NetInTransfer: 2600, NetOutTransfer: 1300},
	)
	tasks, err := agent.RequestTask(agentCtx(oldUUID))
	require.NoError(t, err)
	defer tasks.CloseSend()
	require.NoError(t, tasks.Send(&pb.TaskResult{Id: cronID, Type: model.TaskTypeCommand, Successful: true, Data: "fixture-cron-ok"}))
	// Send 只表明客户端已交给传输层。先用同一实例确认基线结果，流保持打开供排空。
	cronResults := func() ([]model.Cron, bool) {
		code, err := request(http.MethodGet, "/api/v1/cron", nil, nil)
		var crons []model.Cron
		ok := err == nil && code == http.StatusOK && payload.Success && json.Unmarshal(payload.Data, &crons) == nil
		return crons, ok
	}
	await(func() bool {
		crons, ok := cronResults()
		return ok && dashboardFixtureCronSucceeded(crons, cronID)
	}, "accepted Cron result")

	must(http.MethodPost, "/api/v1/server/71/uuid", uuidForm, http.StatusOK)
	require.NoError(t, json.Unmarshal(payload.Data, &binding))
	require.True(t, binding.PendingRestart)
	require.Equal(t, oldUUID, binding.ActiveUUID)
	require.NotEqual(t, oldUUID, binding.UUID)
	newUUID := binding.UUID
	_, err = agent.ReportSystemInfo2(agentCtx(newUUID), &pb.Host{BootTime: 100})
	require.Equal(t, codes.Unauthenticated, status.Code(err), "staged UUID cannot attach until restart: %v", err)
	_, err = agent.ReportSystemInfo2(agentCtx(oldUUID), &pb.Host{BootTime: 100})
	require.NoError(t, err, "the same instance must still accept the active binding")
	func() {
		// JWT 鉴权会同步更新 last_used_at。先等真实 Cookie / CSRF 鉴权后第一次读正文，
		// 再锁 SQLite 并暂缓发送确认正文；否则重启请求自身会等同一把写锁。
		restartConn, err := (&net.Dialer{}).DialContext(ctx, "tcp", address)
		require.NoError(t, err)
		defer restartConn.Close()
		require.NoError(t, restartConn.SetDeadline(time.Now().Add(8*time.Second)))
		body, err := json.Marshal(restartForm)
		require.NoError(t, err)
		restartRequest, err := http.NewRequestWithContext(ctx, http.MethodPost, base+"/api/v1/dashboard/restart", nil)
		require.NoError(t, err)
		for _, cookie := range jar.Cookies(baseURL) {
			restartRequest.AddCookie(cookie)
			if cookie.Name == "nz-csrf" {
				restartRequest.Header.Set("X-CSRF-Token", cookie.Value)
			}
		}
		_, err = fmt.Fprintf(restartConn, "POST %s HTTP/1.1\r\nHost: %s\r\nConnection: close\r\nContent-Type: application/json\r\nContent-Length: %d\r\nExpect: 100-continue\r\n",
			restartRequest.URL.RequestURI(), restartRequest.URL.Host, len(body))
		require.NoError(t, err)
		require.NoError(t, restartRequest.Header.Write(restartConn))
		_, err = io.WriteString(restartConn, "\r\n")
		require.NoError(t, err)
		responseReader := bufio.NewReader(restartConn)
		proceed, err := http.ReadResponse(responseReader, restartRequest)
		require.NoError(t, err)
		defer proceed.Body.Close()
		require.Equal(t, http.StatusContinue, proceed.StatusCode, "restart handler must reach its body read before SQLite is locked")

		lockURI := url.URL{Scheme: "file", Path: database, RawQuery: "mode=rw"}
		lockDB, err := sql.Open(sqlite.DriverName, lockURI.String())
		require.NoError(t, err)
		defer lockDB.Close()
		lock, err := lockDB.Conn(ctx)
		require.NoError(t, err)
		defer lock.Close()
		_, err = lock.ExecContext(ctx, "BEGIN IMMEDIATE")
		require.NoError(t, err)
		lockedAt := time.Now()
		locked := true
		defer func() {
			// 即使断言失败也先释放 SQLite 锁，再清理子进程。
			if locked {
				_, _ = lock.ExecContext(context.Background(), "ROLLBACK")
			}
		}()

		// RequestTask 串行消费：先让服务报告入队，再让 Cron 报告停在同步写入。
		require.NoError(t, tasks.Send(&pb.TaskResult{Id: serviceID, Type: model.TaskTypeTCPPing, Successful: true, Delay: serviceDelay, Data: serviceMessage}))
		require.NoError(t, tasks.Send(&pb.TaskResult{Id: cronID2, Type: model.TaskTypeCommand, Successful: true, Data: "fixture-cron-drain-barrier"}))
		assertDashboardFixtureWritesBlocked(t, ctx, client, base)

		var committedCron, committedService int
		require.NoError(t, lock.QueryRowContext(ctx, "SELECT COUNT(*) FROM crons WHERE id = ? AND last_result = 1", cronID2).Scan(&committedCron))
		require.NoError(t, lock.QueryRowContext(ctx, "SELECT COUNT(*) FROM service_histories WHERE service_id = ?", serviceID).Scan(&committedService))
		require.Zero(t, committedCron, "Cron result must still be uncommitted")
		require.Zero(t, committedService, "service checkpoint must still be uncommitted")

		_, err = restartConn.Write(body)
		require.NoError(t, err)
		response, err := http.ReadResponse(responseReader, restartRequest)
		require.NoError(t, err)
		defer response.Body.Close()
		require.Equal(t, http.StatusAccepted, response.StatusCode)
		var accepted model.CommonResponse[controller.DashboardRuntime]
		require.NoError(t, json.NewDecoder(io.LimitReader(response.Body, 2<<20)).Decode(&accepted))
		require.True(t, accepted.Success, accepted.Error)
		require.Equal(t, before.InstanceID, accepted.Data.InstanceID)
		require.True(t, accepted.Data.Restarting)

		// 350ms 长于 150ms 软告警；监听真实日志并拒绝任何提前收尾（exec 不改变 PID）。
		acceptedAt := time.Now()
		deadline := lockedAt.Add(4 * time.Second) // 真实 SQLite busy_timeout 为 5 秒，留出释放余量。
		for {
			select {
			case err := <-finished:
				exitedUnexpectedly(err, "SQLite barrier release")
			default:
			}
			logs, err := os.ReadFile(logPath)
			require.NoError(t, err)
			require.NotContains(t, string(logs), "Finalizing dashboard traffic and TSDB", "finalization must wait for both accepted writes")
			require.NotContains(t, string(logs), "Graceful::END", "shutdown must not complete while writes are blocked")
			require.NotContains(t, string(logs), "Dashboard restarting in place")
			if time.Since(acceptedAt) >= 350*time.Millisecond && strings.Contains(string(logs), "NEZHA>> Still waiting for dashboard HTTP requests and RPC handlers") {
				break
			}
			require.True(t, time.Now().Before(deadline), "shutdown did not warn while SQLite writes were blocked")
			select {
			case err := <-finished:
				exitedUnexpectedly(err, "SQLite barrier release")
			case <-ctx.Done():
				t.Fatal(ctx.Err())
			case <-time.After(20 * time.Millisecond):
			}
		}
		_, err = lock.ExecContext(ctx, "ROLLBACK")
		require.NoError(t, err)
		locked = false
		t.Logf("accepted Cron and service writes stayed blocked through the soft warning (%s)", time.Since(acceptedAt))
	}()
	await(func() bool {
		code, err := request(http.MethodGet, "/api/v1/dashboard/runtime", nil, nil)
		return err == nil && code == http.StatusOK && payload.Success && json.Unmarshal(payload.Data, &after) == nil &&
			after.InstanceID != "" && after.InstanceID != before.InstanceID && !after.Restarting
	}, "a different healthy dashboard instance, with the same process and cookie session")
	must(http.MethodGet, "/api/v1/server/71/uuid", nil, http.StatusOK)
	require.NoError(t, json.Unmarshal(payload.Data, &binding))
	require.Equal(t, singleton.ServerUUIDState{UUID: newUUID, ActiveUUID: newUUID}, binding)
	must(http.MethodGet, "/api/v1/server/71/metrics?metric=cpu&period=6h", nil, http.StatusOK)
	var metrics model.ServerMetricsResponse
	require.NoError(t, json.Unmarshal(payload.Data, &metrics))
	require.Equal(t, nodeID, metrics.ServerID)
	assertDashboardFixtureCPU(t, metrics.DataPoints, 37, 39)
	crons, ok := cronResults()
	require.True(t, ok, "could not load Cron results in the restarted dashboard")
	for _, id := range []uint64{cronID, cronID2} {
		require.True(t, dashboardFixtureCronSucceeded(crons, id), "restarted dashboard lost the result of Cron %d", id)
	}
	must(http.MethodGet, "/api/v1/service/33/history?period=6h", nil, http.StatusOK)
	var serviceHistory model.ServiceHistoryResponse
	require.NoError(t, json.Unmarshal(payload.Data, &serviceHistory))
	assertDashboardFixtureServiceHistory(t, &serviceHistory, serviceID, nodeID, serviceDelay)
	// HTTP 恢复时原 gRPC 连接可能还在 TransientFailure；只为第二代首次 RPC 给独立的就绪限时。
	reconnectStart := time.Now()
	reconnectCtx, cancelReconnect := context.WithTimeout(agentCtx(newUUID), 10*time.Second)
	_, err = agent.ReportSystemInfo2(reconnectCtx, &pb.Host{BootTime: 100}, grpc.WaitForReady(true))
	cancelReconnect()
	require.NoError(t, err)
	t.Logf("gRPC reconnected in %s (total %s)", time.Since(reconnectStart), time.Since(started))
	newStream, err := agent.ReportSystemState(agentCtx(newUUID))
	require.NoError(t, err)
	defer newStream.CloseSend()
	// 第二代从自己的非零基线计算独立的 900 / 450 字节差量。
	sendDashboardStatePair(t, newStream,
		&pb.State{Cpu: 41, NetInTransfer: 4000, NetOutTransfer: 2000},
		&pb.State{Cpu: 43, NetInTransfer: 4900, NetOutTransfer: 2450},
	)
	must(http.MethodGet, "/api/v1/server", nil, http.StatusOK)
	var inventory []model.Server
	require.NoError(t, json.Unmarshal(payload.Data, &inventory))
	require.Len(t, inventory, 1)
	require.Equal(t, nodeID, inventory[0].ID)
	require.Equal(t, newUUID, inventory[0].UUID)
	require.Equal(t, 42, inventory[0].DisplayIndex)
	require.Equal(t, "restart-fixture", inventory[0].Name)
	require.NotNil(t, inventory[0].State)
	require.Equal(t, float64(43), inventory[0].State.CPU)
	must(http.MethodGet, "/api/v1/server-group", nil, http.StatusOK)
	var groups []model.ServerGroupResponseItem
	require.NoError(t, json.Unmarshal(payload.Data, &groups))
	require.Len(t, groups, 1)
	require.Equal(t, []uint64{71}, groups[0].Servers)
	_, err = agent.ReportSystemInfo2(agentCtx(oldUUID), &pb.Host{BootTime: 100})
	require.NoError(t, err, "a legitimate old Agent may register as a different node")
	must(http.MethodGet, "/api/v1/server", nil, http.StatusOK)
	require.NoError(t, json.Unmarshal(payload.Data, &inventory))
	require.Len(t, inventory, 2)
	var foundOld, foundNew bool
	var oldNodeID, newNodeID uint64
	for i := range inventory {
		node := &inventory[i]
		switch node.UUID {
		case oldUUID:
			foundOld, oldNodeID = true, node.ID
		case newUUID:
			foundNew, newNodeID = true, node.ID
		}
	}
	require.True(t, foundOld && oldNodeID != 0 && oldNodeID != nodeID, "old UUID must register as a separate node")
	require.True(t, foundNew && newNodeID == nodeID, "new UUID must retain the original node ID")

	stopStarted := time.Now()
	if err := cmd.Process.Signal(syscall.SIGTERM); err != nil {
		select {
		case waitErr := <-finished:
			exitedUnexpectedly(waitErr, "second instance SIGTERM")
		default:
			t.Fatalf("send SIGTERM: %v", err)
		}
	}
	select {
	case err := <-finished:
		stopped = true
		if err != nil {
			exitedUnexpectedly(err, "second instance graceful exit")
		}
	case <-ctx.Done():
		t.Fatal("isolated dashboard did not stop")
	}
	t.Logf("SIGTERM cleanup in %s (total %s)", time.Since(stopStarted), time.Since(started))
	logBytes, err := os.ReadFile(logPath)
	require.NoError(t, err)
	logs := string(logBytes)
	require.NotContains(t, logs, "DATA RACE")
	require.NotContains(t, logs, "NEZHA>> ERROR:")
	require.Equal(t, 2, strings.Count(logs, "NEZHA>> Graceful::END"), "both generations must finish storage cleanup")
	require.Equal(t, 1, strings.Count(logs, "Dashboard restarting in place"), "SIGTERM must not re-execute")
	require.Equal(t, 2, strings.Count(logs, "NEZHA>> TSDB closed"))

	// 第二代彻底退出后另给磁盘验证预算，不依赖运行态缓存或可写 SQLite 连接。
	verifyCtx, cancelVerify := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancelVerify()
	readOnlyURI := url.URL{Scheme: "file", Path: database, RawQuery: "mode=ro"}
	sqlDB, err := sql.Open(sqlite.DriverName, readOnlyURI.String())
	require.NoError(t, err)
	defer sqlDB.Close()
	func() {
		rows, err := sqlDB.QueryContext(verifyCtx, "PRAGMA quick_check")
		require.NoError(t, err)
		defer rows.Close()
		var checks []string
		for rows.Next() {
			var check string
			require.NoError(t, rows.Scan(&check))
			checks = append(checks, check)
		}
		require.NoError(t, rows.Err())
		require.Equal(t, []string{"ok"}, checks)
	}()
	readOnlyDB, err := gorm.Open(sqlite.New(sqlite.Config{Conn: sqlDB}), &gorm.Config{DisableAutomaticPing: true})
	require.NoError(t, err)
	readOnlyDB = readOnlyDB.WithContext(verifyCtx)
	var servers []model.Server
	require.NoError(t, readOnlyDB.Order("id").Find(&servers).Error)
	require.Len(t, servers, 2)
	require.Equal(t, nodeID, servers[0].ID)
	require.Equal(t, newUUID, servers[0].UUID)
	require.Equal(t, 42, servers[0].DisplayIndex)
	require.Equal(t, "restart-fixture", servers[0].Name)
	require.Equal(t, oldNodeID, servers[1].ID)
	require.Equal(t, oldUUID, servers[1].UUID)
	var transfers []model.Transfer
	require.NoError(t, readOnlyDB.Order("id").Find(&transfers).Error)
	require.Len(t, transfers, 2, "exactly one final traffic delta per generation across the whole table")
	for i, want := range []struct{ in, out uint64 }{{1600, 800}, {900, 450}} {
		require.Equal(t, nodeID, transfers[i].ServerID)
		require.Equal(t, want.in, transfers[i].In)
		require.Equal(t, want.out, transfers[i].Out)
	}
	require.NoError(t, readOnlyDB.Order("id").Find(&crons).Error)
	require.Len(t, crons, 2)
	for _, id := range []uint64{cronID, cronID2} {
		require.True(t, dashboardFixtureCronSucceeded(crons, id), "SQLite lost the result of Cron %d", id)
	}
	var checkpoints []model.ServiceHistory
	require.NoError(t, readOnlyDB.Find(&checkpoints).Error)
	require.Len(t, checkpoints, 1, "the accepted TCP result must write exactly one SQLite checkpoint")
	require.Equal(t, serviceID, checkpoints[0].ServiceID)
	require.Equal(t, nodeID, checkpoints[0].ServerID)
	require.Equal(t, serviceDelay, checkpoints[0].AvgDelay)
	require.Equal(t, serviceMessage, checkpoints[0].Data)
	require.Equal(t, uint64(1), checkpoints[0].Up)
	require.Zero(t, checkpoints[0].Down)

	// 重开磁盘路径验证两代缓冲数据；不要调用 Flush 帮被测进程补写。
	reopenedTSDB, err := tsdb.Open(&tsdb.Config{
		DataPath: filepath.Join(work, "data", "metrics"), RetentionDays: 30, MinFreeDiskSpaceGB: 0.01, MaxMemoryMB: 64,
	})
	require.NoError(t, err)
	defer reopenedTSDB.Close()
	points, err := reopenedTSDB.QueryServerMetrics(nodeID, tsdb.MetricServerCPU, tsdb.Period6Hours)
	require.NoError(t, err)
	assertDashboardFixtureCPU(t, points, 37, 39, 41, 43)
	storedService, err := reopenedTSDB.QueryServiceHistory(serviceID, tsdb.Period6Hours)
	require.NoError(t, err)
	assertDashboardFixtureServiceHistory(t, storedService, serviceID, nodeID, serviceDelay)
}

func assertDashboardFixtureWritesBlocked(t *testing.T, ctx context.Context, client *http.Client, base string) {
	t.Helper()
	// 夹具的 debug pprof 仅监听回环。观察两个真实写入方卡在 SQLite，不能把客户端 Send 当作服务端收据。
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	var cronBlocked, serviceBlocked bool
	for {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, base+"/debug/pprof/goroutine?debug=2", nil)
		require.NoError(t, err)
		resp, err := client.Do(req)
		require.NoError(t, err, "waiting for blocked SQLite writers: Cron=%t ServiceSentinel=%t", cronBlocked, serviceBlocked)
		data, err := io.ReadAll(io.LimitReader(resp.Body, 2<<20))
		_ = resp.Body.Close()
		require.NoError(t, err)
		require.Equal(t, http.StatusOK, resp.StatusCode)
		for stack := range strings.SplitSeq(string(data), "\n\n") {
			if !strings.Contains(stack, "github.com/mattn/go-sqlite3.") {
				continue
			}
			cronBlocked = cronBlocked || strings.Contains(stack, ").RecordResult(")
			serviceBlocked = serviceBlocked || strings.Contains(stack, ").persistServiceHistoryCheckpoint(")
		}
		if cronBlocked && serviceBlocked {
			return
		}
		select {
		case <-ctx.Done():
			t.Fatalf("server did not start both SQLite writes under the barrier: Cron=%t ServiceSentinel=%t", cronBlocked, serviceBlocked)
		case <-time.After(20 * time.Millisecond):
		}
	}
}

func sendDashboardStatePair(t *testing.T, stream pb.NezhaService_ReportSystemStateClient, first, second *pb.State) {
	t.Helper()
	for i, state := range []*pb.State{first, second} {
		if i != 0 {
			// 6h 指标和 TSDB 去重均以毫秒分桶；保证两个真实收据落在不同桶。
			time.Sleep(5 * time.Millisecond)
		}
		require.NoError(t, stream.Send(state))
		receipt, err := stream.Recv()
		require.NoError(t, err)
		require.True(t, receipt.GetProced())
	}
}

func dashboardFixtureCronSucceeded(crons []model.Cron, id uint64) bool {
	for _, task := range crons {
		if task.ID == id {
			return task.LastResult && !task.LastExecutedAt.IsZero()
		}
	}
	return false
}

func assertDashboardFixtureCPU(t *testing.T, points []model.ServerMetricsDataPoint, want ...float64) {
	t.Helper()
	values := make([]float64, 0, len(points))
	for _, point := range points {
		values = append(values, point.Value)
	}
	require.Equal(t, want, values, "CPU points must survive shutdown without loss or duplicates")
}

func assertDashboardFixtureServiceHistory(t *testing.T, history *model.ServiceHistoryResponse, serviceID, nodeID uint64, delay float64) {
	t.Helper()
	require.Equal(t, serviceID, history.ServiceID)
	require.Len(t, history.Servers, 1)
	require.Equal(t, nodeID, history.Servers[0].ServerID)
	stats := history.Servers[0].Stats
	require.Equal(t, uint64(1), stats.TotalUp)
	require.Zero(t, stats.TotalDown)
	require.Len(t, stats.DataPoints, 1)
	require.Equal(t, delay, stats.DataPoints[0].Delay)
	require.Equal(t, uint8(1), stats.DataPoints[0].Status)
}
