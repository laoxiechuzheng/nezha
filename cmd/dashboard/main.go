package main

import (
	"context"
	"crypto/tls"
	"embed"
	"errors"
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"runtime/debug"
	"strings"
	"syscall"
	"time"
	_ "time/tzdata"

	"github.com/gin-gonic/gin"
	"golang.org/x/crypto/bcrypt"

	"github.com/nezhahq/nezha/cmd/dashboard/controller"
	"github.com/nezhahq/nezha/cmd/dashboard/controller/waf"
	"github.com/nezhahq/nezha/cmd/dashboard/rpc"
	"github.com/nezhahq/nezha/model"
	"github.com/nezhahq/nezha/pkg/idcodec"
	"github.com/nezhahq/nezha/pkg/utils"
	"github.com/nezhahq/nezha/proto"
	serviceRPC "github.com/nezhahq/nezha/service/rpc"
	"github.com/nezhahq/nezha/service/singleton"
)

type DashboardCliParam struct {
	Version          bool
	ConfigFile       string
	DatabaseLocation string
}

var (
	dashboardCliParam DashboardCliParam
	//go:embed *-dist
	frontendDist embed.FS
)

var dashboardShutdownStorageWarn = 15 * time.Second

func initSystem(bus chan<- *model.Service, lifecycle *controller.DashboardLifecycle) error {
	var usersCount int64
	if err := singleton.DB.Model(&model.User{}).Count(&usersCount).Error; err != nil {
		return err
	}
	// Backward-compatible bootstrap state: existing installers and recovery
	// procedures expect the first login on an empty database to be admin/admin.
	// This is not a permanent credential or an authentication-bypass fallback;
	// operators must complete initialization and change it before exposing the
	// Dashboard. Replacing it requires a coordinated installer/migration flow so
	// existing unattended installations are not locked out.
	if usersCount == 0 {
		hash, err := bcrypt.GenerateFromPassword([]byte("admin"), bcrypt.DefaultCost)
		if err != nil {
			return err
		}
		admin := model.User{
			Username: "admin",
			Password: string(hash),
		}
		if err := singleton.DB.Create(&admin).Error; err != nil {
			return err
		}
	}

	if err := singleton.LoadSingleton(bus); err != nil {
		return err
	}

	// Sunday maintenance uses the same admission gate as the protected UI route.
	if _, err := singleton.CronShared.AddFunc("0 0 4 * * 0", func() {
		if err := lifecycle.WithStorageMaintenance(singleton.PerformMaintenance); err != nil {
			log.Printf("NEZHA>> Scheduled storage maintenance skipped: %v", err)
		}
	}); err != nil {
		log.Printf("NEZHA>> Warning: failed to schedule maintenance task: %v", err)
	}

	if _, err := singleton.CronShared.AddFunc("0 30 3 * * *", singleton.CleanMonitorHistory); err != nil {
		return err
	}

	if _, err := singleton.CronShared.AddFunc("0 0 * * * *", func() {
		if err := singleton.RecordTransferHourlyUsage(); err != nil {
			log.Printf("NEZHA>> save hourly traffic metrics: %v", err)
		}
	}); err != nil {
		return err
	}

	if err := singleton.StartJWTSessionGC(); err != nil {
		return err
	}
	return nil
}

func initIDCodec() error {
	return idcodec.Init([]byte(singleton.Conf.JWTSecretKey))
}

// @title           Nezha Monitoring API
// @version         1.0
// @description     Nezha Monitoring API
// @termsOfService  http://nezhahq.github.io

// @contact.name   API Support
// @contact.url    http://nezhahq.github.io
// @contact.email  hi@nai.ba

// @license.name  Apache 2.0
// @license.url   http://www.apache.org/licenses/LICENSE-2.0.html

// @host      localhost:8008
// @BasePath  /api/v1

// @securityDefinitions.apikey  BearerAuth
// @in header
// @name Authorization
// @description JWT session token. Browser/UI flow. Format: `Bearer <jwt>` or cookie `nz-jwt`.

// @securityDefinitions.apikey  APITokenAuth
// @in header
// @name Authorization
// @description Personal Access Token (PAT). Programmatic/CI/LLM flow. Format: `Bearer nzp_<secret>`.
// @description Each endpoint enforces a specific scope; see the `controller` package godoc for the authoritative scope table.

// @externalDocs.description  OpenAPI
// @externalDocs.url          https://swagger.io/resources/open-api/
func main() {
	flag.BoolVar(&dashboardCliParam.Version, "v", false, "查看当前版本号")
	flag.StringVar(&dashboardCliParam.ConfigFile, "c", "data/config.yaml", "配置文件路径")
	flag.StringVar(&dashboardCliParam.DatabaseLocation, "db", "data/sqlite.db", "Sqlite3数据库文件路径")
	flag.Parse()

	if dashboardCliParam.Version {
		fmt.Println(singleton.Version)
		os.Exit(0)
	}

	restart, err := prepareDashboardRestart()
	if err != nil {
		log.Printf("NEZHA>> Dashboard restart unavailable: %v", err)
	}
	control, err := controller.NewDashboardLifecycle(restart != nil)
	if err != nil {
		log.Fatal(err)
	}

	serviceSentinelDispatchBus := make(chan *model.Service)
	if err := utils.FirstError(singleton.InitFrontendTemplates,
		func() error { return singleton.InitConfigFromPath(dashboardCliParam.ConfigFile) },
		initIDCodec,
		singleton.InitTimezoneAndCache,
		func() error {
			if singleton.Conf.Memory.GoMemLimitMB > 0 {
				debug.SetMemoryLimit(singleton.Conf.Memory.GoMemLimitMB * 1024 * 1024)
				log.Printf("NEZHA>> Go memory limit set to %d MB", singleton.Conf.Memory.GoMemLimitMB)
			}
			return nil
		},
		func() error { return singleton.InitDBFromPath(dashboardCliParam.DatabaseLocation) },
		singleton.InitTSDB,
		func() error { return initSystem(serviceSentinelDispatchBus, control) }); err != nil {
		log.Fatal(err)
	}

	l, err := openDashboardListener("tcp", dashboardListenerAddress(singleton.Conf.ListenHost, singleton.Conf.ListenPort), dashboardHTTPListener)
	if err != nil {
		log.Fatal(err)
	}
	receiptListener, err := openReceiptGateListener()
	if err != nil {
		log.Fatal(err)
	}
	if receiptListener != nil {
		defer receiptListener.Close()
		rpc.SetReceiptGateListener(receiptListener)
	}

	singleton.CleanMonitorHistory()
	rpc.DispatchKeepalive()
	rpc.SetMCPKillSwitchObserver(func() bool {
		return singleton.Conf == nil || !singleton.Conf.MCPEnabled()
	})
	go rpc.DispatchTask(serviceSentinelDispatchBus)
	go singleton.AlertSentinelStart()

	grpcHandler := rpc.ServeRPC()
	httpHandler := controller.ServeWeb(frontendDist, control)
	controller.InitUpgrader()

	traffic := newDashboardTraffic()
	muxHandler := traffic.wrap(newHTTPandGRPCMux(httpHandler, grpcHandler))
	muxServerHTTP := &http.Server{
		Handler:           muxHandler,
		ReadHeaderTimeout: time.Second * 5,
	}
	muxServerHTTP.Protocols = new(http.Protocols)
	muxServerHTTP.Protocols.SetHTTP1(true)
	muxServerHTTP.Protocols.SetUnencryptedHTTP2(true)

	log.Printf("NEZHA>> Dashboard::START ON %s:%d", singleton.Conf.ListenHost, singleton.Conf.ListenPort)
	httpListener := &dashboardTrackedListener{Listener: l}
	servers := []dashboardHTTPServer{{name: "HTTP", server: muxServerHTTP, listenerCloseErr: httpListener.CloseError, serve: func() error {
		return muxServerHTTP.Serve(httpListener)
	}}}
	if singleton.Conf.HTTPS.ListenPort != 0 {
		muxServerHTTPS := &http.Server{
			Addr:              dashboardListenerAddress(singleton.Conf.ListenHost, singleton.Conf.HTTPS.ListenPort),
			Handler:           muxHandler,
			ReadHeaderTimeout: time.Second * 5,
			TLSConfig: &tls.Config{
				InsecureSkipVerify: singleton.Conf.HTTPS.InsecureTLS,
			},
		}
		log.Printf("NEZHA>> Dashboard::START ON %s:%d", singleton.Conf.ListenHost, singleton.Conf.HTTPS.ListenPort)
		// 两种构建都通过 openDashboardListener，保留 agentcompat 的继承 FD。
		servers = append(servers, newDashboardHTTPSServer(muxServerHTTPS, singleton.Conf.HTTPS.TLSCertPath, singleton.Conf.HTTPS.TLSKeyPath, func() (net.Listener, error) {
			return openDashboardListener("tcp", muxServerHTTPS.Addr, dashboardHTTPSListener)
		}))
	}

	sigCh := make(chan os.Signal, 2)
	signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM)
	defer signal.Stop(sigCh)
	externalStop := &dashboardExternalStop{Context: context.Background(), signals: sigCh}
	// 仅网络有强制断开期限；存储的 15 秒是告警，不是写入或进程退出期限。
	budget := dashboardShutdownBudget{network: 5 * time.Second, storage: dashboardShutdownStorageWarn}
	if err := runDashboardLifecycle(externalStop, control, restart, traffic, singleton.BeginDashboardShutdown, stopBackgroundScheduling, func() error {
		rpc.CloseReceiptGate()
		return stopDashboardStreams(grpcHandler, serviceRPC.NezhaHandlerSingleton)
	}, flushDashboardStorage, budget, servers); err != nil {
		log.Printf("NEZHA>> ERROR: %v", err)
		if errors.Is(err, errDashboardRestart) && !externalStop.received() {
			// 非零退出让进程管理器自行处理；这不是通过 exec 确认的重启。
			os.Exit(1)
		}
	}
}

func stopBackgroundScheduling() {
	serviceRPC.NezhaHandlerSingleton.BeginShutdown()
	singleton.ServiceSentinelShared.BeginShutdown()
	singleton.StopAlertSentinel()
	singleton.ServerTransferShared.Stop()
	singleton.CronShared.StopScheduling()
}

func flushDashboardStorage(budget dashboardShutdownBudget, producersStopped dashboardProducersStopped) error {
	if !producersStopped.http || !producersStopped.rpc {
		// 仅硬期限防御分支可达：仍在运行的 handler 可能使用存储或入队，不能封口或关库。
		return fmt.Errorf("dashboard storage not finalized: producers still active (HTTP=%t RPC=%t)", !producersStopped.http, !producersStopped.rpc)
	}

	ctx, stopWaiting := dashboardDrainWait(budget, "dashboard Cron, service reports, alert sentinel, MCP audit and transfer sweep to finish")
	// 并行等待后台收尾；软期限只报警，不取消任何已经开始的写入。
	waitOnly := func(wait func(context.Context) error) func(context.Context) (bool, error) {
		return func(ctx context.Context) (bool, error) {
			err := wait(ctx)
			return err == nil, err
		}
	}
	drains := []struct {
		name string
		wait func(context.Context) (bool, error)
	}{
		{"dashboard cron", waitOnly(singleton.CronShared.Shutdown)},
		{"alert sentinel", waitOnly(singleton.ShutdownAlertSentinel)},
		{"MCP audit", controller.ShutdownMCPAudit},
		{"server transfer sweep", singleton.ServerTransferShared.Shutdown},
		{"service reports", singleton.ServiceSentinelShared.Shutdown},
	}
	type drainResult struct {
		drained bool
		err     error
	}
	results := make(chan drainResult, len(drains))
	for _, drain := range drains {
		go func() {
			drained, err := drain.wait(ctx)
			if err != nil {
				err = fmt.Errorf("drain %s: %w", drain.name, err)
			}
			results <- drainResult{drained: drained, err: err}
		}()
	}
	allDrained := true
	var drainErr error
	for range drains {
		result := <-results
		allDrained = allDrained && result.drained
		drainErr = errors.Join(drainErr, result.err)
	}
	stopWaiting()
	if !allDrained {
		return fmt.Errorf("dashboard storage not finalized: %w", drainErr)
	}

	// 全部写入者已退出，即使先前有写入失败，也要保存其余数据；错误仍阻止重启。
	// 最后一次 SQLite 写入共享独立预算；不能让每台节点各等待一个完整时限。
	// 仍有独立后台 goroutine，不能关闭 dispatch bus 或全局 DB。
	log.Println("NEZHA>> Finalizing dashboard traffic and TSDB")
	transferCtx, cancelTransfer := context.WithTimeout(context.Background(), 10*time.Second)
	transferErr := singleton.RecordTransferHourlyUsageContext(transferCtx)
	cancelTransfer()
	var tsdbErr error
	if db := singleton.TSDBShared; db != nil {
		// VictoriaMetrics 没有可取消的安全 Close。等待实际完成；只报告慢关停，
		// 不在刷盘中途退出，不把这个阶段伪装成具有硬上限。
		var slowClose *time.Timer
		if budget.storage > 0 {
			slowClose = time.AfterFunc(budget.storage, func() {
				log.Println("NEZHA>> Still waiting for dashboard TSDB to flush; not re-executing while storage is open")
			})
		}
		if err := db.Close(); err != nil {
			tsdbErr = fmt.Errorf("close dashboard TSDB: %w", err)
		}
		if slowClose != nil {
			slowClose.Stop()
		}
	}
	return errors.Join(drainErr, transferErr, tsdbErr)
}

func newHTTPandGRPCMux(httpHandler http.Handler, grpcHandler http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		natConfig := singleton.NATShared.GetNATConfigByDomain(r.Host)
		if natConfig != nil {
			if !natConfig.Enabled {
				c, _ := gin.CreateTestContext(w)
				waf.ShowBlockPage(c, fmt.Errorf("nat host %s is disabled", natConfig.Domain))
				return
			}
			rpc.ServeNAT(w, r, natConfig)
			return
		}
		if r.ProtoMajor == 2 && r.Header.Get("Content-Type") == "application/grpc" &&
			strings.HasPrefix(r.URL.Path, "/"+proto.NezhaService_ServiceDesc.ServiceName) {
			grpcHandler.ServeHTTP(w, r)
			return
		}
		httpHandler.ServeHTTP(w, r)
	})
}
