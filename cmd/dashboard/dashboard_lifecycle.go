package main

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"sync"
	"sync/atomic"
	"time"
)

type dashboardHTTPServer struct {
	name             string
	server           *http.Server
	serve            func() error
	listenerCloseErr func() error
}

func newDashboardHTTPSServer(server *http.Server, certFile, keyFile string, openListener func() (net.Listener, error)) dashboardHTTPServer {
	listener := &dashboardTrackedListener{}
	return dashboardHTTPServer{name: "HTTPS", server: server, listenerCloseErr: listener.CloseError, serve: func() error {
		raw, err := openListener()
		if err != nil {
			return err
		}
		listener.Listener = raw
		// ServeTLS 在加载证书失败时不会把监听器注册到 net/http。
		defer listener.Close()
		return server.ServeTLS(listener, certFile, keyFile)
	}}
}

type dashboardRestartControl interface {
	RestartRequests() <-chan struct{}
	Stop()
}

var errDashboardRestart = errors.New("dashboard restart failed")

type dashboardShutdownBudget struct {
	network     time.Duration
	storage     time.Duration // 软期限：只记录慢关停。
	storageHard time.Duration // 生产为零；单测可用有限期限验证未排空时的防御分支。
}

type dashboardProducersStopped struct {
	http bool
	rpc  bool
}

type dashboardExternalStop struct {
	context.Context
	signals <-chan os.Signal
	seen    bool // 仅由 runDashboardLifecycle 及返回后的 main 访问。
}

func (s *dashboardExternalStop) received() bool {
	select {
	case <-s.signals:
		s.seen = true
	default:
	}
	return s.seen || s.Err() != nil
}

func runDashboardLifecycle(externalStop *dashboardExternalStop, control dashboardRestartControl, restart func() error,
	traffic *dashboardTraffic, markShutdown, stopBackgroundScheduling func(), stopStreams func() error,
	flushStorage func(dashboardShutdownBudget, dashboardProducersStopped) error,
	budget dashboardShutdownBudget, servers []dashboardHTTPServer) error {
	// 每个 Serve 只写一次；协调点可能由停止信号唤醒，仍需汇集所有 Serve 结果。
	serveErrors := make(chan error, len(servers))
	var stopping atomic.Bool
	for _, entry := range servers {
		go func() {
			var err error
			switch serveErr := entry.serve(); {
			case serveErr == nil:
				err = fmt.Errorf("%s server returned unexpectedly", entry.name)
			case !stopping.Load() || !errors.Is(serveErr, http.ErrServerClosed):
				err = fmt.Errorf("%s server: %w", entry.name, serveErr)
			}
			serveErrors <- err
		}()
	}

	var serveErr error
	var restartRequested bool
	remaining := len(servers)
	select {
	case <-externalStop.Done():
	case <-externalStop.signals:
		externalStop.seen = true
	case <-control.RestartRequests(): // controller 已尝试发送并 flush 202。
		restartRequested = restart != nil
	case serveErr = <-serveErrors:
		remaining--
	}

	stopping.Store(true)
	traffic.stopAccepting(markShutdown, func() {
		if stopBackgroundScheduling != nil {
			stopBackgroundScheduling()
		}
		control.Stop()
	})
	log.Println("NEZHA>> Graceful::START")

	// 先限制传输层等待；到期主动关闭 socket，但不取消已经开始的写入。
	network, cancelNetwork := context.WithTimeout(context.Background(), budget.network)
	streamsDone := make(chan struct{})
	var streamErr error // close(streamsDone) 发布 RPC 完成与持久化结果。
	go func() {
		defer close(streamsDone)
		streamErr = stopStreams()
	}()
	networkErr := shutdownDashboardHTTP(network, servers)
	cancelNetwork()
	for range remaining {
		serveErr = errors.Join(serveErr, <-serveErrors)
	}
	for _, entry := range servers {
		if entry.listenerCloseErr != nil {
			// Serve 的最后一次 defer Close 也可能在 Shutdown 返回后才执行。
			if err := entry.listenerCloseErr(); err != nil && !errors.Is(networkErr, err) {
				networkErr = errors.Join(networkErr, fmt.Errorf("%s listener close: %w", entry.name, err))
			}
		}
	}

	producers, stopWaiting := dashboardDrainWait(budget, "dashboard HTTP requests and RPC handlers to finish")
	joined := dashboardProducersStopped{
		http: waitForDashboardDrain(producers, traffic.drained),
		rpc:  waitForDashboardDrain(producers, streamsDone),
	}
	var producerErr error
	if !joined.http {
		producerErr = errors.Join(producerErr, fmt.Errorf("dashboard requests still active: %w", producers.Err()))
	}
	if !joined.rpc {
		producerErr = errors.Join(producerErr, fmt.Errorf("dashboard RPC handlers or stream cleanup still active: %w", producers.Err()))
	} else {
		producerErr = errors.Join(producerErr, streamErr)
	}
	stopWaiting()

	// 后台队列有独立的慢告警阈值；传输层超时不能取消已接收的写入。
	storageErr := flushStorage(budget, joined)
	err := errors.Join(serveErr, networkErr, producerErr, storageErr)
	if err == nil {
		log.Println("NEZHA>> Graceful::END")
	}
	if !restartRequested {
		return err
	}
	if err != nil {
		if externalStop.received() {
			log.Println("NEZHA>> Dashboard restart canceled by external stop")
			return err
		}
		return fmt.Errorf("%w: %w", errDashboardRestart, err)
	}
	// 提交门直接消费已进入 Go 通知通道的信号。它与 execve 并不原子：内核
	// 在此之后递送的信号仍可能落入两者间的窗口；跨 exec 绝对优先需外部进程管理器仲裁。
	if externalStop.received() {
		log.Println("NEZHA>> Dashboard restart canceled by external stop")
		return nil
	}
	log.Println("NEZHA>> Dashboard restarting in place")
	if err := restart(); err != nil {
		return fmt.Errorf("%w: %w", errDashboardRestart, err)
	}
	return nil
}

func shutdownDashboardHTTP(ctx context.Context, servers []dashboardHTTPServer) error {
	results := make(chan error, len(servers))
	for _, entry := range servers {
		go func() {
			shutdownErr := entry.server.Shutdown(ctx)
			var closeErr error
			if shutdownErr != nil {
				closeErr = entry.server.Close()
			}
			var listenerErr error
			if entry.listenerCloseErr != nil {
				listenerErr = entry.listenerCloseErr()
			}
			// Shutdown 可能让 ctx.Err() 覆盖首次监听关闭错，二次 Close 也不一定看得到。
			if shutdownErr == context.DeadlineExceeded && ctx.Err() == context.DeadlineExceeded && closeErr == nil && listenerErr == nil {
				log.Printf("NEZHA>> %s graceful network shutdown timed out; remaining connections force-closed", entry.name)
				results <- nil
				return
			}
			err := errors.Join(shutdownErr, closeErr)
			if listenerErr != nil && !errors.Is(err, listenerErr) {
				err = errors.Join(err, fmt.Errorf("listener close: %w", listenerErr))
			}
			if err != nil {
				err = fmt.Errorf("%s network shutdown: %w", entry.name, err)
			}
			results <- err
		}()
	}

	var err error
	for range servers {
		err = errors.Join(err, <-results)
	}
	return err
}

func dashboardDrainWait(budget dashboardShutdownBudget, waitingFor string) (context.Context, func()) {
	ctx := context.Background()
	cancel := func() {}
	if budget.storageHard > 0 {
		ctx, cancel = context.WithTimeout(ctx, budget.storageHard)
	}
	if budget.storage <= 0 {
		return ctx, cancel
	}
	warn := time.AfterFunc(budget.storage, func() {
		log.Printf("NEZHA>> Still waiting for %s; storage will not be finalized while work is active", waitingFor)
	})
	return ctx, func() {
		warn.Stop()
		cancel()
	}
}

func waitForDashboardDrain(ctx context.Context, done <-chan struct{}) bool {
	select {
	case <-done:
		return true
	case <-ctx.Done():
		// 截止时间与完成信号同时就绪时，以明确完成为准。
		select {
		case <-done:
			return true
		default:
			return false
		}
	}
}

// dashboardTraffic 置于共享 mux 之外，覆盖前后端、流量、NAT 和 gRPC；
// 关闭 listener 并不能阻止已有 keep-alive/HTTP2 连接上排队的新请求。
// 同时跟踪 Hijack 接管的连接，避免 net/http 移交所有权后失去关闭它的机会。
type dashboardTraffic struct {
	mu          sync.Mutex
	stopping    bool
	active      int
	drained     chan struct{}
	requestStop context.Context
	cancel      context.CancelFunc
	hijacked    map[*dashboardHijackedConn]struct{}
}

func newDashboardTraffic() *dashboardTraffic {
	requestStop, cancel := context.WithCancel(context.Background())
	return &dashboardTraffic{
		drained:     make(chan struct{}),
		requestStop: requestStop,
		cancel:      cancel,
		hijacked:    make(map[*dashboardHijackedConn]struct{}),
	}
}

func (t *dashboardTraffic) wrap(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.mu.Lock()
		if t.stopping {
			t.mu.Unlock()
			http.Error(w, http.StatusText(http.StatusServiceUnavailable), http.StatusServiceUnavailable)
			return
		}
		t.active++
		ctx, cancel := context.WithCancel(r.Context())
		stop := context.AfterFunc(t.requestStop, cancel)
		t.mu.Unlock()
		defer func() {
			stop()
			cancel()
			t.mu.Lock()
			defer t.mu.Unlock()
			t.active--
			if t.stopping && t.active == 0 {
				close(t.drained)
			}
		}()

		// HTTP/2 原样传递（特别是 gRPC 所需的 Flusher），不虚报 Hijacker。
		if _, ok := w.(http.Hijacker); ok {
			w = &dashboardHijackWriter{ResponseWriter: w, traffic: t}
		}
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

// markShutdown 只允许做无阻塞的原子标记；任何观察到 503 的请求都已越过该分界。
func (t *dashboardTraffic) stopAccepting(markShutdown, stopBackgroundScheduling func()) {
	t.mu.Lock()
	if t.stopping {
		t.mu.Unlock()
		return
	}
	if markShutdown != nil {
		markShutdown()
	}
	t.stopping = true
	if t.active == 0 {
		close(t.drained)
	}
	hijacked := t.hijacked
	t.hijacked = nil
	t.mu.Unlock()

	// 封闭 HTTP 准入后，在锁外停止后台调度，再唤醒活跃的 handler。
	if stopBackgroundScheduling != nil {
		stopBackgroundScheduling()
	}
	// 保留每个原始请求的 deadline/values/客户端断线语义，同时唤醒等 Agent 的请求。
	t.cancel()
	for conn := range hijacked {
		closeDashboardHijackedTransport(conn.Conn)
	}
}

func closeDashboardHijackedTransport(conn net.Conn) {
	// 直接关 TLS 的底层连接，避免给每条升级连接等待 close_notify。
	// 原 handler 随即从阻塞的 I/O 返回，仍由其负责协议层清理。
	if c, ok := conn.(*tls.Conn); ok {
		conn = c.NetConn()
	}
	_ = conn.Close()
}

type dashboardHijackWriter struct {
	http.ResponseWriter
	traffic *dashboardTraffic
}

func (w *dashboardHijackWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

func (w *dashboardHijackWriter) FlushError() error {
	return http.NewResponseController(w.ResponseWriter).Flush()
}

func (w *dashboardHijackWriter) Flush() { _ = w.FlushError() }

func (w *dashboardHijackWriter) CloseNotify() <-chan bool {
	return w.ResponseWriter.(http.CloseNotifier).CloseNotify()
}

func (w *dashboardHijackWriter) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	conn, rw, err := w.ResponseWriter.(http.Hijacker).Hijack()
	if err != nil {
		return nil, nil, err
	}
	tracked := &dashboardHijackedConn{Conn: conn, traffic: w.traffic}
	w.traffic.mu.Lock()
	if w.traffic.stopping {
		w.traffic.mu.Unlock()
		closeDashboardHijackedTransport(conn)
		// Hijack 已成功，保持调用方的所有权语义（不可再写 HTTP 错误响应）。
		return tracked, rw, nil
	}
	w.traffic.hijacked[tracked] = struct{}{}
	w.traffic.mu.Unlock()
	return tracked, rw, nil
}

type dashboardHijackedConn struct {
	net.Conn
	traffic *dashboardTraffic
}

func (conn *dashboardHijackedConn) Close() error {
	err := conn.Conn.Close()
	conn.traffic.mu.Lock()
	delete(conn.traffic.hijacked, conn)
	conn.traffic.mu.Unlock()
	return err
}
