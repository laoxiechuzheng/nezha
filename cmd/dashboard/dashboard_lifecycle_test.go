package main

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gorilla/websocket"
	"github.com/stretchr/testify/require"

	"github.com/nezhahq/nezha/cmd/dashboard/controller"
	"github.com/nezhahq/nezha/service/singleton"
)

type testDashboardControl struct {
	requests chan struct{}
	stopping chan struct{}
}

func newTestDashboardControl() *testDashboardControl {
	return &testDashboardControl{requests: make(chan struct{}), stopping: make(chan struct{})}
}

func (c *testDashboardControl) RestartRequests() <-chan struct{} { return c.requests }
func (c *testDashboardControl) Stop()                            { close(c.stopping) }

var testDashboardBudget = dashboardShutdownBudget{network: time.Second, storage: time.Second}

func noDashboardStreamError() error { return nil }

func noDashboardStorageError(dashboardShutdownBudget, dashboardProducersStopped) error { return nil }

func runTestDashboardLifecycle(ctx context.Context, control dashboardRestartControl, restart func() error,
	traffic *dashboardTraffic, stopStreams func() error, flushStorage func(dashboardShutdownBudget, dashboardProducersStopped) error,
	budget dashboardShutdownBudget, servers []dashboardHTTPServer) error {
	return runDashboardLifecycle(&dashboardExternalStop{Context: ctx}, control, restart, traffic, nil, nil, stopStreams, flushStorage, budget, servers)
}

// channel writer 让用例精确跨过慢告警或信号提交门，不依赖随机调度。
type dashboardLogObserver func(string)

func (observe dashboardLogObserver) Write(p []byte) (int, error) {
	observe(string(p))
	return len(p), nil
}

func TestDashboardLifecycleOnlyRestartsWhenRequested(t *testing.T) {
	serveFailure := errors.New("listener failed")
	for _, tc := range []struct {
		name        string
		strikes     func(control *testDashboardControl, stop context.CancelFunc)
		serveError  error
		restartWant bool
		supported   bool
	}{
		{"restart", func(c *testDashboardControl, _ context.CancelFunc) { close(c.requests) }, http.ErrServerClosed, true, true},
		{"external stop", func(_ *testDashboardControl, stop context.CancelFunc) { stop() }, http.ErrServerClosed, false, true},
		{"stop beats queued restart", func(c *testDashboardControl, stop context.CancelFunc) { close(c.requests); stop() }, http.ErrServerClosed, false, true},
		{"unsupported restart", func(c *testDashboardControl, _ context.CancelFunc) { close(c.requests) }, http.ErrServerClosed, false, false},
		{"serve error", func(_ *testDashboardControl, _ context.CancelFunc) {}, serveFailure, false, true},
		{"serve error with restart ready", func(c *testDashboardControl, _ context.CancelFunc) { close(c.requests) }, serveFailure, false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, stop := context.WithTimeout(t.Context(), 3*time.Second)
			defer stop()
			control := newTestDashboardControl()
			tc.strikes(control, stop)
			traffic := newDashboardTraffic()
			streamsStopped := false
			flushed := false
			restarted := false
			execFailure := errors.New("exec unavailable")
			var restart func() error
			if tc.supported {
				restart = func() error {
					restarted = true
					if !flushed {
						t.Error("exec before storage cleanup")
					}
					return execFailure
				}
			}
			servers := []dashboardHTTPServer{
				{name: "HTTP", server: new(http.Server), serve: func() error { <-control.stopping; return http.ErrServerClosed }},
				{name: "HTTPS", server: new(http.Server), serve: func() error {
					if tc.serveError == http.ErrServerClosed {
						<-control.stopping
					}
					return tc.serveError
				}},
			}
			err := runTestDashboardLifecycle(ctx, control, restart, traffic, func() error { streamsStopped = true; return nil }, func(_ dashboardShutdownBudget, joined dashboardProducersStopped) error {
				if !joined.http || !joined.rpc || !streamsStopped {
					t.Error("storage cleanup before streams stopped")
				}
				flushed = true
				return nil
			}, testDashboardBudget, servers)
			if restarted != tc.restartWant || !flushed {
				t.Errorf("restarted = %v, flushed = %v; want %v, true", restarted, flushed, tc.restartWant)
			}
			switch {
			case tc.restartWant:
				if !errors.Is(err, execFailure) || !strings.Contains(err.Error(), "dashboard restart failed") {
					t.Errorf("restart error = %v", err)
				}
			case tc.serveError == serveFailure:
				if !errors.Is(err, serveFailure) || !strings.Contains(err.Error(), "HTTPS server") {
					t.Errorf("serve error = %v", err)
				}
			default:
				if err != nil {
					t.Errorf("shutdown error = %v", err)
				}
			}
		})
	}
}

func TestDashboardLifecycleExternalStopDuringCleanupCancelsRestart(t *testing.T) {
	ctx, stop := context.WithCancel(t.Context())
	defer stop()
	control := newTestDashboardControl()
	close(control.requests)
	var cleanup bool
	err := runTestDashboardLifecycle(ctx, control, func() error {
		t.Error("exec after signal received during cleanup")
		return nil
	}, newDashboardTraffic(), noDashboardStreamError, func(_ dashboardShutdownBudget, joined dashboardProducersStopped) error {
		if !joined.http || !joined.rpc {
			t.Error("stream cleanup unexpectedly timed out")
		}
		cleanup = true
		stop()
		return nil
	}, testDashboardBudget, nil)
	if err != nil || !cleanup {
		t.Fatalf("cleanup = %v, error = %v", cleanup, err)
	}
}

func TestDashboardLifecycleSignalAtRestartCommitCancelsExec(t *testing.T) {
	control := newTestDashboardControl()
	close(control.requests)
	signals := make(chan os.Signal, 2)
	externalStop := &dashboardExternalStop{Context: t.Context(), signals: signals}
	defer log.SetOutput(log.Writer())
	announcedRestart := false
	log.SetOutput(dashboardLogObserver(func(line string) {
		if strings.Contains(line, "Graceful::END") {
			// 排空完成、即将进入最终交接检查时，同步交付已送达 Go 的信号。
			signals <- os.Interrupt
		}
		if strings.Contains(line, "Dashboard restarting in place") {
			announcedRestart = true
		}
	}))
	flushed := false
	err := runDashboardLifecycle(externalStop, control, func() error {
		t.Error("exec after a delivered external signal at the handoff")
		return nil
	}, newDashboardTraffic(), nil, nil, noDashboardStreamError, func(_ dashboardShutdownBudget, joined dashboardProducersStopped) error {
		flushed = joined.http && joined.rpc
		return nil
	}, testDashboardBudget, nil)
	if err != nil || !flushed || !externalStop.seen || len(signals) != 0 || announcedRestart {
		t.Fatalf("handoff error=%v, flushed=%t, observed stop=%t, pending signals=%d, announced restart=%t", err, flushed, externalStop.seen, len(signals), announcedRestart)
	}
}

func TestDashboardLifecycleFlushesResponseBeforeShutdown(t *testing.T) {
	control := newTestDashboardControl()
	traffic := newDashboardTraffic()
	requestStarted := make(chan struct{})
	allowFlush := make(chan struct{})
	flushResponse := sync.OnceFunc(func() { close(allowFlush) })
	defer flushResponse()
	listener := dashboardTestListener(t)
	server := &http.Server{Handler: traffic.wrap(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/restart-fixture" {
			t.Error("unexpected request at test handler")
			return
		}
		close(requestStarted)
		<-allowFlush
		if r.Context().Err() != nil {
			t.Error("restart request canceled before attempting 202")
		}
		w.Header().Set("Content-Length", "8")
		w.WriteHeader(http.StatusAccepted)
		_, _ = io.WriteString(w, "accepted")
		if err := http.NewResponseController(w).Flush(); err != nil {
			t.Errorf("flush restart response: %v", err)
		}
		close(control.requests)
	}))}
	defer server.Close()
	lifecycleDone := make(chan error, 1)
	restarted := make(chan struct{}, 1)
	go func() {
		lifecycleDone <- runTestDashboardLifecycle(t.Context(), control, func() error {
			restarted <- struct{}{}
			return nil
		}, traffic, noDashboardStreamError, noDashboardStorageError, testDashboardBudget, []dashboardHTTPServer{{name: "HTTP", server: server, serve: func() error { return server.Serve(listener) }}})
	}()

	client := &http.Client{Timeout: 3 * time.Second}
	defer client.CloseIdleConnections()
	response := make(chan error, 1)
	go func() {
		resp, err := client.Post(dashboardTestURL(listener)+"/restart-fixture", "application/json", nil)
		if err != nil {
			response <- err
			return
		}
		defer resp.Body.Close()
		body, err := io.ReadAll(resp.Body)
		if resp.StatusCode != http.StatusAccepted || string(body) != "accepted" || err != nil {
			response <- fmt.Errorf("response = %d %q, %v", resp.StatusCode, body, err)
			return
		}
		response <- nil
	}()

	dashboardTestWait(t, requestStarted)
	select {
	case <-control.stopping:
		t.Fatal("stopped before handler attempted to write/flush")
	default:
	}
	flushResponse()
	if err := dashboardTestWait(t, response); err != nil {
		t.Fatal(err)
	}
	if err := dashboardTestWait(t, lifecycleDone); err != nil {
		t.Fatal(err)
	}
	dashboardTestWait(t, restarted)
}

func TestDashboardLifecycleHTTP503FollowsShutdownCutoff(t *testing.T) {
	if !runDashboardInChild(t) {
		return
	}
	_, releaseAudit := startBlockedDashboardMCPAudit(t, t.TempDir())

	traffic := newDashboardTraffic()
	server := &http.Server{Handler: traffic.wrap(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))}
	listener := dashboardTestListener(t)
	control := newTestDashboardControl()
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	scheduling, allowNetwork := make(chan struct{}), make(chan struct{})
	releaseNetwork := sync.OnceFunc(func() { close(allowNetwork) })
	finished := make(chan struct{})
	var shutdownErr error
	go func() {
		defer close(finished)
		shutdownErr = runDashboardLifecycle(&dashboardExternalStop{Context: ctx}, control, nil, traffic, singleton.BeginDashboardShutdown, func() {
			close(scheduling)
			<-allowNetwork
		}, noDashboardStreamError, noDashboardStorageError, testDashboardBudget,
			[]dashboardHTTPServer{{name: "HTTP", server: server, serve: func() error { return server.Serve(listener) }}})
	}()
	defer func() {
		releaseNetwork()
		cancel()
		dashboardTestWait(t, finished)
	}()

	client := &http.Client{Timeout: 3 * time.Second}
	defer client.CloseIdleConnections()
	firstAccepted := make(chan struct{})
	accepted := sync.OnceFunc(func() { close(firstAccepted) })
	type probeResult struct {
		status int
		cutoff bool
		err    error
	}
	probes := make(chan probeResult, 2)
	var clients sync.WaitGroup
	for range cap(probes) {
		clients.Go(func() {
			req, err := http.NewRequestWithContext(ctx, http.MethodGet, dashboardTestURL(listener), nil)
			if err != nil {
				probes <- probeResult{err: err}
				return
			}
			for {
				resp, err := client.Do(req)
				if err != nil {
					probes <- probeResult{err: err}
					return
				}
				result := probeResult{status: resp.StatusCode, cutoff: singleton.IsDashboardShuttingDown()}
				_ = resp.Body.Close()
				if result.status != http.StatusNoContent {
					probes <- result
					return
				}
				accepted()
			}
		})
	}
	defer func() {
		cancel()
		clients.Wait()
	}()

	dashboardTestWait(t, firstAccepted)
	require.False(t, singleton.IsDashboardShuttingDown())
	close(control.requests)
	dashboardTestWait(t, scheduling)
	checkRefused := func(result probeResult) {
		t.Helper()
		require.NoError(t, result.err)
		require.Equal(t, http.StatusServiceUnavailable, result.status)
		require.True(t, result.cutoff, "HTTP 503 was visible before the shared shutdown cutoff")
	}
	first503 := dashboardTestWait(t, probes)
	// 读到 503 后立即为已准入的审计释放 SQLite 写入，停调度回调仍被阻塞。
	releaseAudit()
	drained, auditErr := controller.ShutdownMCPAudit(ctx)
	checkRefused(first503)
	require.True(t, drained)
	require.ErrorContains(t, auditErr, "fixture audit SQLite insert failed")
	checkRefused(dashboardTestWait(t, probes))
	releaseNetwork()
	dashboardTestWait(t, finished)
	require.NoError(t, shutdownErr)
}

func TestDashboardLifecycleHTTPTimeoutCanRecover(t *testing.T) {
	closeFailure := errors.New("first listener close failed")
	for _, tc := range []struct {
		name         string
		handlerExits bool
		waitSoft     bool
		storageHard  time.Duration
		listenerErr  error
		wantExec     int
	}{
		{name: "closed connection then successful flush", handlerExits: true, wantExec: 1},
		{name: "closed connection but live HTTP handler", storageHard: 80 * time.Millisecond},
		{name: "active write outlives soft deadline", handlerExits: true, waitSoft: true, wantExec: 1},
		{name: "first listener close error outlives network deadline", handlerExits: true, listenerErr: closeFailure},
	} {
		t.Run(tc.name, func(t *testing.T) {
			control := newTestDashboardControl()
			traffic := newDashboardTraffic()
			entered, networkCanceled, handlerBlocked := make(chan struct{}), make(chan struct{}), make(chan struct{})
			releaseHandler := sync.OnceFunc(func() { close(handlerBlocked) })
			defer releaseHandler()
			var rawListener net.Listener = dashboardTestListener(t)
			if tc.listenerErr != nil {
				rawListener = dashboardFailingCloseListener{Listener: rawListener, err: tc.listenerErr}
			}
			listener := &dashboardTrackedListener{Listener: rawListener}
			server := &http.Server{Handler: traffic.wrap(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
				close(entered)
				<-r.Context().Done()
				close(networkCanceled)
				// 传输已断开与 handler 已结束是两个独立事件。
				<-handlerBlocked
			}))}
			defer server.Close()
			softWarning := make(chan struct{})
			if tc.waitSoft {
				defer log.SetOutput(log.Writer())
				log.SetOutput(dashboardLogObserver(func(line string) {
					if strings.Contains(line, "Still waiting for dashboard HTTP requests and RPC handlers") {
						close(softWarning)
					}
				}))
			}
			lifecycleDone := make(chan error, 1)
			flushCalled := make(chan struct{})
			execCalls := 0
			budget := dashboardShutdownBudget{network: 40 * time.Millisecond, storage: 30 * time.Millisecond, storageHard: tc.storageHard}
			go func() {
				lifecycleDone <- runTestDashboardLifecycle(t.Context(), control, func() error {
					execCalls++
					select {
					case <-flushCalled:
					default:
						t.Error("exec before storage cleanup")
					}
					return nil
				}, traffic, noDashboardStreamError, func(_ dashboardShutdownBudget, joined dashboardProducersStopped) error {
					if joined.http != tc.handlerExits || !joined.rpc {
						t.Errorf("producer state = %+v", joined)
					}
					close(flushCalled)
					return nil
				}, budget, []dashboardHTTPServer{{name: "HTTP", server: server, listenerCloseErr: listener.CloseError, serve: func() error { return server.Serve(listener) }}})
			}()

			conn, err := net.DialTimeout("tcp", listener.Addr().String(), time.Second)
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			if err := conn.SetReadDeadline(time.Now().Add(3 * time.Second)); err != nil {
				t.Fatal(err)
			}
			if _, err := fmt.Fprint(conn, "GET /hang HTTP/1.1\r\nHost: localhost\r\n\r\n"); err != nil {
				t.Fatal(err)
			}
			dashboardTestWait(t, entered)
			close(control.requests)
			dashboardTestWait(t, networkCanceled)
			// 必须先让 Shutdown 超时并强制 Close，才可以释放已入 handler。
			if _, err := conn.Read(make([]byte, 1)); !errors.Is(err, io.EOF) {
				t.Fatalf("HTTP connection was not force-closed: %v", err)
			}
			if tc.listenerErr != nil {
				if err := server.Close(); err != nil {
					t.Fatalf("after net/http detached the listener, Close = %v; fixture did not reproduce the lost error", err)
				}
			}
			if tc.waitSoft {
				dashboardTestWait(t, softWarning)
				select {
				case <-flushCalled:
					t.Fatal("storage finalization started while an HTTP write was still active")
				case err := <-lifecycleDone:
					t.Fatalf("soft warning ended shutdown early: %v", err)
				case <-time.After(60 * time.Millisecond):
				}
				select {
				case <-flushCalled:
					t.Fatal("storage callback ran before the in-flight HTTP handler completed")
				default:
				}
			}
			if tc.handlerExits {
				releaseHandler()
			}
			late := httptest.NewRecorder()
			traffic.wrap(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { t.Error("accepted a new request after stop") })).
				ServeHTTP(late, httptest.NewRequest(http.MethodGet, "/late", nil))
			if late.Code != http.StatusServiceUnavailable {
				t.Errorf("late request status = %d", late.Code)
			}
			err = dashboardTestWait(t, lifecycleDone)
			dashboardTestWait(t, flushCalled)
			if execCalls != tc.wantExec {
				t.Errorf("exec calls = %d, want %d", execCalls, tc.wantExec)
			}
			switch {
			case tc.listenerErr != nil:
				if !errors.Is(err, errDashboardRestart) || !errors.Is(err, context.DeadlineExceeded) || !errors.Is(err, tc.listenerErr) {
					t.Errorf("network deadline lost the listener failure: %v", err)
				}
			case tc.handlerExits:
				if err != nil {
					t.Errorf("recovered network timeout should not fail restart: %v", err)
				}
			default:
				if !errors.Is(err, errDashboardRestart) || !errors.Is(err, context.DeadlineExceeded) || !strings.Contains(err.Error(), "dashboard requests still active") {
					t.Errorf("live handler must prevent restart: %v", err)
				}
			}
		})
	}
}

type dashboardFailingCloseListener struct {
	net.Listener
	err error
}

func (l dashboardFailingCloseListener) Close() error { return errors.Join(l.Listener.Close(), l.err) }

func TestDashboardLifecycleNetworkCloseErrorPreventsExec(t *testing.T) {
	failure := errors.New("listener close failed")
	listener := dashboardFailingCloseListener{Listener: dashboardTestListener(t), err: failure}
	started := make(chan struct{})
	server := &http.Server{BaseContext: func(net.Listener) context.Context {
		close(started) // Serve 已经注册 listener。
		return context.Background()
	}}
	control := newTestDashboardControl()
	var flushed bool
	done := make(chan error, 1)
	go func() {
		done <- runTestDashboardLifecycle(t.Context(), control, func() error {
			t.Error("exec after network close failure")
			return nil
		}, newDashboardTraffic(), noDashboardStreamError, func(_ dashboardShutdownBudget, joined dashboardProducersStopped) error {
			if !joined.http || !joined.rpc {
				t.Errorf("unexpected live producer: %+v", joined)
			}
			flushed = true
			return nil
		}, testDashboardBudget, []dashboardHTTPServer{{name: "HTTP", server: server, serve: func() error { return server.Serve(listener) }}})
	}()
	dashboardTestWait(t, started)
	close(control.requests)
	err := dashboardTestWait(t, done)
	if !flushed || !errors.Is(err, errDashboardRestart) || !errors.Is(err, failure) {
		t.Fatalf("flushed = %t, error = %v; want listener close failure", flushed, err)
	}
}

func TestDashboardLifecycleHTTPSCertificateFailureClosesListener(t *testing.T) {
	for _, badPEM := range []bool{false, true} {
		t.Run(fmt.Sprintf("bad_pem=%t", badPEM), func(t *testing.T) {
			listener := dashboardTestListener(t)
			dir := t.TempDir()
			cert, key := filepath.Join(dir, "cert.pem"), filepath.Join(dir, "key.pem")
			if badPEM {
				for _, path := range []string{cert, key} {
					if err := os.WriteFile(path, []byte("not PEM"), 0o600); err != nil {
						t.Fatal(err)
					}
				}
			}
			server := new(http.Server)
			entry := newDashboardHTTPSServer(server, cert, key, func() (net.Listener, error) { return listener, nil })
			control := newTestDashboardControl()
			close(control.requests) // 有重启请求也不能吞掉 TLS 启动错误。
			err := runTestDashboardLifecycle(t.Context(), control, func() error {
				t.Error("exec after HTTPS certificate failure")
				return nil
			}, newDashboardTraffic(), noDashboardStreamError, noDashboardStorageError, testDashboardBudget, []dashboardHTTPServer{entry})
			if err == nil || !strings.Contains(err.Error(), "HTTPS server:") {
				t.Fatalf("missing HTTPS serve error: %v", err)
			}
			if badPEM {
				if !strings.Contains(err.Error(), "failed to find any PEM data") {
					t.Fatalf("missing invalid PEM error: %v", err)
				}
			} else {
				var pathErr *os.PathError
				if !errors.Is(err, os.ErrNotExist) || !errors.As(err, &pathErr) || pathErr.Path != cert {
					t.Fatalf("missing certificate path error: %v", err)
				}
			}
			assertDashboardTCPListenerClosed(t, listener)
		})
	}
}

func TestDashboardLifecycleStopBeforeHTTPSRegistersListener(t *testing.T) {
	ctx, stop := context.WithCancel(t.Context())
	defer stop()
	server := &http.Server{TLSConfig: &tls.Config{
		GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
			return nil, errors.New("unexpected TLS handshake")
		},
	}}
	shutdownStarted := make(chan struct{})
	server.RegisterOnShutdown(func() { close(shutdownStarted) })
	listener := dashboardTestListener(t)
	opening, allowOpen := make(chan struct{}), make(chan struct{})
	releaseOpen := sync.OnceFunc(func() { close(allowOpen) })
	defer releaseOpen()
	entry := newDashboardHTTPSServer(server, "", "", func() (net.Listener, error) {
		close(opening)
		<-allowOpen
		return listener, nil
	})
	serveResult := make(chan error, 1)
	serve := entry.serve
	entry.serve = func() error {
		err := serve()
		serveResult <- err
		return err
	}
	control := newTestDashboardControl()
	done := make(chan error, 1)
	go func() {
		done <- runTestDashboardLifecycle(ctx, control, func() error {
			t.Error("exec after early HTTPS shutdown")
			return nil
		}, newDashboardTraffic(), noDashboardStreamError, noDashboardStorageError, testDashboardBudget, []dashboardHTTPServer{entry})
	}()
	dashboardTestWait(t, opening)
	stop()
	dashboardTestWait(t, shutdownStarted) // net/http 已开始 Shutdown，此时 tracked listener 还未赋值。
	select {
	case err := <-done:
		t.Fatalf("shutdown returned before its HTTPS Serve finished: %v", err)
	default:
	}
	releaseOpen()
	if err := dashboardTestWait(t, serveResult); !errors.Is(err, http.ErrServerClosed) {
		t.Fatalf("late HTTPS Serve = %v, want http.ErrServerClosed", err)
	}
	if err := dashboardTestWait(t, done); err != nil {
		t.Fatalf("early HTTPS shutdown: %v", err)
	}
	assertDashboardTCPListenerClosed(t, listener)
}

func assertDashboardTCPListenerClosed(t *testing.T, listener net.Listener) {
	t.Helper()
	// 立即的 deadline 让夹具在监听器泄漏时也不会卡在 Accept。
	if err := listener.(*net.TCPListener).SetDeadline(time.Now()); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("HTTPS listener not closed: %v", err)
	}
}

func TestDashboardLifecycleStreamTimeoutFlushesWithoutExec(t *testing.T) {
	for _, restartRequested := range []bool{false, true} {
		t.Run(fmt.Sprintf("restart=%v", restartRequested), func(t *testing.T) {
			ctx, stop := context.WithTimeout(t.Context(), 3*time.Second)
			defer stop()
			control := newTestDashboardControl()
			if restartRequested {
				close(control.requests)
			} else {
				stop()
			}
			allowStreamExit := make(chan struct{})
			defer close(allowStreamExit)
			flushed := false
			err := runTestDashboardLifecycle(ctx, control, func() error {
				t.Error("exec with live RPC handlers")
				return nil
			}, newDashboardTraffic(), func() error { <-allowStreamExit; return nil }, func(_ dashboardShutdownBudget, joined dashboardProducersStopped) error {
				if !joined.http || joined.rpc {
					t.Error("timed-out producer was reported as joined")
				}
				flushed = true
				return nil
			}, dashboardShutdownBudget{network: time.Second, storageHard: 20 * time.Millisecond}, nil)
			if !flushed || !errors.Is(err, context.DeadlineExceeded) || errors.Is(err, errDashboardRestart) != restartRequested {
				t.Fatalf("flushed = %v, error = %v, restart=%v", flushed, err, restartRequested)
			}
		})
	}
}

func TestDashboardLifecyclePersistenceErrorPreventsExec(t *testing.T) {
	failure := errors.New("database write failed")
	for _, interrupt := range []bool{false, true} {
		t.Run(fmt.Sprintf("external_stop=%t", interrupt), func(t *testing.T) {
			ctx, stop := context.WithCancel(t.Context())
			defer stop()
			control := newTestDashboardControl()
			close(control.requests)
			err := runTestDashboardLifecycle(ctx, control, func() error {
				t.Error("exec after storage failure")
				return nil
			}, newDashboardTraffic(), noDashboardStreamError, func(_ dashboardShutdownBudget, joined dashboardProducersStopped) error {
				if !joined.http || !joined.rpc {
					t.Error("did not drain producers with an independent storage budget")
				}
				if interrupt {
					stop()
				}
				return failure
			}, testDashboardBudget, nil)
			if !errors.Is(err, failure) || errors.Is(err, errDashboardRestart) == interrupt {
				t.Fatalf("shutdown error = %v", err)
			}
		})
	}
}

func TestDashboardTrafficCancelsAgentWaitWithoutClientDisconnect(t *testing.T) {
	traffic := newDashboardTraffic()
	entered := make(chan struct{})
	handler := traffic.wrap(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		close(entered)
		<-r.Context().Done()
		if !errors.Is(r.Context().Err(), context.Canceled) {
			t.Error("agent wait did not receive shutdown cancellation")
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	server := httptest.NewServer(handler)
	defer server.Close()
	client := &http.Client{Timeout: 3 * time.Second}
	response := make(chan error, 1)
	go func() {
		resp, err := client.Get(server.URL)
		if err != nil {
			response <- err
			return
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusNoContent {
			response <- fmt.Errorf("response status = %d", resp.StatusCode)
			return
		}
		response <- nil
	}()
	dashboardTestWait(t, entered)
	traffic.stopAccepting(nil, nil)
	// 不关闭 listener/客户端，只有服务端生命周期取消能完成请求。
	if err := dashboardTestWait(t, response); err != nil {
		t.Fatal(err)
	}
	dashboardTestWait(t, traffic.drained)
}

func TestDashboardTrafficClosesHijackedWebSocketAndNAT(t *testing.T) {
	for _, name := range []string{"HTTP", "HTTPS"} {
		t.Run(name, func(t *testing.T) { testDashboardHijackedStreams(t, name == "HTTPS") })
	}
}

func testDashboardHijackedStreams(t *testing.T, overTLS bool) {
	traffic := newDashboardTraffic()
	websocketClosed := make(chan bool, 1)
	natClosed := make(chan bool, 1)
	upgrader := websocket.Upgrader{}
	handler := traffic.wrap(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/ws":
			conn, err := upgrader.Upgrade(w, r, nil)
			if err != nil {
				t.Errorf("upgrade websocket: %v", err)
				return
			}
			defer conn.Close()
			_, _, err = conn.ReadMessage()
			websocketClosed <- err != nil
		case "/nat":
			conn, rw, err := w.(http.Hijacker).Hijack()
			if err != nil {
				t.Errorf("hijack NAT: %v", err)
				return
			}
			defer conn.Close()
			if _, err := rw.WriteString("HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"); err != nil {
				t.Errorf("write NAT headers: %v", err)
				return
			}
			if err := rw.Flush(); err != nil {
				t.Errorf("flush NAT headers: %v", err)
				return
			}
			_, err = rw.ReadByte()
			natClosed <- err != nil
		}
	}))
	server := httptest.NewUnstartedServer(handler)
	dialer := websocket.Dialer{HandshakeTimeout: 3 * time.Second}
	if overTLS {
		server.StartTLS()
		dialer.TLSClientConfig = server.Client().Transport.(*http.Transport).TLSClientConfig
	} else {
		server.Start()
	}
	defer server.Close()
	wsClient, _, err := dialer.Dial("ws"+strings.TrimPrefix(server.URL, "http")+"/ws", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer wsClient.Close()
	tcpDialer := &net.Dialer{Timeout: 3 * time.Second}
	var raw net.Conn
	if overTLS {
		raw, err = tls.DialWithDialer(tcpDialer, "tcp", server.Listener.Addr().String(), dialer.TLSClientConfig)
	} else {
		raw, err = tcpDialer.Dial("tcp", server.Listener.Addr().String())
	}
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	if err := raw.SetDeadline(time.Now().Add(3 * time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, err := fmt.Fprint(raw, "GET /nat HTTP/1.1\r\nHost: localhost\r\n\r\n"); err != nil {
		t.Fatal(err)
	}
	resp, err := http.ReadResponse(bufio.NewReader(raw), nil)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	traffic.stopAccepting(nil, nil)
	if ws, nat := dashboardTestWait(t, websocketClosed), dashboardTestWait(t, natClosed); !ws || !nat {
		t.Errorf("connections interrupted: WebSocket=%v NAT=%v", ws, nat)
	}
	dashboardTestWait(t, traffic.drained)
	late := httptest.NewRecorder()
	handler.ServeHTTP(late, httptest.NewRequest(http.MethodGet, "/ws", nil))
	if late.Code != http.StatusServiceUnavailable {
		t.Fatalf("late request status = %d", late.Code)
	}
}

func dashboardTestListener(t *testing.T) net.Listener {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	return listener
}

func dashboardTestURL(listener net.Listener) string { return "http://" + listener.Addr().String() }

func dashboardTestWait[T any](t *testing.T, ch <-chan T) T {
	t.Helper()
	select {
	case value := <-ch:
		return value
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for lifecycle event")
		var zero T
		return zero
	}
}
