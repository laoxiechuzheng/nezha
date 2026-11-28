package main

import (
	"context"
	"errors"
	"net/http"
	"sync"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"

	"github.com/nezhahq/nezha/pkg/grpcx"
	pb "github.com/nezhahq/nezha/proto"
	serviceRPC "github.com/nezhahq/nezha/service/rpc"
)

type dashboardDrainService struct {
	pb.UnimplementedNezhaServiceServer
	registry      *serviceRPC.NezhaHandler
	attached      chan error
	requestActive chan struct{}
	requestCancel chan struct{}
	finishRequest chan struct{}
}

func (s *dashboardDrainService) IOStream(stream pb.NezhaService_IOStreamServer) error {
	wrapper := grpcx.NewIOStreamWrapper(stream)
	err := s.registry.AgentConnected("dashboard-lifecycle-test", wrapper)
	s.attached <- err
	if err != nil {
		return err
	}
	// 与实际 IOStream 一样，仅 transport cancel 不能解除这个等待。
	wrapper.Wait()
	return nil
}

func (s *dashboardDrainService) RequestTask(stream pb.NezhaService_RequestTaskServer) error {
	close(s.requestActive)
	<-stream.Context().Done()
	close(s.requestCancel)
	// 模拟收到断开后仍在提交最后一个报告的 RPC 处理器。
	<-s.finishRequest
	return stream.Context().Err()
}

func TestDashboardStopsGRPCServeHTTPAndJoinsActualHandlers(t *testing.T) {
	registry := serviceRPC.NewNezhaHandler()
	if err := registry.CreateStream("dashboard-lifecycle-test", 1, 1); err != nil {
		t.Fatal(err)
	}
	svc := &dashboardDrainService{
		registry: registry, attached: make(chan error, 1), requestActive: make(chan struct{}),
		requestCancel: make(chan struct{}), finishRequest: make(chan struct{}),
	}
	finishRequest := sync.OnceFunc(func() { close(svc.finishRequest) })
	defer finishRequest()

	grpcServer := grpc.NewServer()
	pb.RegisterNezhaServiceServer(grpcServer, svc)
	traffic := newDashboardTraffic()
	listener := dashboardTestListener(t)
	server := &http.Server{Handler: traffic.wrap(grpcServer), Protocols: new(http.Protocols)}
	server.Protocols.SetHTTP1(true)
	server.Protocols.SetUnencryptedHTTP2(true)
	defer server.Close()

	externalStop, stop := context.WithCancel(t.Context())
	defer stop()
	control := newTestDashboardControl()
	done := make(chan error, 1)
	flushed := false
	go func() {
		done <- runTestDashboardLifecycle(externalStop, control, nil, traffic, func() error {
			return stopDashboardStreams(grpcServer, registry)
		}, func(_ dashboardShutdownBudget, joined dashboardProducersStopped) error {
			flushed = joined.http && joined.rpc
			return nil
		}, testDashboardBudget, []dashboardHTTPServer{{name: "HTTP", server: server, serve: func() error { return server.Serve(listener) }}})
	}()

	conn, err := grpc.NewClient(listener.Addr().String(), grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	client := pb.NewNezhaServiceClient(conn)
	ctx, cancel := context.WithTimeout(t.Context(), 4*time.Second)
	defer cancel()
	// 建立两个真实 HTTP/2 gRPC stream，不发送任何真实 Agent 数据。
	stream, err := client.IOStream(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err := dashboardTestWait(t, svc.attached); err != nil {
		t.Fatal(err)
	}
	if _, err := client.RequestTask(ctx); err != nil {
		t.Fatal(err)
	}
	dashboardTestWait(t, svc.requestActive)
	stop()
	dashboardTestWait(t, svc.requestCancel)
	_, err = stream.Recv()
	if err == nil || errors.Is(ctx.Err(), context.DeadlineExceeded) {
		t.Fatalf("IOStream after shutdown: %v (client context: %v)", err, ctx.Err())
	}
	select {
	case err := <-done:
		t.Fatalf("shutdown returned before gRPC method finished: %v", err)
	default:
	}
	finishRequest()
	if err := dashboardTestWait(t, done); err != nil {
		t.Fatal(err)
	}
	if !flushed || registry.StreamCount() != 0 {
		t.Errorf("flushed = %v, pending streams = %d", flushed, registry.StreamCount())
	}
}
