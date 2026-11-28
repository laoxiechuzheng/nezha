package main

import (
	"errors"
	"log"
	"net"

	"google.golang.org/grpc"

	serviceRPC "github.com/nezhahq/nezha/service/rpc"
)

func stopDashboardStreams(server *grpc.Server, handler *serviceRPC.NezhaHandler) error {
	// ServeHTTP 的 transport 收到 Drain 会取消，不等待 Agent 自行断开；
	// gRPC 仍要等待已启动的 RPC 方法完成，期间 IOStream 也需要注册表摘除。
	rpcDone := make(chan struct{})
	go func() {
		defer close(rpcDone)
		server.GracefulStop()
	}()
	if err := handler.ShutdownIOStreams(); err != nil && !errors.Is(err, net.ErrClosed) {
		// 端点已摘除；传输/请求和数据是否真正结束由后续等待单独确认。
		log.Printf("NEZHA>> close detached dashboard I/O streams: %v", err)
	}
	<-rpcDone
	return handler.PersistenceError()
}
