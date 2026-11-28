package main

import (
	"fmt"
	"net"
	"sync"
)

type dashboardListenerKind string

const (
	dashboardHTTPListener    dashboardListenerKind = "http"
	dashboardHTTPSListener   dashboardListenerKind = "https"
	dashboardReceiptListener dashboardListenerKind = "receipt"
)

func dashboardListenerAddress(host string, port uint16) string {
	return fmt.Sprintf("%s:%d", host, port)
}

// dashboardTrackedListener 保留首个底层 Close 的结果，即使 net/http 先返回了超时。
type dashboardTrackedListener struct {
	net.Listener
	mu       sync.Mutex
	closed   bool
	closeErr error
}

func (l *dashboardTrackedListener) Close() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if !l.closed {
		l.closed = true
		l.closeErr = l.Listener.Close()
	}
	return l.closeErr
}

func (l *dashboardTrackedListener) CloseError() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.closeErr
}
