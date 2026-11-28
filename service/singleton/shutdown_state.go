package singleton

import "sync/atomic"

var dashboardShuttingDown atomic.Bool

// BeginDashboardShutdown 原子标记进程已进入停机排空阶段，作为全系统单一线性化分界点。
func BeginDashboardShutdown() {
	dashboardShuttingDown.Store(true)
}

// IsDashboardShuttingDown 返回进程是否已进入停机排空阶段。
func IsDashboardShuttingDown() bool {
	return dashboardShuttingDown.Load()
}

// ResetDashboardShutdownForTest 只在测试已排空所有相关工作后重置停机状态。
func ResetDashboardShutdownForTest() {
	dashboardShuttingDown.Store(false)
}
