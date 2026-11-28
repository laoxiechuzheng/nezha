package singleton

import (
	"context"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"gorm.io/gorm"

	"github.com/nezhahq/nezha/model"
)

func setAlertSentinelLifecycleForTest(t *testing.T, delay, interval time.Duration, hook func()) {
	t.Helper()
	ResetDashboardShutdownForTest()
	alertSentinelMu.Lock()
	previousStop, previousDone := alertSentinelStopCh, alertSentinelDoneCh
	alertSentinelStopCh, alertSentinelDoneCh = nil, nil
	alertSentinelMu.Unlock()
	previousDelay, previousInterval, previousHook := alertSentinelStartupDelay, alertSentinelInterval, alertStatusLockedHook
	alertSentinelStartupDelay, alertSentinelInterval, alertStatusLockedHook = delay, interval, hook

	AlertsLock.Lock()
	previousAlerts, previousStore, previousStates, previousStats := Alerts, alertsStore, alertsPrevState, AlertsCycleTransferStatsStore
	Alerts = nil
	AlertsLock.Unlock()
	t.Cleanup(func() {
		_ = ShutdownAlertSentinel(context.Background())
		alertSentinelMu.Lock()
		alertSentinelStopCh, alertSentinelDoneCh = previousStop, previousDone
		alertSentinelMu.Unlock()
		alertSentinelStartupDelay, alertSentinelInterval, alertStatusLockedHook = previousDelay, previousInterval, previousHook
		AlertsLock.Lock()
		Alerts, alertsStore, alertsPrevState, AlertsCycleTransferStatsStore = previousAlerts, previousStore, previousStates, previousStats
		AlertsLock.Unlock()
		ResetDashboardShutdownForTest()
	})
}

func TestAlertSentinelShutdownBeforeStart(t *testing.T) {
	setAlertSentinelLifecycleForTest(t, time.Hour, time.Hour, nil)
	require.NoError(t, ShutdownAlertSentinel(contextWithCanceledParent(t)))
	returned := make(chan struct{})
	go func() {
		defer close(returned)
		AlertSentinelStart() // 已排空后，即便启动 goroutine 迟到也不会加载 DB。
	}()
	awaitCronLifecycleSignal(t, returned, "late alert start was not rejected")
	StopAlertSentinel()
}

func TestAlertSentinelShutdownInterruptsStartupDelay(t *testing.T) {
	_, cleanup := setupTransferFixture(t)
	t.Cleanup(cleanup)
	require.NoError(t, DB.AutoMigrate(&model.AlertRule{}))
	setAlertSentinelLifecycleForTest(t, time.Hour, time.Hour, nil)

	loaded := make(chan struct{})
	require.NoError(t, DB.Callback().Query().After("gorm:after_query").Register("test:alert_rules_loaded", func(tx *gorm.DB) {
		if tx.Statement.Table == "alert_rules" {
			close(loaded)
		}
	}))
	go AlertSentinelStart()
	awaitCronLifecycleSignal(t, loaded, "alert rule loading did not start")
	AlertsLock.Lock() // 等规则加载结束，启动延迟仍为一小时。
	AlertsLock.Unlock()
	ctx, cancel := context.WithTimeout(t.Context(), lifecycleTestTimeout)
	defer cancel()
	require.NoError(t, ShutdownAlertSentinel(ctx))
}

func TestAlertSentinelShutdownDrainsOnlyCurrentEvaluation(t *testing.T) {
	_, cleanup := setupTransferFixture(t)
	t.Cleanup(cleanup)
	require.NoError(t, DB.AutoMigrate(&model.AlertRule{}))

	entered, release := make(chan struct{}), make(chan struct{})
	unblock := sync.OnceFunc(func() { close(release) })
	var rounds atomic.Int32
	setAlertSentinelLifecycleForTest(t, 0, time.Millisecond, func() {
		if rounds.Add(1) == 1 {
			close(entered)
			<-release
		}
	})
	defer unblock()
	go AlertSentinelStart()
	awaitCronLifecycleSignal(t, entered, "an alert evaluation did not start")

	BeginDashboardShutdown()
	stopped := make(chan struct{})
	go func() {
		StopAlertSentinel()
		close(stopped)
	}()
	awaitCronLifecycleSignal(t, stopped, "StopAlertSentinel waited for the active evaluation")
	short, cancel := context.WithTimeout(t.Context(), 20*time.Millisecond)
	defer cancel()
	require.ErrorIs(t, ShutdownAlertSentinel(short), context.DeadlineExceeded)
	unblock()
	ctx, cancelWait := context.WithTimeout(t.Context(), lifecycleTestTimeout)
	defer cancelWait()
	require.NoError(t, ShutdownAlertSentinel(ctx))
	require.EqualValues(t, 1, rounds.Load(), "shutdown admitted another alert evaluation")
	require.NoError(t, ShutdownAlertSentinel(short))
}
