package singleton

import (
	"context"
	"fmt"
	"log"
	"sync"
	"time"

	"github.com/jinzhu/copier"

	"github.com/nezhahq/nezha/model"
)

const (
	_RuleCheckNoData = iota
	_RuleCheckFail
	_RuleCheckPass
)

type NotificationHistory struct {
	Duration time.Duration
	Until    time.Time
}

// 报警规则
var (
	AlertsLock                    sync.RWMutex
	Alerts                        []*model.AlertRule
	alertsStore                   map[uint64]map[uint64][][]bool       // [alert_id][server_id] -> [timeTick][ruleId] 时间点对应的rule的检查结果
	alertsPrevState               map[uint64]map[uint64]uint8          // [alert_id][server_id] -> 对应报警规则的上一次报警状态
	AlertsCycleTransferStatsStore map[uint64]*model.CycleTransferStats // [alert_id] -> 对应报警规则的周期流量统计
)

// addCycleTransferStatsInfo 向AlertsCycleTransferStatsStore中添加周期流量报警统计信息
func addCycleTransferStatsInfo(alert *model.AlertRule) {
	if alert == nil || !alert.Enabled() || !alert.IsSafeToEvaluate() {
		return
	}
	for _, rule := range alert.Rules {
		if !rule.IsTransferDurationRule() {
			continue
		}
		if AlertsCycleTransferStatsStore[alert.ID] == nil {
			from := rule.GetTransferDurationStart()
			to := rule.GetTransferDurationEnd()
			AlertsCycleTransferStatsStore[alert.ID] = &model.CycleTransferStats{
				Name:       alert.Name,
				From:       from,
				To:         to,
				Max:        uint64(rule.Max),
				Min:        uint64(rule.Min),
				ServerName: make(map[uint64]string),
				Transfer:   make(map[uint64]uint64),
				NextUpdate: make(map[uint64]time.Time),
			}
		}
	}
}

var (
	alertSentinelMu           sync.Mutex
	alertSentinelStopCh       chan struct{}
	alertSentinelDoneCh       chan struct{}
	alertSentinelStartupDelay = 10 * time.Second
	alertSentinelInterval     = 3 * time.Second
	alertStatusLockedHook     func() // 测试在取得 AlertsLock.RLock 后暂停本轮评估。
)

// AlertSentinelStart 加载告警规则并运行可停止的轮询。
func AlertSentinelStart() {
	alertSentinelMu.Lock()
	if alertSentinelStopCh != nil || IsDashboardShuttingDown() {
		alertSentinelMu.Unlock()
		return
	}
	stop, done := make(chan struct{}), make(chan struct{})
	alertSentinelStopCh, alertSentinelDoneCh = stop, done
	alertSentinelMu.Unlock()
	defer close(done)

	if alertPollingStopped(stop) {
		return
	}
	loadAlertRules()
	if alertPollingStopped(stop) {
		return
	}
	delay := time.NewTimer(alertSentinelStartupDelay)
	defer delay.Stop()
	select {
	case <-stop:
		return
	case <-delay.C:
		if alertPollingStopped(stop) {
			return
		}
	}

	lastPrint := time.Now()
	var checkCount uint64
	ticker := time.NewTicker(alertSentinelInterval)
	defer ticker.Stop()
	for {
		select {
		case <-stop:
			return
		case startedAt := <-ticker.C:
			// 同时收到 tick 和停机信号时，不再准入新一轮。
			if alertPollingStopped(stop) {
				return
			}
			checkStatus()
			checkCount++
			if lastPrint.Before(startedAt.Add(-time.Hour)) {
				if Conf.Debug {
					log.Printf("NEZHA>> Checking alert rules %d times each hour %v %v", checkCount, startedAt, time.Now())
				}
				checkCount = 0
				lastPrint = startedAt
			}
		}
	}
}

func alertPollingStopped(stop <-chan struct{}) bool {
	select {
	case <-stop:
		return true
	default:
		return IsDashboardShuttingDown()
	}
}

// StopAlertSentinel 非阻塞停止新的告警规则轮询。
func StopAlertSentinel() {
	alertSentinelMu.Lock()
	defer alertSentinelMu.Unlock()
	if alertSentinelStopCh == nil {
		// 也封闭已调度但还未进入 AlertSentinelStart 的 goroutine。
		alertSentinelStopCh = make(chan struct{})
	}
	select {
	case <-alertSentinelStopCh:
	default:
		close(alertSentinelStopCh)
	}
}

// ShutdownAlertSentinel 停止新的告警轮询并等待正在执行的本轮检查结束。
// 若尚未启动直接返回 nil；ctx 到期只结束等待，不取消正在进行的评估。
func ShutdownAlertSentinel(ctx context.Context) error {
	StopAlertSentinel()
	alertSentinelMu.Lock()
	done := alertSentinelDoneCh
	alertSentinelMu.Unlock()
	if done == nil {
		return nil
	}
	return waitForSingletonShutdown(ctx, done)
}

func loadAlertRules() {
	AlertsLock.Lock()
	defer AlertsLock.Unlock()
	alertsStore = make(map[uint64]map[uint64][][]bool)
	alertsPrevState = make(map[uint64]map[uint64]uint8)
	AlertsCycleTransferStatsStore = make(map[uint64]*model.CycleTransferStats)
	if err := DB.Find(&Alerts).Error; err != nil {
		panic(err)
	}
	for _, alert := range Alerts {
		if alert == nil {
			log.Printf("NEZHA>> Skipping invalid nil alert rule loaded from database")
			continue
		}
		alertsStore[alert.ID] = make(map[uint64][][]bool)
		alertsPrevState[alert.ID] = make(map[uint64]uint8)
		if !alert.IsSafeToEvaluate() {
			log.Printf("NEZHA>> Skipping invalid alert rule %d loaded from database", alert.ID)
			continue
		}
		addCycleTransferStatsInfo(alert)
	}
}

func OnRefreshOrAddAlert(alert *model.AlertRule) {
	AlertsLock.Lock()
	defer AlertsLock.Unlock()
	delete(alertsStore, alert.ID)
	delete(alertsPrevState, alert.ID)
	var isEdit bool
	for i := range Alerts {
		if Alerts[i].ID == alert.ID {
			Alerts[i] = alert
			isEdit = true
		}
	}
	if !isEdit {
		Alerts = append(Alerts, alert)
	}
	alertsStore[alert.ID] = make(map[uint64][][]bool)
	alertsPrevState[alert.ID] = make(map[uint64]uint8)
	delete(AlertsCycleTransferStatsStore, alert.ID)
	addCycleTransferStatsInfo(alert)
}

func OnDeleteAlert(id []uint64) {
	AlertsLock.Lock()
	defer AlertsLock.Unlock()
	for _, i := range id {
		delete(alertsStore, i)
		delete(alertsPrevState, i)
		currentAlerts := Alerts[:0]
		for _, alert := range Alerts {
			if alert.ID != i {
				currentAlerts = append(currentAlerts, alert)
			}
		}
		Alerts = currentAlerts
		delete(AlertsCycleTransferStatsStore, i)
	}
}

// ipChangeIncident 判断最近一次采样是否构成"纯 IP 变更"事件，并返回变更详情。
// 仅当失败完全由 ip_change 规则造成时返回 ok=true；此时采用事件语义：
// 触发故障任务与通知后立即复位，不进入"恢复"通知/恢复任务流程。
func ipChangeIncident(alert *model.AlertRule, latest []bool, serverID uint64) (model.IPChange, bool) {
	if len(latest) == 0 || !alert.FailedOnlyOnIPChange(latest) {
		return model.IPChange{}, false
	}
	return alert.IPChangeFor(serverID)
}

// checkStatus 检查报警规则并发送报警
func checkStatus() {
	AlertsLock.RLock()
	defer AlertsLock.RUnlock()
	if alertStatusLockedHook != nil {
		alertStatusLockedHook()
	}
	m := ServerShared.GetList()

	for _, alert := range Alerts {
		// 跳过未启用
		if alert == nil || !alert.Enabled() || !alert.IsSafeToEvaluate() {
			continue
		}
		for _, server := range m {
			// 监测点
			UserLock.RLock()
			var role model.Role
			if u, ok := UserInfoMap[alert.UserID]; !ok {
				role = model.RoleMember
			} else {
				role = u.Role
			}
			UserLock.RUnlock()
			if alert.UserID != server.GetUserID() && !role.IsAdmin() {
				continue
			}
			checkStatusForServer(alert, server)
		}
	}
}

// checkStatusForServer isolates each alert/server evaluation. Input validation
// and model-level guards handle known malformed states; this recovery boundary
// ensures an unexpected evaluator panic cannot terminate the dashboard process
// or prevent unrelated servers from being checked on the same tick.
func checkStatusForServer(alert *model.AlertRule, server *model.Server) {
	defer func() {
		if recovered := recover(); recovered != nil {
			log.Printf("NEZHA>> Recovered panic evaluating alert rule %d for server %d: %v", alert.ID, server.ID, recovered)
		}
	}()

	alertsStore[alert.ID][server.ID] = append(alertsStore[alert.
		ID][server.ID], alert.Snapshot(AlertsCycleTransferStatsStore[alert.ID], server, DB))
	// 发送通知，分为触发报警和恢复通知
	points := alertsStore[alert.ID][server.ID]
	_, passed := alert.Check(points)
	// 保存当前服务器状态信息
	curServer := model.Server{}
	copier.Copy(&curServer, server)

	// 本次未通过检查
	if !passed {
		// 始终触发模式或上次检查不为失败时触发报警（跳过单次触发+上次失败的情况）
		if alert.TriggerMode == model.ModeAlwaysTrigger || alertsPrevState[alert.ID][server.ID] != _RuleCheckFail {
			// 纯 IP 变更事件：触发故障任务与通知后立即复位为"通过"，不产生 3 秒后的"恢复"通知/恢复任务。
			plain := Conf.DashboardSettings().EnablePlainIPInNotification
			if change, ok := ipChangeIncident(alert, points[len(points)-1], server.ID); ok {
				alertsPrevState[alert.ID][server.ID] = _RuleCheckPass
				CronShared.SendTriggerTasks(alert.FailTriggerTasks, curServer.ID, alert.UserID)
				go NotificationShared.SendNotification(alert.NotificationGroupID,
					fmt.Sprintf("[%s] %s, %s => %s", Localizer.T("IP Changed"), server.Name,
						IPDesensitize(change.Previous, plain), IPDesensitize(change.Current, plain)),
					"", &curServer)
			} else {
				alertsPrevState[alert.ID][server.ID] = _RuleCheckFail
				message := fmt.Sprintf("[%s] %s(%s) %s", Localizer.T("Incident"),
					server.Name, IPDesensitize(server.GeoIP.IP.Join(), plain), alert.Name)
				CronShared.SendTriggerTasks(alert.FailTriggerTasks, curServer.ID, alert.UserID)
				go NotificationShared.SendNotification(alert.NotificationGroupID, message, NotificationMuteLabel.ServerIncident(server.ID, alert.ID), &curServer)
				// 清除恢复通知的静音缓存
				NotificationShared.UnMuteNotification(alert.NotificationGroupID, NotificationMuteLabel.ServerIncidentResolved(server.ID, alert.ID))
			}
		}
	} else {
		// 本次通过检查但上一次的状态为失败，则发送恢复通知
		if alertsPrevState[alert.ID][server.ID] == _RuleCheckFail {
			plain := Conf.DashboardSettings().EnablePlainIPInNotification
			message := fmt.Sprintf("[%s] %s(%s) %s", Localizer.T("Resolved"),
				server.Name, IPDesensitize(server.GeoIP.IP.Join(), plain), alert.Name)
			CronShared.SendTriggerTasks(alert.RecoverTriggerTasks, curServer.ID, alert.UserID)
			go NotificationShared.SendNotification(alert.NotificationGroupID, message, NotificationMuteLabel.ServerIncidentResolved(server.ID, alert.ID), &curServer)
			// 清除失败通知的静音缓存
			NotificationShared.UnMuteNotification(alert.NotificationGroupID, NotificationMuteLabel.ServerIncident(server.ID, alert.ID))
		}
		alertsPrevState[alert.ID][server.ID] = _RuleCheckPass
	}
	// 清理旧数据：保留窗口由规则定义决定（各规则 Duration 的最大值），
	// 而非 Check 的判定结果。window==0 表示没有任何有效规则需要回看历史
	// （例如全部 Duration<=0），此时清空采样避免切片无限增长。
	window := alert.RetentionWindow()
	samples := alertsStore[alert.ID][server.ID]
	if window <= 0 {
		alertsStore[alert.ID][server.ID] = samples[:0]
	} else if window < len(samples) {
		alertsStore[alert.ID][server.ID] = samples[len(samples)-window:]
	}
}
