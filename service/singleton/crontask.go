package singleton

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/jinzhu/copier"

	"github.com/robfig/cron/v3"

	"github.com/nezhahq/nezha/model"
	"github.com/nezhahq/nezha/pkg/utils"
	pb "github.com/nezhahq/nezha/proto"
)

const alertTriggerCronResultAuthorizationTTL = 24 * time.Hour

type CronClass struct {
	class[uint64, *model.Cron]
	*cron.Cron
	pendingAlertTriggerTasksMu sync.Mutex
	pendingAlertTriggerTasks   map[uint64]map[uint64][]time.Time
	resultMu                   sync.Mutex // 保持结果落库与内存发布顺序一致。
	stopOnce                   sync.Once
	jobsDone                   <-chan struct{}
	triggerMu                  sync.Mutex
	stopping                   bool // 与 triggerWG.Add 使用同一把锁。
	triggerWG                  sync.WaitGroup
	triggersDone               chan struct{}
}

// Close stops the scheduler and joins every job before a test restores globals.
func (c *CronClass) Close() { _ = c.Shutdown(context.Background()) }

// StopScheduling 停止新的周期调度和触发调度，但不等待已启动的任务。
func (c *CronClass) StopScheduling() {
	if c == nil {
		return
	}
	c.stopOnce.Do(func() {
		c.triggerMu.Lock()
		c.stopping = true
		c.triggerMu.Unlock()
		if c.Cron != nil {
			c.jobsDone = c.Cron.Stop().Done()
		}
		c.triggersDone = make(chan struct{})
		go func() {
			c.triggerWG.Wait()
			close(c.triggersDone)
		}()
	})
}

// IsStopping 表示手动、周期和告警触发都不能再准入本地派发。
func (c *CronClass) IsStopping() bool {
	if c == nil {
		return IsDashboardShuttingDown()
	}
	c.triggerMu.Lock()
	defer c.triggerMu.Unlock()
	return c.stopping || IsDashboardShuttingDown()
}

// admitTrigger 与 StopScheduling 串行化，避免开始等待后再增加派发计数。
func (c *CronClass) admitTrigger() bool {
	c.triggerMu.Lock()
	defer c.triggerMu.Unlock()
	if c.stopping || IsDashboardShuttingDown() {
		return false
	}
	c.triggerWG.Add(1)
	return true
}

// Shutdown 等待已启动的周期任务和本地触发派发，不等待 Agent 执行结果。
// ctx 到期只结束等待，不取消写入或维护。
func (c *CronClass) Shutdown(ctx context.Context) error {
	if c == nil {
		return nil
	}
	c.StopScheduling()
	if c.jobsDone != nil {
		if err := waitForSingletonShutdown(ctx, c.jobsDone); err != nil {
			return err
		}
	}
	return waitForSingletonShutdown(ctx, c.triggersDone)
}

func waitForSingletonShutdown(ctx context.Context, closed <-chan struct{}) error {
	if ctx == nil {
		ctx = context.Background()
	}
	select {
	case <-closed:
		return nil
	case <-ctx.Done():
		select {
		case <-closed:
			return nil
		default:
			return ctx.Err()
		}
	}
}

func NewCronClass() *CronClass {
	cronx := cron.New(cron.WithSeconds(), cron.WithLocation(Loc))
	list := make(map[uint64]*model.Cron)
	c := &CronClass{Cron: cronx}

	var sortedList []*model.Cron
	DB.Find(&sortedList)

	var err error
	var notificationGroupList []uint64
	notificationMsgMap := make(map[uint64]*strings.Builder)

	for _, cron := range sortedList {
		// 触发任务类型无需注册
		if cron.TaskType == model.CronTypeTriggerTask {
			list[cron.ID] = cron
			continue
		}
		// 注册计划任务
		cron.CronJobID, err = cronx.AddFunc(cron.Scheduler, c.CronTrigger(cron))
		if err == nil {
			list[cron.ID] = cron
		} else {
			// 当前通知组首次出现 将其加入通知组列表并初始化通知组消息缓存
			if _, ok := notificationMsgMap[cron.NotificationGroupID]; !ok {
				notificationGroupList = append(notificationGroupList, cron.NotificationGroupID)
				notificationMsgMap[cron.NotificationGroupID] = new(strings.Builder)
				notificationMsgMap[cron.NotificationGroupID].WriteString(Localizer.T("Tasks failed to register: ["))
			}
			notificationMsgMap[cron.NotificationGroupID].WriteString(fmt.Sprintf("%d,", cron.ID))
		}
	}

	// 向注册错误的计划任务所在通知组发送通知
	for _, gid := range notificationGroupList {
		notificationMsgMap[gid].WriteString(Localizer.T("] These tasks will not execute properly. Fix them in the admin dashboard."))
		NotificationShared.SendNotification(gid, notificationMsgMap[gid].String(), "")
	}
	c.list, c.sortedList = list, sortedList
	c.pendingAlertTriggerTasks = make(map[uint64]map[uint64][]time.Time)
	cronx.Start()
	return c
}

// RecordResult 先持久化已授权结果，再替换缓存快照，避免原地修改并发读对象。
func (c *CronClass) RecordResult(id uint64, executedAt time.Time, successful bool) error {
	c.resultMu.Lock()
	defer c.resultMu.Unlock()

	// 使用局部模型接收 GORM 自动维护的 UpdatedAt；不能原地写共享 Cron。
	var updated model.Cron
	tx := DB.Model(&updated).Where("id = ?", id).Updates(map[string]any{
		"last_executed_at": executedAt,
		"last_result":      successful,
	})
	if tx.Error != nil || tx.RowsAffected == 0 { // 已并发删除的任务无需重建。
		return tx.Error
	}

	c.listMu.Lock()
	defer c.listMu.Unlock()
	if current := c.list[id]; current != nil {
		copy := *current
		copy.LastExecutedAt, copy.LastResult, copy.UpdatedAt = executedAt, successful, updated.UpdatedAt
		c.list[id] = &copy
		c.sortedListMu.Lock()
		for i, item := range c.sortedList {
			if item.ID == id {
				c.sortedList[i] = &copy
				break
			}
		}
		c.sortedListMu.Unlock()
	}
	return nil
}

func (c *CronClass) Update(cr *model.Cron) {
	c.listMu.Lock()
	crOld := c.list[cr.ID]
	if crOld != nil && crOld.CronJobID != 0 {
		c.Cron.Remove(crOld.CronJobID)
	}

	delete(c.list, cr.ID)
	c.list[cr.ID] = cr
	c.listMu.Unlock()
	c.deleteAlertTriggerCronResultAuthorizations([]uint64{cr.ID})

	c.sortList()
}

func (c *CronClass) Delete(idList []uint64) {
	c.listMu.Lock()
	for _, id := range idList {
		cr := c.list[id]
		if cr != nil && cr.CronJobID != 0 {
			c.Cron.Remove(cr.CronJobID)
		}
		delete(c.list, id)
	}
	c.listMu.Unlock()
	c.deleteAlertTriggerCronResultAuthorizations(idList)

	c.sortList()
}

func (c *CronClass) sortList() {
	c.listMu.RLock()
	defer c.listMu.RUnlock()

	sortedList := utils.MapValuesToSlice(c.list)
	slices.SortFunc(sortedList, func(a, b *model.Cron) int {
		return cmp.Compare(a.ID, b.ID)
	})

	c.sortedListMu.Lock()
	defer c.sortedListMu.Unlock()
	c.sortedList = sortedList
}

func (c *CronClass) SendTriggerTasks(taskIDs []uint64, triggerServer uint64, triggerOwner uint64) {
	if c == nil || len(taskIDs) == 0 || IsDashboardShuttingDown() {
		return
	}
	c.listMu.RLock()
	var cronLists []*model.Cron
	for _, taskID := range taskIDs {
		if cr, ok := c.list[taskID]; ok && cronCanBeTriggeredByOwner(cr, triggerOwner) {
			cronLists = append(cronLists, cr)
		}
	}
	c.listMu.RUnlock()

	// 在启动异步派发前准入；已经准入的工作不在 goroutine 内二次过门。
	for _, cr := range cronLists {
		if !c.admitTrigger() {
			return
		}
		go func() {
			defer c.triggerWG.Done()
			c.dispatchCron(cr, []uint64{triggerServer})
		}()
	}
}

func cronCanBeTriggeredByOwner(cr *model.Cron, triggerOwner uint64) bool {
	return cr.UserID == triggerOwner || userIsAdmin(triggerOwner)
}

func CanReportCronResult(cr *model.Cron, reporter *model.Server) bool {
	if cr == nil || reporter == nil || !cronCanSendToServer(cr, reporter) {
		return false
	}
	if cr.Cover == model.CronCoverAll {
		return !slices.Contains(cr.Servers, reporter.ID)
	}
	if cr.Cover == model.CronCoverIgnoreAll {
		return slices.Contains(cr.Servers, reporter.ID)
	}
	if cr.Cover == model.CronCoverAlertTrigger {
		return CronShared != nil && CronShared.consumeAlertTriggerCronResult(cr.ID, reporter.ID)
	}
	return false
}

func (c *CronClass) reserveAlertTriggerCronResult(cronID uint64, serverID uint64) {
	c.pendingAlertTriggerTasksMu.Lock()
	defer c.pendingAlertTriggerTasksMu.Unlock()

	now := time.Now()
	c.pruneExpiredAlertTriggerCronResultsLocked(now)
	if c.pendingAlertTriggerTasks == nil {
		c.pendingAlertTriggerTasks = make(map[uint64]map[uint64][]time.Time)
	}
	if c.pendingAlertTriggerTasks[cronID] == nil {
		c.pendingAlertTriggerTasks[cronID] = make(map[uint64][]time.Time)
	}
	c.pendingAlertTriggerTasks[cronID][serverID] = append(c.pendingAlertTriggerTasks[cronID][serverID], now.Add(alertTriggerCronResultAuthorizationTTL))
}

func (c *CronClass) revokeAlertTriggerCronResult(cronID uint64, serverID uint64) {
	c.pendingAlertTriggerTasksMu.Lock()
	defer c.pendingAlertTriggerTasksMu.Unlock()

	serverTasks := c.pendingAlertTriggerTasks[cronID]
	expiresAtList := serverTasks[serverID]
	if len(expiresAtList) == 0 {
		return
	}
	expiresAtList = expiresAtList[:len(expiresAtList)-1]
	if len(expiresAtList) == 0 {
		delete(serverTasks, serverID)
	} else {
		serverTasks[serverID] = expiresAtList
	}
	if len(serverTasks) == 0 {
		delete(c.pendingAlertTriggerTasks, cronID)
	}
}

func (c *CronClass) consumeAlertTriggerCronResult(cronID uint64, serverID uint64) bool {
	c.pendingAlertTriggerTasksMu.Lock()
	defer c.pendingAlertTriggerTasksMu.Unlock()

	c.pruneExpiredAlertTriggerCronResultsLocked(time.Now())
	return c.consumeAlertTriggerCronResultLocked(cronID, serverID)
}

func (c *CronClass) consumeAlertTriggerCronResultLocked(cronID uint64, serverID uint64) bool {
	serverTasks := c.pendingAlertTriggerTasks[cronID]
	expiresAtList := serverTasks[serverID]
	if len(expiresAtList) == 0 {
		return false
	}
	expiresAtList = expiresAtList[1:]
	if len(expiresAtList) == 0 {
		delete(serverTasks, serverID)
	} else {
		serverTasks[serverID] = expiresAtList
	}
	if len(serverTasks) == 0 {
		delete(c.pendingAlertTriggerTasks, cronID)
	}
	return true
}

func (c *CronClass) pruneExpiredAlertTriggerCronResultsLocked(now time.Time) {
	for cronID, serverTasks := range c.pendingAlertTriggerTasks {
		for serverID, expiresAtList := range serverTasks {
			validExpiresAtList := expiresAtList[:0]
			for _, expiresAt := range expiresAtList {
				if expiresAt.After(now) {
					validExpiresAtList = append(validExpiresAtList, expiresAt)
				}
			}
			if len(validExpiresAtList) == 0 {
				delete(serverTasks, serverID)
			} else {
				serverTasks[serverID] = validExpiresAtList
			}
		}
		if len(serverTasks) == 0 {
			delete(c.pendingAlertTriggerTasks, cronID)
		}
	}
}

func (c *CronClass) deleteAlertTriggerCronResultAuthorizations(cronIDs []uint64) {
	c.pendingAlertTriggerTasksMu.Lock()
	defer c.pendingAlertTriggerTasksMu.Unlock()

	for _, cronID := range cronIDs {
		delete(c.pendingAlertTriggerTasks, cronID)
	}
}

// ErrCronStopping 表示尚未准入的任务没有被派发。
var ErrCronStopping = errors.New("dashboard restart or shutdown is already in progress")

func ManualTrigger(cr *model.Cron) error {
	return CronShared.triggerCron(cr, nil)
}

func CronTrigger(cr *model.Cron, triggerServer ...uint64) func() {
	return CronShared.CronTrigger(cr, triggerServer...)
}

// CronTrigger 绑定到注册它的调度器，在真正执行时才判断是否已经停机。
func (c *CronClass) CronTrigger(cr *model.Cron, triggerServer ...uint64) func() {
	return func() { _ = c.triggerCron(cr, triggerServer) }
}

func (c *CronClass) triggerCron(cr *model.Cron, triggerServer []uint64) error {
	if c != nil {
		if !c.admitTrigger() {
			return ErrCronStopping
		}
		defer c.triggerWG.Done()
	} else if IsDashboardShuttingDown() {
		return ErrCronStopping
	}
	c.dispatchCron(cr, triggerServer)
	return nil
}

// dispatchCron 只执行已准入的本地派发，不等待远端 Agent 执行结果。
func (c *CronClass) dispatchCron(cr *model.Cron, triggerServer []uint64) {
	if cr.Cover == model.CronCoverAlertTrigger {
		if len(triggerServer) == 0 {
			return
		}
		if s, ok := ServerShared.Get(triggerServer[0]); ok {
			if !cronCanSendToServer(cr, s) {
				return
			}
			if s.GetTaskStream() != nil {
				if c != nil {
					c.reserveAlertTriggerCronResult(cr.ID, s.ID)
				}
				if err := s.SendTask(&pb.Task{
					Id:   cr.ID,
					Data: cr.Command,
					Type: model.TaskTypeCommand,
				}); err != nil && c != nil {
					c.revokeAlertTriggerCronResult(cr.ID, s.ID)
				}
			} else {
				// 保存当前服务器状态信息
				curServer := model.Server{}
				copier.Copy(&curServer, s)
				go NotificationShared.SendNotification(cr.NotificationGroupID, Localizer.Tf("[Task failed] %s: server %s is offline and cannot execute the task", cr.Name, s.Name), "", &curServer)
			}
		}
		return
	}

	// 先在锁内快照 server 列表再逐个 SendTask：ServerShared.Range 会在整个
	// 回调期间持 listMu.RLock，而 SendTask 走阻塞 gRPC，一个卡死的 agent
	// 会让需要写锁的 server 编辑/删除被拖死。GetList 克隆后即释放锁。
	crIgnoreMap := make(map[uint64]bool, len(cr.Servers))
	for _, server := range cr.Servers {
		crIgnoreMap[server] = true
	}
	for _, s := range ServerShared.GetList() {
		if s == nil {
			continue
		}
		if !cronCanSendToServer(cr, s) {
			continue
		}
		if cr.Cover == model.CronCoverAll && crIgnoreMap[s.ID] {
			continue
		}
		if cr.Cover == model.CronCoverIgnoreAll && !crIgnoreMap[s.ID] {
			continue
		}
		if s.GetTaskStream() != nil {
			_ = s.SendTask(&pb.Task{
				Id:   cr.ID,
				Data: cr.Command,
				Type: model.TaskTypeCommand,
			})
		} else {
			// 保存当前服务器状态信息
			curServer := model.Server{}
			copier.Copy(&curServer, s)
			go NotificationShared.SendNotification(cr.NotificationGroupID, Localizer.Tf("[Task failed] %s: server %s is offline and cannot execute the task", cr.Name, s.Name), "", &curServer)
		}
	}
}

func cronCanSendToServer(cr *model.Cron, server *model.Server) bool {
	return cr.UserID == server.GetUserID() || userIsAdmin(cr.UserID)
}

func userIsAdmin(userID uint64) bool {
	if userID == 0 {
		return true
	}

	userInfo, ok := activeUserInfo(userID)
	return ok && userInfo.Role.IsAdmin()
}
