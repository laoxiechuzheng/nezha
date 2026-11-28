package singleton

import (
	"fmt"
	"maps"
	"slices"
	"sync"

	"github.com/nezhahq/nezha/model"
	"github.com/nezhahq/nezha/pkg/utils"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"
)

var (
	UserInfoMap         map[uint64]model.UserInfo
	AgentSecretToUserId map[string]uint64

	UserLock      sync.RWMutex // 叶子锁：只保护用户、AgentSecret 索引和删除标记。
	userDeleteMu  sync.Mutex
	deletingUsers map[uint64]struct{}
)

// IsUserActive 查询用户的运行态准入；旧全局 Agent 的伪用户 0 始终有效。
func IsUserActive(uid uint64) bool {
	if uid == 0 {
		return true
	}
	_, ok := activeUserInfo(uid)
	return ok
}

// IsUserDeleting 查询用户是否已标记删除、尚未结束清理。
func IsUserDeleting(uid uint64) bool {
	UserLock.RLock()
	defer UserLock.RUnlock()
	_, deleting := deletingUsers[uid]
	return deleting
}

// 调用方持 userDeleteMu，保证批次间不会提前清除对方的删除标记。
func markUsersDeleting(ids []uint64) {
	UserLock.Lock()
	defer UserLock.Unlock()
	if deletingUsers == nil {
		deletingUsers = make(map[uint64]struct{})
	}
	for _, id := range ids {
		deletingUsers[id] = struct{}{}
	}
}

func clearUsersDeleting(ids []uint64) {
	UserLock.Lock()
	defer UserLock.Unlock()
	for _, id := range ids {
		delete(deletingUsers, id)
	}
}

func activeUserInfo(uid uint64) (model.UserInfo, bool) {
	UserLock.RLock()
	defer UserLock.RUnlock()
	return activeUserInfoLocked(uid)
}

func activeUserInfoLocked(uid uint64) (model.UserInfo, bool) {
	info, ok := UserInfoMap[uid]
	_, deleting := deletingUsers[uid]
	return info, ok && !deleting
}

// hasUserIdentity 在事务提交后的缓存发布阶段区分「正在删除」与「已撤销」。
// 如果删库回滚，先于删除获得准入的写入仍需要发布其已提交的数据。
func hasUserIdentity(uid uint64) bool {
	if uid == 0 {
		return true
	}
	UserLock.RLock()
	defer UserLock.RUnlock()
	_, ok := UserInfoMap[uid]
	return ok
}

// PublishAgentRegistration 发布已提交的节点，与 ServerShared.Delete 使用同一把锁。
// 删除先撤销用户索引，再清节点，因此晚到的发布不能复活一个已清理的节点。
func (c *ServerClass) PublishAgentRegistration(s *model.Server) bool {
	c.lockLifecycleWrite()
	defer c.unlockLifecycleWrite()
	if !hasUserIdentity(s.GetUserID()) {
		return false
	}
	c.updateLocked(s, s.UUID)
	return true
}

func initUser() error {
	var users []model.User
	if err := DB.Find(&users).Error; err != nil {
		return fmt.Errorf("load agent user identities: %w", err)
	}
	usersByID := make(map[uint64]model.UserInfo, len(users)+1)
	ownersBySecret := make(map[string]uint64, len(users)+1)

	// Backward compatibility for pre-user-scoped Agents. AgentSecretKey is a
	// deployment-wide migration/master credential, so user 0 is intentionally
	// not tenant-scoped. Do not remove this mapping until every legacy Agent has
	// rotated to a per-user/per-Agent credential; doing so would disconnect them.
	usersByID[0] = model.UserInfo{
		Role:        model.RoleAdmin,
		AgentSecret: Conf.AgentSecretKey,
	}
	ownersBySecret[Conf.AgentSecretKey] = 0

	for _, u := range users {
		if u.AgentSecret == "" {
			secret, err := utils.GenerateRandomString(model.DefaultAgentSecretLength)
			if err != nil {
				return fmt.Errorf("initialize agent identity for user %d: %w", u.ID, err)
			}
			result := DB.Session(&gorm.Session{Logger: logger.Default.LogMode(logger.Silent)}).
				Model(&u).UpdateColumn("agent_secret", secret)
			if result.Error != nil || result.RowsAffected != 1 {
				return fmt.Errorf("could not save agent identity for user %d", u.ID)
			}
			u.AgentSecret = secret
		}

		usersByID[u.ID] = model.UserInfo{
			Role:        u.Role,
			Username:    u.Username,
			AgentSecret: u.AgentSecret,
		}
		ownersBySecret[u.AgentSecret] = u.ID
	}

	UserLock.Lock()
	UserInfoMap, AgentSecretToUserId = usersByID, ownersBySecret
	UserLock.Unlock()
	model.ServerOwnerLookup = lookupServerOwner
	return nil
}

// lookupServerOwner resolves Server.UserID into a display-ready owner
// record for model.Server.MarshalJSON. uid=0 is the legacy global agent
// secret (a pseudo-owner with no User row) and intentionally returns
// ok=false with no username; the frontend renders it as "Global". Other
// uids return ok=false when the user has been deleted, so the JSON still
// carries the bare id and the frontend can render an "Unknown (#<uid>)"
// placeholder. RLock is required because OnUserUpdate / OnUserDelete may
// mutate UserInfoMap concurrently with serialization.
func lookupServerOwner(uid uint64) (model.ServerOwnerInfo, bool) {
	if uid == 0 {
		return model.ServerOwnerInfo{}, false
	}
	info, ok := activeUserInfo(uid)
	if !ok {
		return model.ServerOwnerInfo{}, false
	}
	return model.ServerOwnerInfo{ID: uid, Username: info.Username}, true
}

func OnUserUpdate(u *model.User) {
	UserLock.Lock()
	defer UserLock.Unlock()

	if u == nil {
		return
	}

	UserInfoMap[u.ID] = model.UserInfo{
		Role:        u.Role,
		Username:    u.Username,
		AgentSecret: u.AgentSecret,
	}
	AgentSecretToUserId[u.AgentSecret] = u.ID
}

func OnUserDelete(id []uint64, errorFunc func(string, ...any) error) error {
	return onUserDelete(id, errorFunc, nil)
}

// afterCommit 仅供并发测试观察 SQLite 已提交、内存索引尚未清理的边界。
func onUserDelete(id []uint64, errorFunc func(string, ...any) error, afterCommit func(uint64)) error {
	if len(id) < 1 {
		return Localizer.ErrorT("user id not specified")
	}

	userDeleteMu.Lock()
	defer userDeleteMu.Unlock()

	markUsersDeleting(id)
	defer clearUsersDeleting(id)

	transfers := ServerTransferShared
	var dispatched map[uint64]struct{}
	if transfers != nil {
		dispatched = transfers.dispatchedTransfersForUserDeletion(id)
		transfers.sweepUserTransfers(id)
	}

	for _, uid := range id {
		cachedServers := model.FindByUserID(ServerShared.GetSortedList(), uid)
		cachedCrons := model.FindByUserID(CronShared.GetSortedList(), uid)
		var servers, crons []uint64
		var settlements userTransferSettlements
		err := DB.Transaction(func(tx *gorm.DB) error {
			// 先占用 SQLite 写锁，再查询归属，避免 deferred 事务读锁升级失败。
			if err := tx.Delete(&model.User{}, "id = ?", uid).Error; err != nil {
				return err
			}
			// SQLite 覆盖已提交但尚未发布到缓存的节点与任务。只有缓存仍有、
			// SQLite 已不存在的 ID 才补入清理列表；已转给存活用户的行不能误删。
			var err error
			crons, err = userDeletionIDs(tx, &model.Cron{}, uid, cachedCrons)
			if err != nil {
				return err
			}
			servers, err = userDeletionIDs(tx, &model.Server{}, uid, cachedServers)
			if err != nil {
				return err
			}
			settlements, err = settleTransfersForUserDeletion(tx, []uint64{uid}, id, servers, dispatched)
			if err != nil {
				return err
			}

			if len(crons) != 0 {
				if err := tx.Unscoped().Delete(&model.Cron{}, "id IN ?", crons).Error; err != nil {
					return err
				}
			}
			if len(servers) != 0 {
				if err := tx.Unscoped().Delete(&model.ServerGroupServer{}, "server_id IN ?", servers).Error; err != nil {
					return err
				}
				if err := tx.Unscoped().Delete(&model.Transfer{}, "server_id IN ?", servers).Error; err != nil {
					return err
				}
				if err := tx.Unscoped().Delete(&model.Server{}, "id IN ?", servers).Error; err != nil {
					return err
				}
			}
			return nil
		})

		if err != nil {
			return errorFunc("%v", err)
		}
		if afterCommit != nil {
			afterCommit(uid)
		}

		// 提交后先撤销身份；后续清理需要拿告警和节点锁，不能持有 UserLock。
		UserLock.Lock()
		if info, ok := UserInfoMap[uid]; ok {
			secret := info.AgentSecret
			delete(AgentSecretToUserId, secret)
			delete(UserInfoMap, uid)
		}
		UserLock.Unlock()
		if transfers != nil {
			transfers.publishUserTransferSettlements(settlements)
		}

		if len(crons) != 0 {
			CronShared.Delete(crons)
		}

		if len(servers) != 0 {
			AlertsLock.Lock()
			for _, sid := range servers {
				for _, alert := range Alerts {
					if alert != nil && AlertsCycleTransferStatsStore[alert.ID] != nil {
						delete(AlertsCycleTransferStatsStore[alert.ID].ServerName, sid)
						delete(AlertsCycleTransferStatsStore[alert.ID].Transfer, sid)
						delete(AlertsCycleTransferStatsStore[alert.ID].NextUpdate, sid)
					}
				}
			}
			AlertsLock.Unlock()
		}
		if transfers != nil {
			transfers.clearStaleUserTransfers([]uint64{uid})
			transfers.OnServersDeleted(servers)
		}
		if len(servers) != 0 {
			ServerShared.Delete(servers)
		}
	}
	return nil
}

type userTransferSettlements struct {
	unconfirmed, retained, removed []model.ServerTransfer
}

// settleTransfersForUserDeletion 不获取转移锁：鉴权可能正持该锁等待 SQLite 写权。
func settleTransfersForUserDeletion(tx *gorm.DB, users, allDeleting, servers []uint64, dispatched map[uint64]struct{}) (userTransferSettlements, error) {
	var settled userTransferSettlements
	var rows []model.ServerTransfer
	if err := tx.Where("(from_user_id IN ? OR to_user_id IN ?) AND (status = ? OR (status = ? AND last_error = ?))",
		users, users, model.ServerTransferStatusPending, model.ServerTransferStatusCancelled, transferUserDeletedReason).Find(&rows).Error; err != nil {
		return settled, err
	}
	removeServers := make(map[uint64]struct{}, len(servers))
	for _, id := range servers {
		removeServers[id] = struct{}{}
	}
	now := tx.NowFunc()
	for _, row := range rows {
		_, removing := removeServers[row.ServerID]
		if row.Status == model.ServerTransferStatusPending && !removing && transferHasSurvivingTarget(row, allDeleting) {
			// 必须仍是实际归属且节点仍存在；此操作只保留归属衔接，不确认凭据。
			var count int64
			if err := tx.Model(&model.Server{}).Where("id = ? AND user_id = ?", row.ServerID, row.ToUserID).Count(&count).Error; err != nil {
				return settled, err
			}
			if count == 1 {
				lastError := serverTransferSourceDeletedRetained
				if _, admitted := dispatched[row.ID]; admitted && row.HandshakeSecret != "" {
					lastError = serverTransferSourceDeletedUnconfirmed
				}
				result := tx.Model(&model.ServerTransfer{}).Where("id = ? AND status = ?", row.ID, model.ServerTransferStatusPending).
					Updates(map[string]any{"status": model.ServerTransferStatusCancelled, "acked_at": nil, "last_error": lastError, "updated_at": now})
				if result.Error != nil {
					return settled, result.Error
				}
				if result.RowsAffected != 1 {
					return settled, fmt.Errorf("could not settle server transfer %d for user deletion", row.ID)
				}
				row.Status, row.AckedAt, row.LastError, row.UpdatedAt = model.ServerTransferStatusCancelled, nil, lastError, now
				if lastError == serverTransferSourceDeletedUnconfirmed {
					settled.unconfirmed = append(settled.unconfirmed, row)
				} else {
					settled.retained = append(settled.retained, row)
				}
				continue
			}
		}
		if err := tx.Unscoped().Delete(&model.ServerTransfer{}, row.ID).Error; err != nil {
			return settled, err
		}
		settled.removed = append(settled.removed, row)
	}
	return settled, nil
}

// userDeletionIDs 合并权威归属和已失去数据库行的缓存，且不碰已转走的资源。
func userDeletionIDs(tx *gorm.DB, entry any, uid uint64, cached []uint64) ([]uint64, error) {
	var ids []uint64
	if err := tx.Model(entry).Where("user_id = ?", uid).Pluck("id", &ids).Error; err != nil {
		return nil, err
	}
	if len(cached) == 0 {
		return ids, nil
	}
	var surviving []uint64
	if err := tx.Model(entry).Where("id IN ? AND user_id <> ?", cached, uid).Pluck("id", &surviving).Error; err != nil {
		return nil, err
	}
	keep := make(map[uint64]struct{}, len(surviving))
	for _, id := range surviving {
		keep[id] = struct{}{}
	}
	merged := make(map[uint64]struct{}, len(ids)+len(cached))
	for _, id := range ids {
		merged[id] = struct{}{}
	}
	for _, id := range cached {
		if _, exists := keep[id]; !exists {
			merged[id] = struct{}{}
		}
	}
	return slices.Sorted(maps.Keys(merged)), nil
}
