package singleton

import (
	"context"
	"crypto/rand"
	"errors"
	"time"

	"github.com/hashicorp/go-uuid"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"

	"github.com/nezhahq/nezha/model"
)

var (
	ErrServerUUIDPending  = errors.New("this UUID change is already waiting for a panel restart")
	ErrServerUUIDChanged  = errors.New("server UUID or ownership changed; refresh and try again")
	ErrServerUUIDTransfer = errors.New("wait for the server transfer or its rollback to finish before changing the UUID")
	ErrServerUUIDIndex    = errors.New("server UUID index is inconsistent")
)

type ServerUUIDState struct {
	UUID           string `json:"uuid"`
	ActiveUUID     string `json:"active_uuid"`
	PendingRestart bool   `json:"pending_restart"`
}

type persistedServerIdentity struct {
	UUID   string
	UserID uint64
}

func readPersistedServerIdentity(db *gorm.DB, id uint64) (persistedServerIdentity, error) {
	var identity persistedServerIdentity
	err := db.Model(&model.Server{}).Select("uuid", "user_id").Where("id = ?", id).Take(&identity).Error
	return identity, err
}

func (c *ServerClass) uuidBinding(id uint64, storedUUID string) (ServerUUIDState, error) {
	c.listMu.RLock()
	defer c.listMu.RUnlock()
	s := c.list[id]
	if s == nil {
		return ServerUUIDState{}, gorm.ErrRecordNotFound
	}
	if c.uuidToID[s.UUID] != id {
		return ServerUUIDState{}, ErrServerUUIDIndex
	}
	pending := storedUUID != s.UUID
	if _, indexed := c.uuidToID[storedUUID]; pending && indexed {
		return ServerUUIDState{}, ErrServerUUIDIndex
	}
	return ServerUUIDState{UUID: storedUUID, ActiveUUID: s.UUID, PendingRestart: pending}, nil
}

func (c *ServerClass) ServerUUID(ctx context.Context, id uint64) (ServerUUIDState, error) {
	c.lockLifecycleRead()
	defer c.unlockLifecycleRead()
	identity, err := readPersistedServerIdentity(DB.WithContext(ctx), id)
	if err != nil {
		return ServerUUIDState{}, err
	}
	return c.uuidBinding(id, identity.UUID)
}

func (c *ServerClass) RotateServerUUID(ctx context.Context, id uint64, expected string) (ServerUUIDState, error) {
	var bytes [16]byte
	if _, err := rand.Read(bytes[:]); err != nil {
		return ServerUUIDState{}, err
	}
	bytes[6] = (bytes[6] & 0x0f) | 0x40
	bytes[8] = (bytes[8] & 0x3f) | 0x80
	replacement, err := uuid.FormatUUID(bytes[:])
	if err != nil {
		return ServerUUIDState{}, err
	}
	return c.rotateServerUUID(ctx, id, expected, replacement)
}

func (c *ServerClass) rotateServerUUID(ctx context.Context, id uint64, expected, replacement string) (ServerUUIDState, error) {
	c.lockLifecycleWrite()
	defer c.unlockLifecycleWrite()

	// UUIDs in this operation must not appear in GORM's interpolated SQL logs.
	db := DB.WithContext(ctx).Session(&gorm.Session{Logger: logger.Default.LogMode(logger.Silent)})
	identity, err := readPersistedServerIdentity(db, id)
	if err != nil {
		return ServerUUIDState{}, err
	}
	binding, err := c.uuidBinding(id, identity.UUID)
	if err != nil {
		return ServerUUIDState{}, err
	}
	if binding.PendingRestart {
		return ServerUUIDState{}, ErrServerUUIDPending
	}
	s, _ := c.Get(id) // ServerClass writers are fenced by lifecycleMu.
	if identity.UUID != expected || s.GetUserID() != identity.UserID {
		return ServerUUIDState{}, ErrServerUUIDChanged
	}
	if _, used := c.UUIDToID(replacement); used {
		return ServerUUIDState{}, ErrServerUUIDChanged
	}

	// 已通过校验，排空 HTTP 请求时只取消等待，不中断已准入的 SQLite 写入。
	writeDB := db.WithContext(context.WithoutCancel(ctx))
	// Check transfer state in the same write statement, not in a separate
	// read transaction. This guards the commit-to-cache publication windows
	// and avoids SQLite deferred read-to-write lock upgrades for both writers.
	revertStatuses := []model.ServerTransferStatus{
		model.ServerTransferStatusFailed, model.ServerTransferStatusTimeout, model.ServerTransferStatusCancelled,
	}
	blocking := writeDB.Model(&model.ServerTransfer{}).Select("1").Where("server_id = ?", id).
		Where("(status = ? OR (status IN ? AND acked_at IS NULL AND updated_at >= ? AND from_user_id = ?))",
			model.ServerTransferStatusPending, revertStatuses, time.Now().Add(-defaultRevertDeliveryRecoveryWindow), identity.UserID)
	result := writeDB.Model(&model.Server{}).Where("id = ? AND uuid = ? AND user_id = ?", id, expected, identity.UserID).
		Where("NOT EXISTS (?)", blocking).UpdateColumn("uuid", replacement)
	if result.Error != nil {
		return ServerUUIDState{}, result.Error
	}
	if result.RowsAffected != 1 {
		var active bool
		if err := writeDB.Raw("SELECT EXISTS (?)", blocking).Scan(&active).Error; err != nil {
			return ServerUUIDState{}, err
		}
		if active {
			return ServerUUIDState{}, ErrServerUUIDTransfer
		}
		return ServerUUIDState{}, ErrServerUUIDChanged
	}
	// The running object, index and streams keep the active identity until
	// the next dashboard process loads the new UUID from SQLite.
	return ServerUUIDState{UUID: replacement, ActiveUUID: expected, PendingRestart: true}, nil
}
