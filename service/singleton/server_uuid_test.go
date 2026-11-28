package singleton

import (
	"context"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/hashicorp/go-uuid"
	"github.com/stretchr/testify/require"
	"gorm.io/driver/sqlite"
	"gorm.io/gorm"

	"github.com/nezhahq/nezha/model"
)

const (
	serverUUIDTestOriginal = "69c10537-70f5-43ec-be3c-c74dcb25bffe"
	serverUUIDTestOther    = "c3510372-3abd-4bbf-b9c5-663ee7f5ecd3"
)

func seedUUIDServer(t *testing.T, id, owner uint64, identity string) {
	t.Helper()
	s := &model.Server{Common: model.Common{ID: id, UserID: owner}, Name: "fixture", UUID: identity, Note: "keep note"}
	require.NoError(t, DB.Create(s).Error)
	model.InitServer(s)
	ServerShared.Update(s, s.UUID)
}

func TestServerUUIDStagesThenLoadsSameID(t *testing.T) {
	_, cleanup := setupTransferFixture(t)
	defer cleanup()
	const id uint64 = 209
	seedUUIDServer(t, id, 100, serverUUIDTestOriginal)
	seedUUIDServer(t, 210, 200, serverUUIDTestOther)
	require.NoError(t, DB.AutoMigrate(&model.ServerGroupServer{}, &model.Transfer{}))
	require.NoError(t, DB.Create(&model.ServerGroupServer{ServerId: id, ServerGroupId: 12}).Error)
	require.NoError(t, DB.Create(&model.Transfer{ServerID: id, In: 125, Out: 500}).Error)

	var staleEdit, persisted model.Server
	require.NoError(t, DB.First(&staleEdit, id).Error)
	state, err := ServerShared.ServerUUID(t.Context(), id)
	require.NoError(t, err)
	require.Equal(t, ServerUUIDState{UUID: serverUUIDTestOriginal, ActiveUUID: serverUUIDTestOriginal}, state)
	_, err = ServerShared.RotateServerUUID(t.Context(), id, serverUUIDTestOther)
	require.ErrorIs(t, err, ErrServerUUIDChanged)
	_, err = ServerShared.rotateServerUUID(t.Context(), id, serverUUIDTestOriginal, serverUUIDTestOther)
	require.ErrorIs(t, err, ErrServerUUIDChanged)

	state, err = ServerShared.RotateServerUUID(t.Context(), id, serverUUIDTestOriginal)
	require.NoError(t, err)
	require.True(t, state.PendingRestart)
	require.NotEqual(t, serverUUIDTestOriginal, state.UUID)
	_, err = uuid.ParseUUID(state.UUID)
	require.NoError(t, err)
	require.Equal(t, byte('4'), state.UUID[14])
	require.NoError(t, DB.First(&persisted, id).Error)
	require.Equal(t, staleEdit.UpdatedAt, persisted.UpdatedAt)
	require.Equal(t, staleEdit.UserID, persisted.UserID)
	require.Equal(t, staleEdit.Note, persisted.Note)
	require.Equal(t, staleEdit.Name, persisted.Name)
	mapped, ok := ServerShared.UUIDToID(serverUUIDTestOriginal)
	require.True(t, ok)
	require.Equal(t, id, mapped)
	_, ok = ServerShared.UUIDToID(state.UUID)
	require.False(t, ok)

	_, err = ServerShared.RotateServerUUID(t.Context(), id, state.UUID)
	require.ErrorIs(t, err, ErrServerUUIDPending)
	staleEdit.Note = ""
	staleEdit.Name = "updated metadata"
	require.NoError(t, ServerShared.UpdateServerMetadata(t.Context(), &staleEdit))
	require.NoError(t, DB.First(&persisted, id).Error)
	require.Equal(t, state.UUID, persisted.UUID)
	require.Empty(t, persisted.Note)
	require.Equal(t, "updated metadata", persisted.Name)
	live, ok := ServerShared.Get(id)
	require.True(t, ok)
	require.Equal(t, serverUUIDTestOriginal, live.UUID)
	actual, err := ServerShared.ServerUUID(t.Context(), id)
	require.NoError(t, err)
	require.Equal(t, state, actual)

	var links, history, serverCount int64
	require.NoError(t, DB.Model(&model.ServerGroupServer{}).Where("server_id = ?", id).Count(&links).Error)
	require.NoError(t, DB.Model(&model.Transfer{}).Where("server_id = ?", id).Count(&history).Error)
	require.NoError(t, DB.Model(&model.Server{}).Count(&serverCount).Error)
	require.Equal(t, int64(1), links)
	require.Equal(t, int64(1), history)
	require.Equal(t, int64(2), serverCount)

	reloaded, err := loadServerClass()
	require.NoError(t, err)
	mapped, ok = reloaded.UUIDToID(state.UUID)
	require.True(t, ok)
	require.Equal(t, id, mapped)
	_, ok = reloaded.UUIDToID(serverUUIDTestOriginal)
	require.False(t, ok)
	actual, err = reloaded.ServerUUID(t.Context(), id)
	require.NoError(t, err)
	require.Equal(t, ServerUUIDState{UUID: state.UUID, ActiveUUID: state.UUID}, actual)
}

func TestServerUUIDConcurrentRotationAndTransferGuards(t *testing.T) {
	transfers, cleanup := setupTransferFixture(t)
	defer cleanup()
	seedUUIDServer(t, 209, 100, serverUUIDTestOriginal)
	seedUUIDServer(t, 210, 100, serverUUIDTestOther)
	pending := initiateAndRegister(t, transfers, 210, 100, 200, 100)
	_, err := ServerShared.RotateServerUUID(t.Context(), 210, serverUUIDTestOther)
	require.ErrorIs(t, err, ErrServerUUIDTransfer)
	_, err = transfers.Cancel(pending.ID)
	require.NoError(t, err)
	_, err = ServerShared.RotateServerUUID(t.Context(), 210, serverUUIDTestOther)
	require.ErrorIs(t, err, ErrServerUUIDTransfer)

	results := make(chan error, 8)
	var wg sync.WaitGroup
	for range cap(results) {
		wg.Go(func() {
			_, err := ServerShared.RotateServerUUID(context.Background(), 209, serverUUIDTestOriginal)
			results <- err
		})
	}
	wg.Wait()
	close(results)
	success := 0
	for err := range results {
		if err == nil {
			success++
		} else {
			require.ErrorIs(t, err, ErrServerUUIDPending)
		}
	}
	require.Equal(t, 1, success)
	err = DB.Transaction(func(tx *gorm.DB) error {
		_, err := transfers.Initiate(tx, 209, 100, 200, 1)
		return err
	})
	require.ErrorIs(t, err, ErrServerUUIDPending)
}

func TestServerUUIDAndTransferCompeteAcrossSQLiteConnections(t *testing.T) {
	previousDB, previousServers := DB, ServerShared
	defer func() { DB, ServerShared = previousDB, previousServers }()
	db, err := gorm.Open(sqlite.Open(filepath.ToSlash(filepath.Join(t.TempDir(), "panel.sqlite"))+"?_busy_timeout=5000&_pragma=busy_timeout%285000%29"), &gorm.Config{})
	require.NoError(t, err)
	pool, err := db.DB()
	require.NoError(t, err)
	defer pool.Close()
	pool.SetMaxOpenConns(5)
	require.NoError(t, db.AutoMigrate(&model.Server{}, &model.ServerTransfer{}, &model.User{}))
	users := []model.User{
		{Common: model.Common{ID: 100}, Username: "fixture-source-user", Role: model.RoleMember},
		{Common: model.Common{ID: 200}, Username: "fixture-target-user", Role: model.RoleMember},
	}
	require.NoError(t, db.Create(&users).Error)
	replaceUserInfoMapForSecurityTest(t, map[uint64]model.UserInfo{
		100: {Role: users[0].Role, Username: users[0].Username, AgentSecret: users[0].AgentSecret},
		200: {Role: users[1].Role, Username: users[1].Username, AgentSecret: users[1].AgentSecret},
	})
	DB = db
	ServerShared, err = loadServerClass()
	require.NoError(t, err)
	transfers, err := loadServerTransferClass()
	require.NoError(t, err)
	defer transfers.Stop()
	seedUUIDServer(t, 209, 100, serverUUIDTestOriginal)

	start := make(chan struct{})
	rotationResult, transferResult := make(chan error, 1), make(chan error, 1)
	go func() {
		<-start
		_, err := ServerShared.RotateServerUUID(t.Context(), 209, serverUUIDTestOriginal)
		rotationResult <- err
	}()
	go func() {
		<-start
		transferResult <- DB.Transaction(func(tx *gorm.DB) error {
			_, err := transfers.Initiate(tx, 209, 100, 200, 100)
			return err
		})
	}()
	close(start)
	rErr, tErr := <-rotationResult, <-transferResult
	var persisted model.Server
	require.NoError(t, db.First(&persisted, 209).Error)
	var transferCount int64
	require.NoError(t, db.Model(&model.ServerTransfer{}).Where("server_id = ?", 209).Count(&transferCount).Error)
	if rErr == nil {
		require.ErrorIs(t, tErr, ErrServerUUIDPending)
		require.NotEqual(t, serverUUIDTestOriginal, persisted.UUID)
		require.Equal(t, uint64(100), persisted.UserID)
		require.Zero(t, transferCount)
	} else {
		require.NoError(t, tErr)
		// If the transfer commits after the rotation reads the original owner,
		// the write's state guard reports an active transfer. If it commits
		// before that read, the cached and stored owners differ instead.
		if rErr != ErrServerUUIDTransfer {
			require.ErrorIs(t, rErr, ErrServerUUIDChanged)
		}
		require.Equal(t, serverUUIDTestOriginal, persisted.UUID)
		require.Equal(t, uint64(200), persisted.UserID)
		require.Equal(t, int64(1), transferCount)
	}
}

func TestServerWritesCommitAfterCancellationWhileSQLiteWriterLocked(t *testing.T) {
	for _, operation := range []string{"rotate UUID", "save metadata"} {
		t.Run(operation, func(t *testing.T) {
			const id uint64 = 209
			path := filepath.ToSlash(filepath.Join(t.TempDir(), "panel.sqlite"))
			db, err := gorm.Open(sqlite.Open(path+"?_busy_timeout=5000&_pragma=busy_timeout%285000%29"), &gorm.Config{})
			require.NoError(t, err)
			pool, err := db.DB()
			require.NoError(t, err)
			defer pool.Close()
			pool.SetMaxOpenConns(2)
			require.NoError(t, db.AutoMigrate(&model.Server{}, &model.ServerTransfer{}))
			oldDB, oldServers := DB, ServerShared
			oldOwnerIDs, oldAllIDs, oldOwnerIsAdmin := model.OwnerServerIDsLookup, model.AllServerIDsLookup, model.OwnerIsAdminLookup
			DB = db
			defer func() {
				DB, ServerShared = oldDB, oldServers
				model.OwnerServerIDsLookup, model.AllServerIDsLookup, model.OwnerIsAdminLookup = oldOwnerIDs, oldAllIDs, oldOwnerIsAdmin
			}()
			ServerShared, err = loadServerClass()
			require.NoError(t, err)
			seedUUIDServer(t, id, 100, serverUUIDTestOriginal)
			var edited model.Server
			require.NoError(t, db.First(&edited, id).Error)
			edited.Name = "new metadata"

			ctx, stop := context.WithTimeout(t.Context(), 8*time.Second)
			defer stop()
			lock, err := pool.Conn(ctx)
			require.NoError(t, err)
			defer lock.Close()
			var busyTimeout int
			require.NoError(t, lock.QueryRowContext(ctx, "PRAGMA busy_timeout").Scan(&busyTimeout))
			require.Equal(t, 5000, busyTimeout)
			_, err = lock.ExecContext(ctx, "BEGIN IMMEDIATE")
			require.NoError(t, err)
			unlock := sync.OnceValue(func() error {
				_, err := lock.ExecContext(context.Background(), "ROLLBACK")
				return err
			})
			defer unlock()

			atUpdate := make(chan struct{})
			require.NoError(t, db.Callback().Update().After("gorm:begin_transaction").Before("gorm:update").Register("test:sqlite_locked_write", func(tx *gorm.DB) {
				if tx.Statement.Table == "servers" {
					close(atUpdate)
				}
			}))
			reqCtx, cancel := context.WithCancel(ctx)
			defer cancel()
			var result ServerUUIDState
			var writeErr error
			finished := make(chan struct{})
			go func() {
				defer close(finished)
				if operation == "rotate UUID" {
					result, writeErr = ServerShared.RotateServerUUID(reqCtx, id, serverUUIDTestOriginal)
				} else {
					writeErr = ServerShared.UpdateServerMetadata(reqCtx, &edited)
				}
			}()
			defer func() {
				_ = unlock()
				<-finished
			}()
			awaitCronLifecycleSignal(t, atUpdate, "authorized write did not reach SQLite")
			select {
			case <-finished:
				t.Fatalf("write returned without waiting for the SQLite writer lock: %v", writeErr)
			case <-time.After(20 * time.Millisecond):
			}
			cancel() // 模拟 traffic.stopAccepting，在写锁仍被另一连接持有时取消。
			select {
			case <-finished:
				t.Fatalf("request cancellation cut short the admitted SQLite write: %v", writeErr)
			case <-time.After(50 * time.Millisecond):
			}
			require.NoError(t, unlock())
			select {
			case <-finished:
			case <-ctx.Done():
				t.Fatal("admitted write did not finish after releasing the SQLite lock")
			}
			require.NoError(t, writeErr)
			var saved model.Server
			require.NoError(t, db.First(&saved, id).Error)
			require.Equal(t, id, saved.ID)
			require.EqualValues(t, 100, saved.UserID)
			if operation == "rotate UUID" {
				require.True(t, result.PendingRestart)
				require.Equal(t, serverUUIDTestOriginal, result.ActiveUUID)
				require.NotEqual(t, serverUUIDTestOriginal, result.UUID)
				require.Equal(t, result.UUID, saved.UUID)
			} else {
				require.Equal(t, edited.Name, saved.Name)
				require.Equal(t, serverUUIDTestOriginal, saved.UUID)
			}
		})
	}
}

func TestServerUUIDMissingAndDatabaseCollision(t *testing.T) {
	_, cleanup := setupTransferFixture(t)
	defer cleanup()
	seedUUIDServer(t, 209, 100, serverUUIDTestOriginal)
	require.NoError(t, DB.Create(&model.Server{Common: model.Common{ID: 210}, UUID: serverUUIDTestOther}).Error)
	_, err := ServerShared.rotateServerUUID(t.Context(), 209, serverUUIDTestOriginal, serverUUIDTestOther)
	require.Error(t, err, "the database unique constraint must reject collisions outside the runtime index")
	state, err := ServerShared.ServerUUID(t.Context(), 209)
	require.NoError(t, err)
	require.Equal(t, ServerUUIDState{UUID: serverUUIDTestOriginal, ActiveUUID: serverUUIDTestOriginal}, state)
	_, err = ServerShared.RotateServerUUID(t.Context(), 999, serverUUIDTestOriginal)
	require.ErrorIs(t, err, gorm.ErrRecordNotFound)
}
