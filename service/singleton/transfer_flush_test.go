package singleton

import (
	"context"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
	"gorm.io/gorm"

	"github.com/nezhahq/nezha/model"
)

func TestFinalTransferFlushStopsAtSharedCancellation(t *testing.T) {
	// 取消进行中的 SQLite 写入会导致 database/sql 丢弃连接；用临时文件库避免 :memory: 重连丢表。
	_, cleanup := setupTransferFixtureWithSQLite(t, filepath.Join(t.TempDir(), "transfer-flush.db"), 1)
	defer cleanup()
	require.NoError(t, DB.AutoMigrate(&model.Transfer{}))

	first := &model.Server{Common: model.Common{ID: 71}, State: &model.HostState{NetInTransfer: 125}}
	second := &model.Server{Common: model.Common{ID: 72}, State: &model.HostState{NetOutTransfer: 250}}
	ctx, stop := context.WithCancel(t.Context())
	defer stop()
	var calls int
	const hook = "test:cancel_final_transfer_flush"
	require.NoError(t, DB.Callback().Create().Before("gorm:create").Register(hook, func(tx *gorm.DB) {
		if _, ok := tx.Statement.Dest.(*model.Transfer); ok {
			calls++
			require.Same(t, ctx, tx.Statement.Context)
			stop()
		}
	}))
	require.ErrorIs(t, RecordTransferHourlyUsageContext(ctx, first, second), context.Canceled)
	require.Equal(t, 1, calls, "do not start another node's write after the shared budget expires")
	require.Zero(t, first.RuntimeSnapshot().PrevTransferInSnapshot)
	require.Zero(t, second.RuntimeSnapshot().PrevTransferOutSnapshot)
	require.NoError(t, DB.Callback().Create().Remove(hook))

	require.NoError(t, RecordTransferHourlyUsageContext(t.Context(), first, second))
	var saved []model.Transfer
	require.NoError(t, DB.Order("server_id").Find(&saved).Error)
	require.Len(t, saved, 2)
	require.Equal(t, uint64(125), saved[0].In)
	require.Equal(t, uint64(250), saved[1].Out)
}
