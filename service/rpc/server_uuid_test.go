package rpc

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/nezhahq/nezha/model"
	"github.com/nezhahq/nezha/service/singleton"
)

func TestAgentUUIDRotationActivatesAtDashboardReload(t *testing.T) {
	defer setupAuthHandshakeFixture(t)()
	const id uint64 = 11
	rotated, err := singleton.ServerShared.RotateServerUUID(t.Context(), id, authHandshakeUUID)
	require.NoError(t, err)
	require.True(t, rotated.PendingRestart)

	oldID, err := authCheckWithHyphenatedSecret("alice-global", authHandshakeUUID)
	require.NoError(t, err)
	require.Equal(t, id, oldID)
	_, err = authCheckWithHyphenatedSecret("alice-global", rotated.UUID)
	require.Error(t, err, "the stored UUID must not create a second server before activation")
	var count int64
	require.NoError(t, singleton.DB.Model(&model.Server{}).Count(&count).Error)
	require.Equal(t, int64(1), count)

	singleton.ServerShared = singleton.NewServerClass()
	newID, err := authCheckWithHyphenatedSecret("alice-global", rotated.UUID)
	require.NoError(t, err)
	require.Equal(t, id, newID)
	after, err := singleton.ServerShared.ServerUUID(t.Context(), id)
	require.NoError(t, err)
	require.False(t, after.PendingRestart)
	oldID, err = authCheckWithHyphenatedSecret("alice-global", authHandshakeUUID)
	require.NoError(t, err)
	require.NotEqual(t, id, oldID, "a legitimate old agent may re-register, but may not claim the original node")
}
