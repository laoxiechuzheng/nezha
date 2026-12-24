package singleton

import (
	"log"
	"strconv"
	"strings"

	"github.com/nezhahq/nezha/model"
	"github.com/nezhahq/nezha/pkg/utils"
)

var Conf *ConfigClass

type ConfigClass struct {
	*model.Config

	IgnoredIPNotificationServerIDs map[uint64]bool `json:"ignored_ip_notification_server_ids,omitempty"`
	Oauth2Providers                []string        `json:"oauth2_providers,omitempty"`
}

// DashboardSettings copies only value fields. Callers release the config
// lock before parsing hosts, starting DDNS work, or formatting notifications.
func (c *ConfigClass) DashboardSettings() model.ConfigDashboard {
	c.RLock()
	defer c.RUnlock()
	return c.ConfigDashboard
}

// IPNotification reads policy and its derived server membership together.
func (c *ConfigClass) IPNotification(serverID uint64) (notify bool, groupID uint64, plain bool) {
	c.RLock()
	defer c.RUnlock()
	ignored := c.IgnoredIPNotificationServerIDs[serverID]
	notify = c.EnableIPChangeNotification && ((c.Cover == model.ConfigCoverAll && !ignored) || (c.Cover == model.ConfigCoverIgnoreAll && ignored))
	return notify, c.IPChangeNotificationGroupID, c.EnablePlainIPInNotification
}

// InitConfigFromPath 从给出的文件路径中加载配置
func InitConfigFromPath(path string) error {
	Conf = &ConfigClass{
		Config: &model.Config{},
	}
	err := Conf.Read(path, FrontendTemplates)
	if err != nil {
		return err
	}
	rotated, err := Conf.RotateJWTSecretKeyIfNeeded(Version)
	if err != nil {
		return err
	}
	if rotated {
		log.Printf("NEZHA>> Rotated jwt_secret_key for dashboard version %s", Version)
	}

	Conf.updateIgnoredIPNotificationID()
	Conf.Oauth2Providers = utils.MapKeysToSlice(Conf.Oauth2)
	return nil
}

func (c *ConfigClass) Save() error {
	return c.UpdateSettings(func(save func() error) error { return save() })
}

// UpdateSettings publishes derived IDs only after the new values are durable.
// The callback must use the supplied save function, never re-enter Save.
func (c *ConfigClass) UpdateSettings(fn func(save func() error) error) error {
	return c.WithWriteLock(func(save func() error) error {
		guests, dashboard := c.ConfigForGuests, c.ConfigDashboard
		c.EnableMCP = c.MCPEnabled()
		if err := fn(save); err != nil {
			c.ConfigForGuests, c.ConfigDashboard = guests, dashboard
			return err
		}
		c.updateIgnoredIPNotificationID()
		return nil
	})
}

// updateIgnoredIPNotificationID 更新用于判断服务器ID是否属于特定服务器的map
func (c *ConfigClass) updateIgnoredIPNotificationID() {
	if c.IgnoredIPNotification == "" {
		c.IgnoredIPNotificationServerIDs = nil
		return
	}

	c.IgnoredIPNotificationServerIDs = make(map[uint64]bool)
	for splitedID := range strings.SplitSeq(c.IgnoredIPNotification, ",") {
		id, _ := strconv.ParseUint(splitedID, 10, 64)
		if id > 0 {
			c.IgnoredIPNotificationServerIDs[id] = true
		}
	}
}
