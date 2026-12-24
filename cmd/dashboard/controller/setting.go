package controller

import (
	"errors"
	"log"
	"strings"
	"sync"

	"github.com/gin-gonic/gin"

	"github.com/nezhahq/nezha/model"
	"github.com/nezhahq/nezha/service/rpc"
	"github.com/nezhahq/nezha/service/singleton"
)

// List settings
// @Summary List settings
// @Schemes
// @Description List settings
// @Security BearerAuth
// @Tags common
// @Produce json
// @Success 200 {object} model.CommonResponse[model.SettingResponse]
// @Router /setting [get]
func listConfig(c *gin.Context) (*model.SettingResponse, error) {
	u, authorized := c.Get(model.CtxKeyAuthorizedUser)
	var isAdmin bool
	if authorized {
		user := u.(*model.User)
		isAdmin = user.Role.IsAdmin()
	}

	config := singleton.Conf
	config.RLock()
	defer config.RUnlock()
	guests := config.ConfigForGuests
	guests.Language = strings.ReplaceAll(guests.Language, "_", "-")

	conf := model.SettingResponse{
		Config: model.Setting{
			ConfigForGuests:                guests,
			ConfigDashboard:                config.ConfigDashboard,
			IgnoredIPNotificationServerIDs: config.IgnoredIPNotificationServerIDs,
			Oauth2Providers:                config.Oauth2Providers,
		},
		Version:           singleton.Version,
		FrontendTemplates: singleton.FrontendTemplates,
		TSDBEnabled:       singleton.TSDBEnabled(),
	}

	if !authorized || !isAdmin {
		var configDashboard model.ConfigDashboard
		if authorized {
			configDashboard.AgentTLS = config.AgentTLS
			configDashboard.InstallHost = config.InstallHost
		}
		conf = model.SettingResponse{
			Config: model.Setting{
				ConfigForGuests: guests,
				ConfigDashboard: configDashboard,
				Oauth2Providers: config.Oauth2Providers,
			},
			TSDBEnabled: singleton.TSDBEnabled(),
		}
	}

	return &conf, nil
}

// Serialize post-commit side effects with PATCH, without holding Config.mu
// during MCP stream revocation or localization work.
var settingsMutation sync.Mutex
var errWebIPHeaderProtected = errors.New("ApiErrorForbidden: disable web IP allowlist before changing web_real_ip_header")

// Edit config
// @Summary Edit config
// @Security BearerAuth
// @Schemes
// @Description Edit config
// @Tags admin required
// @Accept json
// @Param body body model.SettingForm true "SettingForm"
// @Produce json
// @Success 200 {object} model.CommonResponse[any]
// @Router /setting [patch]
func updateConfig(c *gin.Context) (any, error) {
	var sf model.SettingForm
	if err := c.ShouldBindJSON(&sf); err != nil {
		return nil, err
	}
	var userTemplateValid bool
	for _, v := range singleton.FrontendTemplates {
		if !userTemplateValid && v.Path == sf.UserTemplate && !v.IsAdmin {
			userTemplateValid = true
		}
		if userTemplateValid {
			break
		}
	}
	if !userTemplateValid {
		return nil, errors.New("invalid user template")
	}

	settingsMutation.Lock()
	defer settingsMutation.Unlock()
	var cleanup bool
	err := singleton.Conf.UpdateSettings(func(save func() error) error {
		header := singleton.Conf.WebRealIPHeader
		if sf.WebRealIPHeader != nil {
			header = *sf.WebRealIPHeader
			if singleton.Conf.WebAllowlist.Enabled && header != singleton.Conf.WebRealIPHeader {
				return errWebIPHeaderProtected
			}
		}
		singleton.Conf.Language = strings.ReplaceAll(sf.Language, "-", "_")

		singleton.Conf.EnableIPChangeNotification = sf.EnableIPChangeNotification
		singleton.Conf.EnablePlainIPInNotification = sf.EnablePlainIPInNotification
		singleton.Conf.Cover = sf.Cover
		singleton.Conf.InstallHost = sf.InstallHost
		singleton.Conf.DashboardHost = sf.DashboardHost
		singleton.Conf.ReservedHosts = sf.ReservedHosts
		singleton.Conf.IgnoredIPNotification = sf.IgnoredIPNotification
		singleton.Conf.IPChangeNotificationGroupID = sf.IPChangeNotificationGroupID
		singleton.Conf.SiteName = sf.SiteName
		singleton.Conf.DNSServers = sf.DNSServers
		singleton.Conf.CustomCode = sf.CustomCode
		singleton.Conf.CustomCodeDashboard = sf.CustomCodeDashboard
		for _, w := range []string{
			singleton.Conf.RealIPHeaderWarning("web_real_ip_header", singleton.Conf.WebRealIPHeader, header),
			singleton.Conf.RealIPHeaderWarning("agent_real_ip_header", singleton.Conf.AgentRealIPHeader, sf.AgentRealIPHeader),
		} {
			if w != "" {
				log.Printf("NEZHA>> WARNING: %s", w)
			}
		}
		singleton.Conf.WebRealIPHeader = header
		singleton.Conf.AgentRealIPHeader = sf.AgentRealIPHeader
		singleton.Conf.AgentTLS = sf.AgentTLS
		singleton.Conf.UserTemplate = sf.UserTemplate
		mcpWasEnabled := singleton.Conf.MCPEnabled()
		mcpNext := resolveSettingEnableMCP(sf.EnableMCP, mcpWasEnabled)

		singleton.Conf.EnableMCP = mcpNext
		return applyEnableMCPTransition(mcpWasEnabled, mcpNext, singleton.Conf.SetMCPEnabled, save, func() { cleanup = true })
	})
	if errors.Is(err, errWebIPHeaderProtected) {
		return nil, err
	}
	if err != nil {
		return nil, newGormError("%v", err)
	}
	if cleanup {
		fireMCPKillSwitch()
	}
	singleton.OnUpdateLang(strings.ReplaceAll(sf.Language, "-", "_"))
	return nil, nil
}

// Only a durable change may be observed by concurrent MCP requests.
func applyEnableMCPTransition(prev, next bool, setVal func(bool), save func() error, cleanup func()) error {
	if err := save(); err != nil {
		return err
	}
	setVal(next)
	if prev && !next {
		cleanup()
	}
	return nil
}

func fireMCPKillSwitch() {
	purgedURLs := PurgeTransferEntries()
	revokedStreams := rpc.NezhaHandlerSingleton.RevokeStreamsForPurpose(rpc.PurposeMCPTransfer)
	cancelledRPC := rpc.CancelAllMCPInflight()
	log.Printf("NEZHA>> MCP kill switch fired: purged=%d urls, revoked=%d streams, cancelled=%d rpc",
		purgedURLs, revokedStreams, cancelledRPC)
}

// resolveSettingEnableMCP picks the effective EnableMCP value for the
// update. A nil form pointer means "field absent" so we MUST preserve
// the current config to avoid accidentally tripping the kill switch on
// partial PATCH calls that omit enable_mcp.
func resolveSettingEnableMCP(formValue *bool, current bool) bool {
	if formValue == nil {
		return current
	}
	return *formValue
}

// Perform maintenance
// @Summary Perform maintenance
// @Security BearerAuth
// @Schemes
// @Description Perform system maintenance (SQLite VACUUM and TSDB maintenance)
// @Tags admin required
// @Produce json
// @Success 200 {object} model.CommonResponse[any]
// @Router /maintenance [post]
func (d *DashboardLifecycle) runMaintenance(_ *gin.Context) (any, error) {
	return nil, d.WithStorageMaintenance(singleton.PerformMaintenance)
}
