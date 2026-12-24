package controller

import (
	"encoding/json"
	"errors"
	"io"
	"log"
	"net/http"
	"strconv"
	"sync"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/hashicorp/go-uuid"
	"gorm.io/gorm"

	"github.com/nezhahq/nezha/model"
	"github.com/nezhahq/nezha/service/singleton"
)

const (
	dashboardReady uint32 = iota
	dashboardRestartQueued
	dashboardStopping
)

// DashboardLifecycle connects the browser-only maintenance handlers to the
// process owner. It never chooses a target or executes any command itself.
type DashboardLifecycle struct {
	instanceID string
	supported  bool
	restart    chan struct{}

	mu            sync.Mutex
	state         uint32
	maintenanceOn bool
}

var (
	errDashboardMaintenanceRunning = errors.New("ApiErrorStorageMaintenanceRunning")
	errDashboardStopping           = errors.New("dashboard restart or shutdown is already in progress")
)

type DashboardRuntime struct {
	InstanceID       string `json:"instance_id"`
	RestartSupported bool   `json:"restart_supported"`
	Restarting       bool   `json:"restarting"`
}

func NewDashboardLifecycle(supported bool) (*DashboardLifecycle, error) {
	id, err := uuid.GenerateUUID()
	if err != nil {
		return nil, err
	}
	return &DashboardLifecycle{instanceID: id, supported: supported, restart: make(chan struct{})}, nil
}

func (d *DashboardLifecycle) RestartRequests() <-chan struct{} { return d.restart }

func (d *DashboardLifecycle) Stop() {
	d.mu.Lock()
	d.state = dashboardStopping
	d.mu.Unlock()
}

func (d *DashboardLifecycle) runtime() DashboardRuntime {
	d.mu.Lock()
	defer d.mu.Unlock()
	return DashboardRuntime{InstanceID: d.instanceID, RestartSupported: d.supported, Restarting: d.state != dashboardReady}
}

// WithStorageMaintenance shares one admission gate between manual and
// scheduled VACUUM/TSDB maintenance and the browser's restart request. No
// lock is held while I/O runs; a restart cannot be accepted in that window.
func (d *DashboardLifecycle) WithStorageMaintenance(perform func()) error {
	d.mu.Lock()
	if d.state != dashboardReady {
		d.mu.Unlock()
		return errDashboardStopping
	}
	if d.maintenanceOn {
		d.mu.Unlock()
		return errDashboardMaintenanceRunning
	}
	d.maintenanceOn = true
	d.mu.Unlock()
	defer func() {
		d.mu.Lock()
		d.maintenanceOn = false
		d.mu.Unlock()
	}()
	perform()
	return nil
}

func (d *DashboardLifecycle) queueRestart() error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.state != dashboardReady {
		return errDashboardStopping
	}
	if d.maintenanceOn {
		return errDashboardMaintenanceRunning
	}
	d.state = dashboardRestartQueued
	return nil
}

// Dashboard runtime status
// @Summary Dashboard runtime status
// @Description Instance marker and restart support. Requires an administrator browser session.
// @Tags admin required
// @Produce json
// @Success 200 {object} model.CommonResponse[DashboardRuntime]
// @Router /dashboard/runtime [get]
func (d *DashboardLifecycle) runtimeRequest(_ *gin.Context) (DashboardRuntime, error) {
	return d.runtime(), nil
}

type dashboardRestartForm struct {
	Confirm          bool   `json:"confirm"`
	ExpectedInstance string `json:"expected_instance_id"`
}

// Restart dashboard
// @Summary Restart this dashboard instance
// @Description Requires an administrator browser session and signed CSRF; acceptance is not proof of recovery.
// @Tags admin required
// @Accept json
// @Produce json
// @Param body body dashboardRestartForm true "Confirmation and current instance"
// @Success 202 {object} model.CommonResponse[DashboardRuntime]
// @Router /dashboard/restart [post]
func (d *DashboardLifecycle) restartRequest(c *gin.Context) (any, error) {
	var request dashboardRestartForm
	if !decodeDashboardMaintenance(c, &request) || !request.Confirm || request.ExpectedInstance == "" {
		return nil, errors.New("invalid restart confirmation")
	}
	if !d.supported {
		return nil, errors.New("restarting from the dashboard is not supported in this environment")
	}
	if request.ExpectedInstance != d.instanceID {
		return nil, errors.New("dashboard instance changed; refresh and try again")
	}
	if err := d.queueRestart(); err != nil {
		return nil, err
	}

	// The process owner must not close the listener before we attempt to send
	// the receipt. Flushing is not proof of delivery through proxies/networks.
	// A write deadline also prevents a broken client from stalling the queue.
	defer close(d.restart)
	if writer, ok := c.Writer.(interface{ Unwrap() http.ResponseWriter }); ok {
		_ = http.NewResponseController(writer.Unwrap()).SetWriteDeadline(time.Now().Add(3 * time.Second))
	}
	log.Printf("NEZHA>> Panel restart accepted for administrator %d", getUid(c))
	c.JSON(http.StatusAccepted, model.CommonResponse[DashboardRuntime]{Success: true, Data: d.runtime()})
	c.Writer.Flush()
	return nil, errNoop
}

// Reuse the original signed CSRF validation and JWT/session implementation,
// but for maintenance require its cookie source rather than a URL or bearer
// token. The group rejects PAT before reaching this gate.
func dashboardMaintenanceCookie(c *gin.Context) {
	if _, err := c.Cookie("nz-jwt"); err != nil || len(c.Request.Header.Values("Authorization")) != 0 {
		c.AbortWithStatusJSON(http.StatusForbidden, newErrorResponse(errors.New("administrator browser session required")))
		return
	}
	if _, present := c.GetQueryArray("token"); present {
		c.AbortWithStatusJSON(http.StatusForbidden, newErrorResponse(errors.New("administrator browser session required")))
		return
	}
	c.Next()
}

func dashboardMaintenanceAdmin(c *gin.Context) {
	identity, _ := c.Get(model.CtxKeyAuthorizedUser)
	user, _ := identity.(*model.User)
	if user == nil || !user.Role.IsAdmin() {
		c.AbortWithStatusJSON(http.StatusForbidden, newErrorResponse(errors.New("ApiErrorForbidden: administrator role required")))
		return
	}
	c.Next()
}

func mountDashboardMaintenance(auth *gin.RouterGroup, lifecycle *DashboardLifecycle) {
	ui := auth.Group("", func(c *gin.Context) {
		c.Header("Cache-Control", "no-store")
		c.Next()
	}, restPATForbiddenMiddleware(), dashboardMaintenanceCookie, dashboardMaintenanceAdmin)
	ui.GET("/server/:id/uuid", commonHandler(getServerUUID))
	ui.POST("/server/:id/uuid", commonHandler(rotateServerUUID))
	ui.GET("/dashboard/web-allowlist", commonHandler(getWebAllowlist))
	ui.PUT("/dashboard/web-allowlist", commonHandler(putWebAllowlist))
	ui.GET("/dashboard/runtime", commonHandler(lifecycle.runtimeRequest))
	ui.POST("/dashboard/restart", commonHandler(lifecycle.restartRequest))
}

func decodeDashboardMaintenance(c *gin.Context, request any) bool {
	body := http.MaxBytesReader(c.Writer, c.Request.Body, 512)
	dec := json.NewDecoder(body)
	dec.DisallowUnknownFields()
	return dec.Decode(request) == nil && dec.Decode(new(json.RawMessage)) == io.EOF
}

// Server UUID status
// @Summary Read stored server UUID and pending restart status
// @Tags admin required
// @Produce json
// @Param id path uint true "Server ID"
// @Success 200 {object} model.CommonResponse[singleton.ServerUUIDState]
// @Router /server/{id}/uuid [get]
func getServerUUID(c *gin.Context) (singleton.ServerUUIDState, error) {
	id, err := strconv.ParseUint(c.Param("id"), 10, 64)
	if err != nil || id == 0 {
		return singleton.ServerUUIDState{}, errors.New("invalid server id")
	}
	state, err := singleton.ServerShared.ServerUUID(c.Request.Context(), id)
	return state, serverUUIDError(id, err)
}

type serverUUIDForm struct {
	Confirm      bool   `json:"confirm"`
	ExpectedUUID string `json:"expected_uuid"`
}

// Replace a server UUID
// @Summary Generate and store a new UUID without changing the server ID
// @Description Requires an administrator browser session and signed CSRF. The new UUID applies at the next dashboard start.
// @Tags admin required
// @Accept json
// @Produce json
// @Param id path uint true "Server ID"
// @Param body body serverUUIDForm true "Confirmation and current UUID"
// @Success 200 {object} model.CommonResponse[singleton.ServerUUIDState]
// @Router /server/{id}/uuid [post]
func rotateServerUUID(c *gin.Context) (singleton.ServerUUIDState, error) {
	id, err := strconv.ParseUint(c.Param("id"), 10, 64)
	if err != nil || id == 0 {
		return singleton.ServerUUIDState{}, errors.New("invalid server id")
	}
	var request serverUUIDForm
	if !decodeDashboardMaintenance(c, &request) || !request.Confirm {
		return singleton.ServerUUIDState{}, errors.New("invalid UUID change confirmation")
	}
	if _, err := uuid.ParseUUID(request.ExpectedUUID); err != nil {
		return singleton.ServerUUIDState{}, errors.New("invalid expected UUID")
	}
	state, err := singleton.ServerShared.RotateServerUUID(c.Request.Context(), id, request.ExpectedUUID)
	if err == nil {
		log.Printf("NEZHA>> UUID rotation staged for server %d by administrator %d", id, getUid(c))
	}
	return state, serverUUIDError(id, err)
}

func serverUUIDError(id uint64, err error) error {
	switch {
	case err == nil:
		return nil
	case errors.Is(err, gorm.ErrRecordNotFound):
		return errors.New("server not found")
	case errors.Is(err, singleton.ErrServerUUIDPending), errors.Is(err, singleton.ErrServerUUIDChanged), errors.Is(err, singleton.ErrServerUUIDTransfer), errors.Is(err, singleton.ErrServerUUIDIndex):
		return err
	default:
		log.Printf("NEZHA>> UUID maintenance failed for server %d: %T", id, err)
		return errors.New("could not read or change the server UUID")
	}
}
