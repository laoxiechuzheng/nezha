package controller

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	jwt "github.com/appleboy/gin-jwt/v2"
	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/require"

	"github.com/nezhahq/nezha/model"
	"github.com/nezhahq/nezha/pkg/i18n"
	"github.com/nezhahq/nezha/service/singleton"
)

const testMaintenanceUUID = "3bc71390-1acb-4194-8c12-8b8c781e7814"

func TestDashboardMaintenanceBrowserAuthorization(t *testing.T) {
	defer setupJWTSessionTest(t)()
	originalServer, originalDDNS, originalLocalizer := singleton.ServerShared, singleton.DDNSShared, singleton.Localizer
	defer func() {
		singleton.ServerShared, singleton.DDNSShared, singleton.Localizer = originalServer, originalDDNS, originalLocalizer
	}()
	singleton.DDNSShared = singleton.NewEmptyDDNSClassForTest()
	singleton.Localizer = i18n.NewLocalizer("en_US", "nezha", "translations", i18n.Translations)
	singleton.Conf.JWTSecretKey = "dashboard-maintenance-test-only"
	require.NoError(t, singleton.DB.AutoMigrate(&model.APIToken{}, &model.Server{}, &model.ServerTransfer{}))
	admin := &model.User{Common: model.Common{ID: 101}, Username: "synthetic-admin", Role: model.RoleAdmin}
	require.NoError(t, singleton.DB.Create(admin).Error)
	require.NoError(t, singleton.DB.Create(&model.Server{Common: model.Common{ID: 209, UserID: 100}, UUID: testMaintenanceUUID}).Error)
	singleton.ServerShared = singleton.NewServerClass()
	mw, err := jwt.New(initParams())
	require.NoError(t, err)
	getToken := func(user *model.User) string {
		claims, err := issueJWTSession(newCtxForUser(0, "", "maintenance-test"), user, 1)
		require.NoError(t, err)
		token, _, err := mw.TokenGenerator(claims)
		require.NoError(t, err)
		return token
	}
	adminJWT := getToken(admin)
	memberJWT := getToken(&model.User{Common: model.Common{ID: 100}, TokenVersion: 7})
	patContext := ctxAsUser(admin.ID, model.RoleAdmin)
	bindJSON(patContext, model.APITokenCreateRequest{Name: "maintenance-test-pat", Scopes: []string{model.ScopeNezhaAll}})
	pat, err := createAPIToken(patContext)
	require.NoError(t, err)
	csrf := issueCSRFToken()
	require.NotEmpty(t, csrf)
	control, err := NewDashboardLifecycle(true)
	require.NoError(t, err)
	gin.SetMode(gin.TestMode)
	router := gin.New()
	routers(router, nil, control)

	type action struct{ method, path, body string }
	uuidGet := action{http.MethodGet, "/api/v1/server/209/uuid", ""}
	uuidPost := action{http.MethodPost, uuidGet.path, fmt.Sprintf(`{"confirm":true,"expected_uuid":%q}`, testMaintenanceUUID)}
	runtimeGet := action{http.MethodGet, "/api/v1/dashboard/runtime", ""}
	restartPost := action{http.MethodPost, "/api/v1/dashboard/restart", fmt.Sprintf(`{"confirm":true,"expected_instance_id":%q}`, control.instanceID)}

	request := func(act action, cookie, bearer, csrfHeader string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(act.method, act.path, strings.NewReader(act.body))
		req.Header.Set("Content-Type", "application/json")
		if cookie != "" {
			req.AddCookie(&http.Cookie{Name: "nz-jwt", Value: cookie})
		}
		if bearer != "" {
			req.Header.Set("Authorization", "Bearer "+bearer)
		}
		if csrfHeader != "" {
			req.AddCookie(&http.Cookie{Name: csrfCookieName, Value: csrfHeader})
			req.Header.Set(csrfHeaderName, csrfHeader)
		}
		w := httptest.NewRecorder()
		router.ServeHTTP(w, req)
		return w
	}
	for _, act := range []action{uuidGet, uuidPost, runtimeGet, restartPost} {
		for _, tc := range []struct{ name, cookie, bearer, csrf string }{
			{"guest", "", "", csrf},
			{"node owner without admin role", memberJWT, "", csrf},
			{"admin PAT", "", pat.Token, csrf},
			{"admin PAT plus cookie", adminJWT, pat.Token, csrf},
			{"JWT bearer", "", adminJWT, csrf},
		} {
			t.Run(act.method+act.path+"/"+tc.name, func(t *testing.T) {
				w := request(act, tc.cookie, tc.bearer, tc.csrf)
				ok, _ := decodeCommonResponseError(t, w.Body.Bytes())
				require.False(t, ok)
				if tc.cookie == memberJWT {
					require.Equal(t, http.StatusForbidden, w.Code)
					require.Contains(t, w.Body.String(), "ApiErrorForbidden")
				}
				require.NotContains(t, w.Body.String(), testMaintenanceUUID)
				require.NotContains(t, w.Body.String(), control.instanceID)
			})
		}
	}
	for _, act := range []action{uuidPost, restartPost} {
		for _, invalid := range []string{"", "not-signed"} {
			w := request(act, adminJWT, "", invalid)
			require.Equal(t, http.StatusForbidden, w.Code)
		}
	}
	w := request(action{http.MethodGet, runtimeGet.path + "?token=" + adminJWT, ""}, "", "", csrf)
	require.Equal(t, http.StatusForbidden, w.Code)
	require.False(t, control.runtime().Restarting)

	w = request(uuidGet, adminJWT, "", "")
	require.Equal(t, "no-store", w.Header().Get("Cache-Control"))
	require.Contains(t, w.Body.String(), testMaintenanceUUID)
	require.Contains(t, w.Body.String(), `"pending_restart":false`)
	w = request(uuidPost, adminJWT, "", csrf)
	require.Equal(t, "no-store", w.Header().Get("Cache-Control"))
	ok, _ := decodeCommonResponseError(t, w.Body.Bytes())
	require.True(t, ok)
	require.Contains(t, w.Body.String(), `"pending_restart":true`)
	var rotated model.CommonResponse[singleton.ServerUUIDState]
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &rotated))
	require.Equal(t, testMaintenanceUUID, rotated.Data.ActiveUUID)
	require.NotEqual(t, rotated.Data.ActiveUUID, rotated.Data.UUID)
	require.False(t, control.runtime().Restarting, "rotating one node must not restart the panel")
	w = request(action{http.MethodPatch, "/api/v1/server/209", `{"name":"Edited fixture","note":""}`}, adminJWT, "", csrf)
	ok, _ = decodeCommonResponseError(t, w.Body.Bytes())
	require.True(t, ok, w.Body.String())
	w = request(uuidGet, adminJWT, "", "")
	var reread model.CommonResponse[singleton.ServerUUIDState]
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &reread))
	require.Equal(t, rotated.Data, reread.Data)
	w = request(action{http.MethodGet, "/api/v1/server", ""}, "", pat.Token, "")
	ok, _ = decodeCommonResponseError(t, w.Body.Bytes())
	require.True(t, ok, w.Body.String())
	require.Contains(t, w.Body.String(), "Edited fixture")
	require.Contains(t, w.Body.String(), testMaintenanceUUID)
	require.NotContains(t, w.Body.String(), rotated.Data.UUID, "authorized legacy PAT lists only the active binding while pending")
	// The original maintenance route and the scheduled hook share a gate.
	legacyMaintenance := action{http.MethodPost, "/api/v1/maintenance", ""}
	var restartWhileBusy, maintenanceWhileBusy *httptest.ResponseRecorder
	require.NoError(t, control.WithStorageMaintenance(func() {
		restartWhileBusy = request(restartPost, adminJWT, "", csrf)
		maintenanceWhileBusy = request(legacyMaintenance, adminJWT, "", csrf)
	}))
	for _, rejected := range []*httptest.ResponseRecorder{restartWhileBusy, maintenanceWhileBusy} {
		ok, message := decodeCommonResponseError(t, rejected.Body.Bytes())
		require.False(t, ok)
		require.Equal(t, errDashboardMaintenanceRunning.Error(), message)
	}
	require.False(t, control.runtime().Restarting)
	select {
	case <-control.RestartRequests():
		t.Fatal("storage maintenance queued a restart")
	default:
	}
	w = request(restartPost, adminJWT, "", csrf)
	require.Equal(t, http.StatusAccepted, w.Code)
	require.True(t, w.Flushed)
	require.Contains(t, w.Body.String(), `"restarting":true`)
	w = request(legacyMaintenance, adminJWT, "", csrf)
	ok, message := decodeCommonResponseError(t, w.Body.Bytes())
	require.False(t, ok)
	require.Equal(t, errDashboardStopping.Error(), message)
}

// Test the one-shot controller independently of cgo and the process owner.
func TestDashboardRestartConfirmationAndSingleQueue(t *testing.T) {
	gin.SetMode(gin.TestMode)
	newRoute := func(control *DashboardLifecycle) *gin.Engine {
		r := gin.New()
		r.Use(func(c *gin.Context) {
			c.Set(model.CtxKeyAuthorizedUser, &model.User{Common: model.Common{ID: 1}, Role: model.RoleAdmin})
		})
		r.POST("/restart", adminHandler(control.restartRequest))
		return r
	}
	post := func(r *gin.Engine, body string) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		r.ServeHTTP(w, httptest.NewRequest(http.MethodPost, "/restart", strings.NewReader(body)))
		return w
	}
	control, err := NewDashboardLifecycle(true)
	require.NoError(t, err)
	route := newRoute(control)
	body := fmt.Sprintf(`{"confirm":true,"expected_instance_id":%q}`, control.instanceID)
	for _, invalid := range []string{
		`{"confirm":false,"expected_instance_id":"irrelevant"}`,
		`{"confirm":true,"expected_instance_id":"another instance"}`,
		strings.Replace(body, `"confirm":true`, `"confirm":"true"`, 1),
		body + `{}`,
		body + strings.Repeat(" ", 1024),
	} {
		w := post(route, invalid)
		ok, _ := decodeCommonResponseError(t, w.Body.Bytes())
		require.False(t, ok)
	}
	select {
	case <-control.RestartRequests():
		t.Fatal("invalid requests queued a restart")
	default:
	}
	var wg sync.WaitGroup
	responses := make(chan *httptest.ResponseRecorder, 12)
	for range cap(responses) {
		wg.Go(func() { responses <- post(route, body) })
	}
	wg.Wait()
	close(responses)
	successes := 0
	for w := range responses {
		var resp model.CommonResponse[DashboardRuntime]
		require.NoError(t, json.Unmarshal(w.Body.Bytes(), &resp))
		if w.Code == http.StatusAccepted {
			successes++
			require.True(t, w.Flushed)
			require.True(t, resp.Success)
			require.True(t, resp.Data.Restarting)
		} else {
			require.False(t, resp.Success)
		}
	}
	require.Equal(t, 1, successes)
	select {
	case <-control.RestartRequests():
	default:
		t.Fatal("accepted request did not notify the owner")
	}

	for _, stop := range []bool{false, true} {
		newInstance, err := NewDashboardLifecycle(stop)
		require.NoError(t, err)
		require.NotEqual(t, control.instanceID, newInstance.instanceID)
		if stop {
			newInstance.Stop()
		}
		w := post(newRoute(newInstance), fmt.Sprintf(`{"confirm":true,"expected_instance_id":%q}`, newInstance.instanceID))
		ok, _ := decodeCommonResponseError(t, w.Body.Bytes())
		require.False(t, ok)
		select {
		case <-newInstance.RestartRequests():
			t.Fatal("unsupported or stopping instance accepted restart")
		default:
		}
	}
}
