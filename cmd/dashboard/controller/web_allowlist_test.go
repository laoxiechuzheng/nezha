package controller

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/fstest"
	"time"

	jwt "github.com/appleboy/gin-jwt/v2"
	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/require"
	"gorm.io/driver/sqlite"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"

	"github.com/nezhahq/nezha/cmd/dashboard/controller/waf"
	"github.com/nezhahq/nezha/model"
	"github.com/nezhahq/nezha/pkg/i18n"
	"github.com/nezhahq/nezha/pkg/idcodec"
	"github.com/nezhahq/nezha/service/singleton"
)

const (
	allowPath    = "/api/v1/dashboard/web-allowlist"
	allowIP      = "159.195.93.106"
	allowProxy   = "172.24.0.1"
	allowPAT     = "nzp_synthetic-fixture"
	allowSecret  = "synthetic-proxy"
	allowSetting = "/api/v1/setting"
)

var d33IPs = []string{allowIP, "45.196.236.240", "2402:1f00:8000:800::6cd", "51.79.145.218", "179.253.224.244", "104.192.92.190", "141.11.77.48", "188.253.4.226", "89.185.28.82", "15.235.140.179", "103.26.8.75"}

// The Windows no-cgo driver is a stub. Only in that case, serve the same
// synthetic rows from GORM callbacks so real JWT/PAT/CSRF and routes still run.
// The Linux gate exercises SQLite with exactly the same assertions.
type allowlistRows struct {
	sqlite.Dialector
	users    map[uint64]model.User
	sessions map[string]model.JWTSession
	pat      model.APIToken
}

func (d *allowlistRows) Initialize(db *gorm.DB) error {
	return db.Callback().Query().Register("fixture:allowlist", func(tx *gorm.DB) {
		tx.Statement.Build("WHERE")
		args := tx.Statement.Vars
		switch dest := tx.Statement.Dest.(type) {
		case *[]model.WAF:
			return
		case *model.User:
			*dest = d.users[args[0].(uint64)]
		case *model.JWTSession:
			*dest = d.sessions[args[0].(string)]
		case *model.APIToken:
			if args[0] != d.pat.TokenHash {
				tx.AddError(gorm.ErrRecordNotFound)
				return
			}
			*dest = d.pat
		default:
			tx.AddError(fmt.Errorf("unexpected fixture lookup %T", dest))
		}
		tx.RowsAffected = 1
	})
}

type allowFixture struct {
	handler                   http.Handler
	admin, member, csrf, path string
	queries                   atomic.Int64
	sqlite                    bool
}

func newAllowFixture(t *testing.T, debug bool, logOutput io.Writer) *allowFixture {
	t.Helper()
	prevConf, prevDB, prevLocalizer, prevTemplates := singleton.Conf, singleton.DB, singleton.Localizer, singleton.FrontendTemplates
	prevWAF, prevMode, prevOut := model.CurrentWAFConfig(), gin.Mode(), gin.DefaultWriter
	t.Cleanup(func() {
		singleton.Conf, singleton.DB, singleton.Localizer, singleton.FrontendTemplates = prevConf, prevDB, prevLocalizer, prevTemplates
		model.SetWAFConfig(prevWAF)
		gin.DefaultWriter = prevOut
		gin.SetMode(prevMode)
	})
	f := &allowFixture{path: filepath.Join(t.TempDir(), "config.yaml")}
	t.Setenv(model.JWTSecretEnvKey, "")
	require.NoError(t, os.WriteFile(f.path, []byte("jwt_secret_key: synthetic-jwt\nagent_secret_key: synthetic-agent\ntrusted_proxy_secret: "+allowSecret+"\ntrusted_proxies: [172.24.0.1]\nweb_real_ip_header: X-Real-IP\nwaf:\n  ipv6_prefix: 64\n"), 0600))
	singleton.Conf = &singleton.ConfigClass{Config: new(model.Config)}
	singleton.FrontendTemplates = []model.FrontendTemplate{{Path: "user-dist"}, {Path: "admin-dist", IsAdmin: true}}
	require.NoError(t, singleton.Conf.Read(f.path, singleton.FrontendTemplates))
	singleton.Conf.Debug = debug
	oldUpgrader := upgrader
	t.Cleanup(func() { upgrader = oldUpgrader })
	InitUpgrader()
	singleton.Localizer = i18n.NewLocalizer("en_US", "nezha", "translations", i18n.Translations)
	require.NoError(t, idcodec.Init([]byte(jwtSessionTestMasterKey)))
	rows := &allowlistRows{users: map[uint64]model.User{1: {Common: model.Common{ID: 1}, Username: "admin-fixture", Role: model.RoleAdmin}, 2: {Common: model.Common{ID: 2}, Username: "member-fixture", Role: model.RoleMember}}, sessions: map[string]model.JWTSession{}, pat: model.APIToken{ID: 3, UserID: 1, Name: "synthetic", TokenHash: model.HashAPIToken(allowPAT)}}
	rows.pat.SetScopes([]string{model.ScopeNezhaAll})
	mw, err := jwt.New(initParams())
	require.NoError(t, err)
	for id := range rows.users {
		key := fmt.Sprint("session-", id)
		rows.sessions[key] = model.JWTSession{KeyID: key, UserID: id, IP: allowIP, ExpiresAt: time.Now().Add(time.Hour)}
		uid, err := idcodec.Encode(id)
		require.NoError(t, err)
		token, _, err := mw.TokenGenerator(map[string]any{jwtClaimUserID: uid, jwtClaimKeyID: key})
		require.NoError(t, err)
		if id == 1 {
			f.admin = token
		} else {
			f.member = token
		}
	}
	f.csrf = issueCSRFToken()
	db, err := gorm.Open(sqlite.Open(":memory:"), &gorm.Config{Logger: logger.Discard})
	if err != nil && strings.Contains(err.Error(), "go-sqlite3 requires cgo") {
		t.Log("no cgo: use in-memory GORM session/user/PAT rows")
		db, err = gorm.Open(rows, &gorm.Config{Logger: logger.Discard})
		require.NoError(t, err)
	} else {
		require.NoError(t, err)
		f.sqlite = true
		sqlDB, err := db.DB()
		require.NoError(t, err)
		sqlDB.SetMaxOpenConns(1)
		t.Cleanup(func() { _ = sqlDB.Close() })
		require.NoError(t, db.AutoMigrate(&model.WAF{}, &model.User{}, &model.JWTSession{}, &model.APIToken{}))
		for _, u := range rows.users {
			require.NoError(t, db.Create(&u).Error)
		}
		for _, s := range rows.sessions {
			require.NoError(t, db.Create(&s).Error)
		}
		require.NoError(t, db.Create(&rows.pat).Error)
	}
	require.NoError(t, db.Callback().Query().Before("*").Register("test:query-count", func(*gorm.DB) { f.queries.Add(1) }))
	singleton.DB = db
	lifecycle, err := NewDashboardLifecycle(false)
	require.NoError(t, err)
	gin.DefaultWriter = logOutput
	f.handler = ServeWeb(fstest.MapFS{"user-dist/index.html": {Data: []byte("home")}, "admin-dist/index.html": {Data: []byte("admin")}}, lifecycle)
	return f
}

func (f *allowFixture) call(method, path, body, peer, cookie, csrf string, headers map[string]string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, path, strings.NewReader(body))
	r.RemoteAddr = net.JoinHostPort(peer, "54321")
	r.Header.Set("Content-Type", "application/json")
	if cookie != "" {
		r.AddCookie(&http.Cookie{Name: "nz-jwt", Value: cookie})
	}
	if csrf != "" {
		r.AddCookie(&http.Cookie{Name: csrfCookieName, Value: csrf})
		r.Header.Set(csrfHeaderName, csrf)
	}
	for key, value := range headers {
		r.Header.Set(key, value)
	}
	w := httptest.NewRecorder()
	f.handler.ServeHTTP(w, r)
	return w
}

func (f *allowFixture) adminCall(method, path, body string) *httptest.ResponseRecorder {
	return f.call(method, path, body, allowIP, f.admin, f.csrf, nil)
}

func checkPlain(t *testing.T, w *httptest.ResponseRecorder, code int, body string) {
	t.Helper()
	require.Equal(t, code, w.Code, w.Body.String())
	require.Equal(t, body, w.Body.String())
	h := w.Result().Header
	require.Equal(t, "private, no-store", h.Get("Cache-Control"))
	require.Equal(t, "nosniff", h.Get("X-Content-Type-Options"))
	require.Equal(t, "text/plain; charset=utf-8", h.Get("Content-Type"))
}

func allowBody(enabled bool, ips ...string) string {
	entries := []model.WebAllowlistEntry{}
	for _, ip := range ips {
		entries = append(entries, model.WebAllowlistEntry{CIDR: ip, Note: "private-note"})
	}
	b, _ := json.Marshal(map[string]any{"enabled": enabled, "entries": entries})
	return string(b)
}

func allowState(t *testing.T, w *httptest.ResponseRecorder) WebAllowlistState {
	t.Helper()
	require.Equal(t, 200, w.Code)
	require.Equal(t, "no-store", w.Result().Header.Get("Cache-Control"))
	var response model.CommonResponse[WebAllowlistState]
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &response))
	require.True(t, response.Success, w.Body.String())
	for _, key := range []string{"enabled", "current_ip_allowed", "current_ip_matched", "via_trusted_proxy"} {
		require.Contains(t, w.Body.String(), `"`+key+`":`)
	}
	require.NotNil(t, response.Data.Entries)
	require.Equal(t, 500, response.Data.MaxEntries)
	require.Equal(t, 120, response.Data.MaxNoteRunes)
	return response.Data
}

type allowWSWriter struct {
	*httptest.ResponseRecorder
	conn net.Conn
}

func (w *allowWSWriter) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	return w.conn, bufio.NewReadWriter(bufio.NewReader(w.conn), bufio.NewWriter(w.conn)), nil
}

// Read the actual upgrade receipt and close before the first status frame.
func (f *allowFixture) checkWebSocket(t *testing.T, peer string, h map[string]string) {
	t.Helper()
	r := httptest.NewRequest("GET", "/api/v1/ws/server", nil)
	r.RemoteAddr = net.JoinHostPort(peer, "54321")
	r.Header.Set("Connection", "Upgrade")
	r.Header.Set("Upgrade", "websocket")
	r.Header.Set("Sec-WebSocket-Version", "13")
	r.Header.Set("Sec-WebSocket-Key", "dGhlIHNhbXBsZSBub25jZQ==")
	for k, v := range h {
		r.Header.Set(k, v)
	}
	client, server := net.Pipe()
	status := make(chan int, 1)
	go func() {
		defer client.Close()
		_ = client.SetReadDeadline(time.Now().Add(5 * time.Second))
		res, err := http.ReadResponse(bufio.NewReader(client), r)
		if err != nil {
			status <- 0
			return
		}
		status <- res.StatusCode
	}()
	w := &allowWSWriter{httptest.NewRecorder(), server}
	f.handler.ServeHTTP(w, r)
	server.Close()
	require.Equal(t, 101, <-status, "WS peer=%s, recorder %d", peer, w.Code)
}

func TestWebAllowlistRoutesAndProxy(t *testing.T) {
	prev := singleton.ServerShared
	singleton.ServerShared = new(singleton.ServerClass)
	defer func() { singleton.ServerShared = prev }()
	var logs bytes.Buffer
	f := newAllowFixture(t, true, &logs)
	paths := map[string]int{"/": 200, "/dashboard/": 200, allowSetting: 200, allowSetting + "/": 301}
	checkAllowed := func(peer string, h map[string]string) {
		f.checkWebSocket(t, peer, h)
		for path, status := range paths {
			w := f.call("GET", path, "", peer, "", "", h)
			require.Equal(t, status, w.Code, "%s %s %s", peer, path, w.Body.String())
		}
	}
	initial := allowState(t, f.adminCall("GET", allowPath, ""))
	require.False(t, initial.Enabled)
	require.False(t, initial.CurrentIPMatched)
	require.True(t, initial.CurrentIPAllowed)
	require.Empty(t, initial.Entries)
	checkAllowed("198.51.100.7", nil)
	state := allowState(t, f.adminCall("PUT", allowPath, allowBody(true, d33IPs...)))
	require.Len(t, state.Entries, 11)
	require.True(t, state.CurrentIPMatched)
	require.False(t, state.ViaTrustedProxy)
	for _, ip := range d33IPs {
		checkAllowed(ip, nil)
		h := map[string]string{model.DefaultTrustedProxySecretHeader: allowSecret, "X-Real-IP": ip}
		checkAllowed(allowProxy, h)
		for _, proxied := range []bool{false, true} {
			r := httptest.NewRequest("GET", "/", nil)
			r.RemoteAddr = net.JoinHostPort(ip, "1")
			if proxied {
				r.RemoteAddr = allowProxy + ":1"
				for k, v := range h {
					r.Header.Set(k, v)
				}
			}
			got, ok, via := waf.ResolveRequestIP(r)
			require.True(t, ok)
			require.Equal(t, ip, got)
			require.Equal(t, proxied, via)
		}
	}
	via := allowState(t, f.call("GET", allowPath, "", allowProxy, f.admin, "", map[string]string{model.DefaultTrustedProxySecretHeader: allowSecret, "X-Real-IP": allowIP}))
	require.True(t, via.ViaTrustedProxy)
	mapped := allowState(t, f.call("GET", allowPath, "", "::ffff:"+allowIP, f.admin, "", nil))
	require.Equal(t, allowIP, mapped.CurrentIP)
	require.False(t, mapped.ViaTrustedProxy)
	for _, cookie := range []string{"", f.member, f.admin} {
		w := f.call("GET", allowSetting, "", allowIP, cookie, "", nil)
		require.Contains(t, w.Body.String(), `"success":true`)
		for _, word := range append([]string{"private-note", "web_allowlist", allowSecret}, d33IPs...) {
			require.NotContains(t, w.Body.String(), word)
		}
	}
	for _, path := range []string{"/debug/pprof/", "/swagger/index.html"} {
		require.Equal(t, 200, f.call("GET", path, "", allowIP, "", "", nil).Code)
	}
	require.Equal(t, 307, f.call("POST", "/api/v1/login/", "", allowIP, "", "", nil).Code)
	queries := f.queries.Load()
	original := compareHashAndPassword
	defer func() { compareHashAndPassword = original }()
	compareHashAndPassword = func([]byte, []byte) error { t.Fatal("bcrypt reached"); return nil }
	logs.Reset()
	checkPlain(t, f.call("GET", "/api/v1/ws/server", "", "198.51.100.7", "", "", map[string]string{
		"Connection": "Upgrade", "Upgrade": "websocket", "Sec-WebSocket-Version": "13", "Sec-WebSocket-Key": "dGhlIHNhbXBsZSBub25jZQ==",
	}), 403, "403 Forbidden\n")
	for _, path := range []string{"/Dashboard/Login", "//dashboard//login", "/api//v1/setting", "/Api/v1/Setting", "/api/v1/%73etting", "/DEBUG/pprof/", "/debug//pprof/", "/swagger//index.html"} {
		checkPlain(t, f.call("GET", path, "", "198.51.100.7", "", "", nil), 403, "403 Forbidden\n")
	}
	for _, ip := range []string{"2402:1f00:8000:800::6ce", "2402:1f00:8000:800::1", "::ffff:198.51.100.9", "198.51.100.7", allowProxy} {
		for _, path := range []string{"/", "/server/123", "/assets/index.js", "/dashboard", "/dashboard/login", allowSetting, allowSetting + "/", allowPath, "/api/v1/login", "/api/v1/ws/server", "/api/v1/ws/terminal/1", "/agentcompat/io-stream-state", "/mcp", "/mcp/download/fixture", "/debug/pprof/", "/debug/pprof", "/swagger/index.html", "/no-route"} {
			method := "GET"
			if path == "/api/v1/login" || path == "/mcp" {
				method = "POST"
			}
			for _, secret := range []string{"", "wrong", allowSecret} {
				if ip == allowProxy && secret == allowSecret {
					continue
				}
				h := map[string]string{"X-Real-IP": allowIP, "X-Forwarded-For": allowIP, "CF-Connecting-IP": allowIP}
				if secret != "" {
					h[model.DefaultTrustedProxySecretHeader] = secret
				}
				checkPlain(t, f.call(method, path, `{"username":"fake","password":"fake"}`, ip, "", "", h), 403, "403 Forbidden\n")
			}
		}
	}
	require.Contains(t, logs.String(), "198.51.100.7")
	require.NotContains(t, logs.String(), allowIP)
	require.Equal(t, queries, f.queries.Load(), "denials must never query SQLite")
	if f.sqlite {
		var n int64
		require.NoError(t, singleton.DB.Model(&model.WAF{}).Count(&n).Error)
		require.Zero(t, n)
	}
	newState := allowState(t, f.adminCall("PUT", allowPath, allowBody(true, allowIP, "10.20.30.99/24", "2402:1f00:8000:800::1/48")))
	require.Equal(t, "10.20.30.0/24", newState.Entries[1].CIDR)
	require.Equal(t, "2402:1f00:8000::/48", newState.Entries[2].CIDR)
	for _, ip := range []string{"10.20.30.1", "2402:1f00:8000:1::1"} {
		checkAllowed(ip, nil)
	}
	for _, ip := range []string{"10.20.31.1", "2402:1f00:8001::1"} {
		checkPlain(t, f.call("GET", "/", "", ip, "", "", nil), 403, "403 Forbidden\n")
	}
	disabled := allowState(t, f.adminCall("PUT", allowPath, allowBody(false, allowIP)))
	require.True(t, disabled.CurrentIPMatched)
	require.False(t, disabled.Enabled)
	checkAllowed("198.51.100.7", nil)
}

func TestWebAllowlistLocalProbe(t *testing.T) {
	f := newAllowFixture(t, false, io.Discard)
	allowState(t, f.adminCall("PUT", allowPath, allowBody(true, allowIP)))
	before := f.queries.Load()
	for _, ip := range []string{"127.0.0.1", "::1", "::ffff:127.0.0.1", allowProxy, "::ffff:" + allowProxy} {
		checkPlain(t, f.call("GET", "/healthz", "", ip, "", "", nil), 200, "ok\n")
		checkPlain(t, f.call("HEAD", "/healthz", "", ip, "", "", nil), 200, "")
		for _, path := range []string{"/healthz/", "/", allowSetting} {
			checkPlain(t, f.call("GET", path, "", ip, "", "", nil), 403, "403 Forbidden\n")
		}
		checkPlain(t, f.call("POST", "/healthz", "", ip, "", "", nil), 403, "403 Forbidden\n")
		for _, key := range []string{"", "bad", allowSecret} {
			h := map[string]string{model.DefaultTrustedProxySecretHeader: key, "X-Real-IP": "198.51.100.7"}
			checkPlain(t, f.call("GET", "/healthz", "", ip, "", "", h), 403, "403 Forbidden\n")
		}
	}
	checkPlain(t, f.call("GET", "/healthz", "", "198.51.100.7", "", "", nil), 403, "403 Forbidden\n")
	checkPlain(t, f.call("HEAD", "/healthz", "", "198.51.100.7", "", "", nil), 403, "")
	singleton.Conf.TrustedProxySecret = ""
	for _, h := range []map[string]string{{"X-Real-IP": ""}, {"X-Real-IP": "198.51.100.7"}, {model.DefaultTrustedProxySecretHeader: ""}} {
		checkPlain(t, f.call("GET", "/healthz", "", allowProxy, "", "", h), 403, "403 Forbidden\n")
	}
	checkPlain(t, f.call("GET", "/healthz", "", allowProxy, "", "", nil), 200, "ok\n")
	require.Equal(t, before, f.queries.Load())
	checkPlain(t, f.call("GET", "/healthz", "", allowIP, "", "", nil), 200, "ok\n")
	require.Greater(t, f.queries.Load(), before)
	require.Equal(t, 400, f.call("GET", "/healthz", "", "not-an-address", "", "", nil).Code)
}

func TestWebAllowlistConcurrentSettings(t *testing.T) {
	f := newAllowFixture(t, false, io.Discard)
	allowState(t, f.adminCall("PUT", allowPath, allowBody(true, allowIP)))
	var wg sync.WaitGroup
	for _, op := range []struct{ method, path, body string }{
		{"GET", allowPath, ""}, {"GET", allowSetting, ""},
		{"PUT", allowPath, allowBody(true, allowIP, "10.0.0.0/8")},
		{"PATCH", allowSetting, `{"site_name":"concurrent","ignored_ip_notification":"42,77","user_template":"user-dist","language":"en-US","web_real_ip_header":"X-Real-IP"}`},
	} {
		wg.Go(func() {
			for range 16 {
				w := f.adminCall(op.method, op.path, op.body)
				if w.Code != 200 || !strings.Contains(w.Body.String(), `"success":true`) {
					t.Errorf("%s %s: %d %s", op.method, op.path, w.Code, w.Body.String())
					return
				}
				if got := f.call("GET", "/", "", "198.51.100.5", "", "", nil); got.Code != 403 {
					t.Errorf("unexpected admission %d", got.Code)
				}
			}
		})
	}
	wg.Wait()
	restored := new(model.Config)
	require.NoError(t, restored.Read(f.path, nil))
	require.Equal(t, "concurrent", restored.SiteName)
	require.Equal(t, "42,77", restored.IgnoredIPNotification)
	require.True(t, singleton.Conf.IgnoredIPNotificationServerIDs[77])
	require.Equal(t, "synthetic-jwt", restored.JWTSecretKey)
	require.Equal(t, "synthetic-agent", restored.AgentSecretKey)
	require.Equal(t, allowSecret, restored.TrustedProxySecret)
	require.Len(t, restored.WebAllowlist.Entries, 2)
	require.Equal(t, restored.WebAllowlist, singleton.Conf.WebAllowlistSnapshot().Config())
}

func TestWebAllowlistBrowserGuards(t *testing.T) {
	var logs bytes.Buffer
	f := newAllowFixture(t, false, &logs)
	allowState(t, f.adminCall("PUT", allowPath, allowBody(true, allowIP, "203.0.113.1")))
	original, err := os.ReadFile(f.path)
	require.NoError(t, err)
	snapshot := singleton.Conf.WebAllowlistSnapshot()
	for _, method := range []string{"GET", "PUT"} {
		for _, tt := range []struct {
			name, cookie, query, csrf string
			headers                   map[string]string
			code                      int
		}{
			{"guest", "", "", f.csrf, nil, 200},
			{"member", f.member, "", f.csrf, nil, 403},
			{"PAT", "", "", "", map[string]string{"Authorization": "Bearer " + allowPAT}, 403},
			{"PAT with cookie", f.admin, "", f.csrf, map[string]string{"Authorization": "Bearer " + allowPAT}, 403},
			{"JWT bearer", "", "", f.csrf, map[string]string{"Authorization": "Bearer " + f.admin}, 403},
			{"JWT query", "", "?token=" + f.admin, f.csrf, nil, 403},
			{"empty query", f.admin, "?token=", f.csrf, nil, 403},
			{"empty Authorization", f.admin, "", f.csrf, map[string]string{"Authorization": ""}, 403},
		} {
			w := f.call(method, allowPath+tt.query, allowBody(false), allowIP, tt.cookie, tt.csrf, tt.headers)
			require.Equal(t, tt.code, w.Code, tt.name)
			require.Equal(t, "no-store", w.Result().Header.Get("Cache-Control"))
			require.NotContains(t, w.Body.String(), "private-note")
			require.NotContains(t, w.Body.String(), "203.0.113.1")
			if tt.code == 200 {
				require.Contains(t, w.Body.String(), "ApiErrorUnauthorized")
			}
			if tt.name == "member" {
				require.Contains(t, w.Body.String(), "administrator role required")
			}
			if tt.name == "PAT" {
				require.Contains(t, w.Body.String(), "not accessible by api token")
			}
		}
	}
	for _, tt := range []struct{ cookie, header string }{{"", ""}, {f.csrf, ""}, {f.csrf, "different"}, {"unsigned", "unsigned"}} {
		w := f.call("PUT", allowPath, allowBody(false), allowIP, f.admin, tt.cookie, map[string]string{csrfHeaderName: tt.header})
		require.Equal(t, 403, w.Code)
		require.Contains(t, w.Body.String(), "missing or invalid CSRF token")
		require.NotContains(t, w.Body.String(), "private-note")
	}
	require.NotContains(t, logs.String(), f.admin)
	get := f.call("GET", allowPath, "", allowIP, f.admin, "", nil)
	require.True(t, allowState(t, get).Enabled)
	require.Contains(t, get.Header().Get("Set-Cookie"), csrfCookieName+"=")
	require.Same(t, snapshot, singleton.Conf.WebAllowlistSnapshot())
	after, err := os.ReadFile(f.path)
	require.NoError(t, err)
	require.Equal(t, original, after)
}

func TestWebAllowlistValidationAndRollback(t *testing.T) {
	f := newAllowFixture(t, false, io.Discard)
	allowState(t, f.adminCall("PUT", allowPath, allowBody(true, allowIP)))
	original, err := os.ReadFile(f.path)
	require.NoError(t, err)
	snapshot := singleton.Conf.WebAllowlistSnapshot()
	reject := func(body, code string) {
		t.Helper()
		w := f.adminCall("PUT", allowPath, body)
		require.Equal(t, 200, w.Code)
		ok, msg := decodeCommonResponseError(t, w.Body.Bytes())
		require.False(t, ok)
		require.Equal(t, "ApiErrorWebAllowlist"+code, msg)
		require.Same(t, snapshot, singleton.Conf.WebAllowlistSnapshot())
		require.Equal(t, snapshot.Config(), singleton.Conf.WebAllowlist)
	}
	valid := allowBody(false)
	for _, raw := range []string{"", "{}", "null",
		`{"enabled":false,"entries":[{"cidr":"192.0.2.3","note":null}]}`,
		`{"enabled":false,"entries":[{"cidr":null}]}`, `{"enabled":true}`, `{"entries":[]}`, `{"enabled":null,"entries":[]}`, `{"enabled":false,"entries":null}`, `{"enabled":false,"entries":[null]}`, `{"enabled":false,"entries":["1.2.3.4"]}`, `{"enabled":false,"entries":[],"other":1}`, `{"enabled":false,"entries":[{"cidr":"1.2.3.4","unknown":1}]}`, valid + "{}", valid + "x", valid + strings.Repeat(" ", maxWebAllowlistBodyBytes+1-len(valid))} {
		reject(raw, "BadRequest")
	}
	reject(allowBody(true), "Empty")
	reject(allowBody(true, "192.0.2.7"), "CurrentIPNotIncluded")
	reject(allowBody(false, make([]string, 501)...), "TooManyEntries")
	for _, pair := range [][2]string{{"1.2.3.4", "1.2.3.4/32"}, {"1.2.3.4", "::ffff:1.2.3.4"}, {"10.2.3.4/16", "10.2.0.0/16"}} {
		reject(allowBody(false, allowIP, pair[0], pair[1]), "DuplicateEntry:2:1")
	}
	for ip, reason := range map[string]string{" ": "empty", "0.0.0.0/0": "zero_prefix", "::/0": "zero_prefix", "::ffff:1.2.3.4/64": "mapped_prefix", "::": "unspecified", "0.0.0.0": "unspecified", "1.2.3.4:80": "malformed", "[::1]": "malformed", "1.2.3.4/33": "malformed"} {
		reject(allowBody(false, allowIP, ip), "InvalidEntry:1:"+reason)
	}
	for _, note := range []string{"a\nb", "\t", "\r", "\n", "a\x00b", "\x7f", strings.Repeat("中", 121)} {
		raw, _ := json.Marshal(model.WebAllowlistConfig{Enabled: true, Entries: []model.WebAllowlistEntry{{CIDR: allowIP, Note: note}}})
		reason := "note_control_char"
		if strings.HasPrefix(note, "中") {
			reason = "note_too_long"
		}
		reject(string(raw), "InvalidEntry:0:"+reason)
	}
	after, err := os.ReadFile(f.path)
	require.NoError(t, err)
	require.Equal(t, original, after)
	// Fail rename deterministically without relying on chmod semantics under root.
	require.NoError(t, os.Rename(f.path, f.path+".saved"))
	require.NoError(t, os.Mkdir(f.path, 0700))
	reject(valid, "SaveFailed")
	files, err := filepath.Glob(filepath.Join(filepath.Dir(f.path), ".config.yaml.tmp-*"))
	require.NoError(t, err)
	require.Empty(t, files)
	oldGuests, oldDash := singleton.Conf.ConfigForGuests, singleton.Conf.ConfigDashboard
	w := f.adminCall("PATCH", allowSetting, `{"site_name":"must-rollback","language":"zh-CN","user_template":"user-dist","enable_mcp":true,"ignored_ip_notification":"2"}`)
	ok, _ := decodeCommonResponseError(t, w.Body.Bytes())
	require.False(t, ok)
	require.Equal(t, oldGuests, singleton.Conf.ConfigForGuests)
	require.Equal(t, oldDash, singleton.Conf.ConfigDashboard)
	require.False(t, singleton.Conf.MCPEnabled())
	require.Empty(t, singleton.Conf.IgnoredIPNotificationServerIDs)
	require.NoError(t, os.Remove(f.path))
	require.NoError(t, os.Rename(f.path+".saved", f.path))
	state := allowState(t, f.adminCall("PUT", allowPath, valid+strings.Repeat(" ", maxWebAllowlistBodyBytes-len(valid))))
	require.False(t, state.Enabled)
	require.Empty(t, state.Entries)
}

// Pause a real HTTP handler after admission but before its first body read.
type pausedAllowlistBody struct {
	io.Reader
	entered, resume chan struct{}
	once            sync.Once
}

func (b *pausedAllowlistBody) Read(p []byte) (int, error) {
	b.once.Do(func() { close(b.entered); <-b.resume })
	return b.Reader.Read(p)
}

func TestWebAllowlistProxySettingsAndStaleSource(t *testing.T) {
	f := newAllowFixture(t, false, io.Discard)
	headers := map[string]string{model.DefaultTrustedProxySecretHeader: allowSecret, "X-Real-IP": allowIP}
	call := func(method, path, body string) *httptest.ResponseRecorder {
		return f.call(method, path, body, allowProxy, f.admin, f.csrf, headers)
	}
	patch := func(extra string) *httptest.ResponseRecorder {
		return call("PATCH", allowSetting, `{"user_template":"user-dist","language":"en-US"`+extra+"}")
	}
	policy := allowBody(true, allowIP)
	allowState(t, call("PUT", allowPath, policy))
	for _, tc := range []struct {
		extra string
		ok    bool
	}{
		{"", true}, {`,"web_real_ip_header":"X-Real-IP"`, true},
		{`,"web_real_ip_header":""`, false}, {`,"web_real_ip_header":"X-Forwarded-For"`, false},
		{`,"web_real_ip_header":"NZ::Use-Peer-IP"`, false},
	} {
		original, err := os.ReadFile(f.path)
		require.NoError(t, err)
		w := patch(tc.extra)
		require.Equal(t, 200, w.Code)
		ok, msg := decodeCommonResponseError(t, w.Body.Bytes())
		require.Equal(t, tc.ok, ok, msg)
		if !tc.ok {
			require.Equal(t, errWebIPHeaderProtected.Error(), msg)
			after, err := os.ReadFile(f.path)
			require.NoError(t, err)
			require.Equal(t, original, after)
		}
		got := allowState(t, call("GET", allowPath, ""))
		require.True(t, got.ViaTrustedProxy)
		require.Equal(t, allowIP, got.CurrentIP)
		_, version := singleton.Conf.WebRealIPSource()
		require.Zero(t, version)
	}
	allowState(t, call("PUT", allowPath, allowBody(false)))
	b := &pausedAllowlistBody{Reader: strings.NewReader(policy), entered: make(chan struct{}), resume: make(chan struct{})}
	release := sync.OnceFunc(func() { close(b.resume) })
	defer release()
	req := httptest.NewRequest("PUT", allowPath, b)
	req.RemoteAddr = allowProxy + ":8080"
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	req.Header.Set(csrfHeaderName, f.csrf)
	req.AddCookie(&http.Cookie{Name: csrfCookieName, Value: f.csrf})
	req.AddCookie(&http.Cookie{Name: "nz-jwt", Value: f.admin})
	done := make(chan *httptest.ResponseRecorder, 1)
	go func() { w := httptest.NewRecorder(); f.handler.ServeHTTP(w, req); done <- w }()
	select {
	case <-b.entered:
	case <-time.After(5 * time.Second):
		t.Fatal("PUT did not reach the body decoder")
	}
	// Change away and back. Comparing only the header name would miss this.
	require.Contains(t, patch(`,"web_real_ip_header":""`).Body.String(), `"success":true`)
	require.Contains(t, f.adminCall("PATCH", allowSetting, `{"user_template":"user-dist","language":"en-US","web_real_ip_header":"X-Real-IP"}`).Body.String(), `"success":true`)
	_, version := singleton.Conf.WebRealIPSource()
	require.Equal(t, uint64(2), version)
	before, err := os.ReadFile(f.path)
	require.NoError(t, err)
	release()
	select {
	case w := <-done:
		require.Equal(t, 200, w.Code)
		ok, msg := decodeCommonResponseError(t, w.Body.Bytes())
		require.False(t, ok)
		require.Equal(t, "ApiErrorWebAllowlistCurrentIPUnavailable", msg)
	case <-time.After(5 * time.Second):
		t.Fatal("stale PUT blocked")
	}
	after, err := os.ReadFile(f.path)
	require.NoError(t, err)
	require.Equal(t, before, after)
	require.False(t, allowState(t, call("GET", allowPath, "")).Enabled)
	require.True(t, allowState(t, call("PUT", allowPath, policy)).Enabled)
}

func TestWebAllowlistGETUsesAdmissionSnapshot(t *testing.T) {
	f := newAllowFixture(t, false, io.Discard)
	prev := allowState(t, f.adminCall("PUT", allowPath, allowBody(true, allowIP)))
	r := gin.New()
	r.Use(waf.RealIp, waf.WebAllowlist)
	r.GET(allowPath, func(c *gin.Context) {
		// Commit a second policy between the middleware and GET handler.
		next := allowState(t, f.adminCall("PUT", allowPath, allowBody(false, "192.0.2.5")))
		require.False(t, next.Enabled)
	}, commonHandler(getWebAllowlist))
	req := httptest.NewRequest("GET", allowPath, nil)
	req.RemoteAddr = allowIP + ":8080"
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)
	var got model.CommonResponse[WebAllowlistState]
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &got))
	require.Equal(t, prev, got.Data)
	require.False(t, allowState(t, f.adminCall("GET", allowPath, "")).Enabled)
}

func TestWebAllowlistMCPCommitBarrier(t *testing.T) {
	for _, prev := range []bool{true, false} {
		for _, fail := range []bool{true, false} {
			cfg := new(model.Config)
			cfg.SetMCPEnabled(prev)
			entered, resume, done := make(chan struct{}), make(chan struct{}), make(chan error, 1)
			cleaned := atomic.Bool{}
			go func() {
				done <- applyEnableMCPTransition(prev, !prev, cfg.SetMCPEnabled, func() error {
					close(entered)
					<-resume
					if fail {
						return os.ErrPermission
					}
					return nil
				}, func() { cleaned.Store(true) })
			}()
			<-entered
			during, earlyCleanup := cfg.MCPEnabled(), cleaned.Load()
			close(resume)
			err := <-done
			require.Equal(t, prev, during)
			require.False(t, earlyCleanup)
			require.Equal(t, fail, err != nil)
			require.Equal(t, prev && !fail, cleaned.Load())
			if fail {
				require.Equal(t, prev, cfg.MCPEnabled())
			} else {
				require.Equal(t, !prev, cfg.MCPEnabled())
			}
		}
	}
}

type allowLogBarrier struct {
	entered, resume chan struct{}
	once            sync.Once
}

func (b *allowLogBarrier) Write(p []byte) (int, error) {
	if bytes.Contains(p, []byte("agent_real_ip_header set to")) {
		b.once.Do(func() { close(b.entered); <-b.resume })
	}
	return len(p), nil
}

func TestWebAllowlistConcurrentSettingsReaders(t *testing.T) {
	for _, fail := range []bool{false, true} {
		t.Run(fmt.Sprintf("fail=%v", fail), func(t *testing.T) {
			f := newAllowFixture(t, false, io.Discard)
			require.NoError(t, singleton.Conf.SetTrustedProxies(nil))
			prevDDNS := singleton.DDNSShared
			owner, all, admin := model.OwnerServerIDsLookup, model.AllServerIDsLookup, model.OwnerIsAdminLookup
			defer func() {
				singleton.DDNSShared = prevDDNS
				model.OwnerServerIDsLookup, model.AllServerIDsLookup, model.OwnerIsAdminLookup = owner, all, admin
			}()
			singleton.DDNSShared = singleton.NewEmptyDDNSClassForTest()
			servers := singleton.NewEmptyServerClassForTest()
			singleton.DDNSShared.InsertForTest(&model.DDNSProfile{Common: model.Common{ID: 9}, Provider: model.ProviderDummy})
			node := &model.Server{Common: model.Common{ID: 7}, EnableDDNS: true, DDNSProfiles: []uint64{9}}
			model.InitServer(node)
			servers.InsertForTest(node)
			if fail {
				require.NoError(t, os.Rename(f.path, f.path+".saved"))
				require.NoError(t, os.Mkdir(f.path, 0700))
			}
			// The existing warning occurs after the staged host/DNS/notification writes,
			// before persistence. Use it as a deterministic barrier without production hooks.
			gate := &allowLogBarrier{entered: make(chan struct{}), resume: make(chan struct{})}
			original := log.Writer()
			log.SetOutput(gate)
			defer log.SetOutput(original)
			release := sync.OnceFunc(func() { close(gate.resume) })
			defer release()
			patchDone := make(chan *httptest.ResponseRecorder, 1)
			go func() {
				patchDone <- f.adminCall("PATCH", allowSetting, `{"user_template":"user-dist","language":"en-US","agent_real_ip_header":"X-Real-IP","install_host":"install.test","dashboard_host":"panel.test","reserved_hosts":"admin.test","dns_servers":"192.0.2.1:53","enable_ip_change_notification":true,"enable_plain_ip_in_notification":true,"ip_change_notification_group_id":83,"cover":1,"ignored_ip_notification":"99","enable_mcp":true}`)
			}()
			select {
			case <-gate.entered:
			case <-time.After(5 * time.Second):
				t.Fatal("PATCH did not reach staged settings")
			}
			ctx, _ := gin.CreateTestContext(httptest.NewRecorder())
			ctx.Request = httptest.NewRequest("GET", "http://untrusted.test/", nil)
			var reserved, notify, plain, ignored bool
			var group uint64
			var dns, redirect, formatted string
			var geoErr error
			actions := []func(){
				func() { reserved = singleton.IsReservedDashboardHost("admin.test") },
				func() { redirect = getRedirectURL(ctx) },
				func() {
					dns = singleton.Conf.DashboardSettings().DNSServers
				},
				func() {
					_, _, _, geoErr = servers.AcceptGeoIPReport(7, model.GeoIP{IP: model.IP{IPv4Addr: "192.0.2.8"}})
				},
				func() {
					notify, group, plain = singleton.Conf.IPNotification(7)
					ignored, _, _ = singleton.Conf.IPNotification(99)
				},
				func() {
					formatted = singleton.IPDesensitize("192.0.2.8", singleton.Conf.DashboardSettings().EnablePlainIPInNotification)
				},
			}
			ready, finished := make(chan struct{}, len(actions)), make(chan struct{}, len(actions))
			for _, fn := range actions {
				go func() { ready <- struct{}{}; fn(); finished <- struct{}{} }()
			}
			for range actions {
				<-ready
			}
			select {
			case <-finished:
				finished <- struct{}{}
				t.Error("staged settings became visible")
			case <-time.After(20 * time.Millisecond):
			}
			release()
			var w *httptest.ResponseRecorder
			select {
			case w = <-patchDone:
			case <-time.After(5 * time.Second):
				t.Fatal("stalled settings write")
			}
			for range actions {
				select {
				case <-finished:
				case <-time.After(5 * time.Second):
					t.Fatal("reader stalled behind settings lock")
				}
			}
			ok, msg := decodeCommonResponseError(t, w.Body.Bytes())
			require.Equal(t, !fail, ok, msg)
			require.NoError(t, geoErr)
			require.Equal(t, !fail, reserved)
			require.Equal(t, !fail, notify)
			require.Equal(t, !fail, plain)
			require.False(t, ignored)
			require.Equal(t, !fail, singleton.Conf.MCPEnabled())
			if fail {
				require.Zero(t, group)
				require.Empty(t, dns)
				require.Equal(t, "http://untrusted.test/api/v1/oauth2/callback", redirect)
				require.NotEqual(t, "192.0.2.8", formatted)
			} else {
				require.Equal(t, uint64(83), group)
				require.Equal(t, "192.0.2.1:53", dns)
				require.Equal(t, "http://panel.test/api/v1/oauth2/callback", redirect)
				require.Equal(t, "192.0.2.8", formatted)
			}
		})
	}
}

// Use synthetic values only. Compare typed configuration, not a re-marshaled
// copy of the input (which could hide integer rounding during initial Read).
func TestWebAllowlistProductionRoundTrip(t *testing.T) {
	f := newAllowFixture(t, false, io.Discard)
	const original = `agent_secret_key: synthetic-agent
jwt_secret_key: synthetic-jwt
jwt_secret_key_last_rotated_version: v2.3.8-laoxie.9
jwt_ip_binding: exact
jwt_timeout: 12
listen_host: 0.0.0.0
listen_port: 8008
location: Asia/Shanghai
language: en_US
site_name: example
user_template: user-dist
admin_template: admin-dist
web_real_ip_header: X-Real-IP
agent_real_ip_header: NZ::Use-Peer-IP
trusted_proxies:
- 172.24.0.1/32
- "2001:db8::1/128"
trusted_proxy_secret: synthetic-proxy
trusted_proxy_secret_header: X-Trusted-Fixture
waf:
  ipv6_prefix: 64
  grpc_strict_block: true
  web: {fail_threshold: 4, block_exponent: 2, min_block_seconds: 6, max_block_seconds: 3600, reset_after_seconds: 86400}
  grpc: {fail_threshold: 8, max_block_seconds: 7200}
tsdb:
  data_path: data/tsdb
  retention_days: 30
  min_free_disk_space_gb: 1.5
  max_memory_mb: 128
  write_buffer_size: 512
  write_buffer_flush_interval: 4
https:
  insecure_tls: true
  listen_port: 8443
  tls_cert_path: cert.pem
  tls_key_path: key.pem
memory: {go_mem_limit_mb: 512}
oauth2:
  fixture:
    client_id: fake-id
    client_secret: fake-value
    endpoint: {auth_url: "https://test.invalid/auth", token_url: "https://test.invalid/token"}
    scopes: [profile]
    user_info_url: "https://test.invalid/user"
    user_id_path: id
ip_change_notification_group_id: 9007199254740993
web_allowlist:
  enabled: true
  entries:
  - 159.195.93.106
  - cidr: "2001:db8::5"
    note: synthetic
`
	require.NoError(t, os.WriteFile(f.path, []byte(original), 0600))
	before := new(model.Config)
	require.NoError(t, before.Read(f.path, singleton.FrontendTemplates))
	require.Equal(t, uint64(9007199254740993), before.IPChangeNotificationGroupID)
	singleton.Conf = &singleton.ConfigClass{Config: before}
	expected, err := json.Marshal(before)
	require.NoError(t, err)
	call := func(method, path, body string) *httptest.ResponseRecorder {
		return f.call(method, path, body, allowProxy, f.admin, f.csrf, map[string]string{"X-Trusted-Fixture": allowSecret, "X-Real-IP": allowIP})
	}
	updated := allowState(t, call("PUT", allowPath, allowBody(true, allowIP, "2001:db8::6")))
	require.True(t, updated.ViaTrustedProxy)
	w := call("PATCH", allowSetting, `{"site_name":"changed","language":"en-US","agent_real_ip_header":"NZ::Use-Peer-IP","cover":1,"user_template":"user-dist","enable_mcp":true,"ip_change_notification_group_id":9007199254740993}`)
	require.Contains(t, w.Body.String(), `"success":true`)
	restored := new(model.Config)
	require.NoError(t, restored.Read(f.path, singleton.FrontendTemplates))
	require.Equal(t, "synthetic-jwt", restored.JWTSecretKey)
	require.Equal(t, "changed", restored.SiteName)
	require.Equal(t, uint64(9007199254740993), restored.IPChangeNotificationGroupID)
	require.True(t, restored.MCPEnabled())
	require.Equal(t, updated.Entries, restored.WebAllowlist.Entries)
	require.True(t, restored.WebAllowlist.Enabled)
	require.Equal(t, "fake-value", restored.Oauth2["fixture"].ClientSecret)
	// Exclude just the three intentional edits from the full comparison.
	var baseline, after map[string]json.RawMessage
	require.NoError(t, json.Unmarshal(expected, &baseline))
	actual, err := json.Marshal(restored)
	require.NoError(t, err)
	require.NoError(t, json.Unmarshal(actual, &after))
	for _, key := range []string{"site_name", "enable_mcp", "web_allowlist"} {
		delete(baseline, key)
		delete(after, key)
	}
	require.Equal(t, baseline, after)
}
