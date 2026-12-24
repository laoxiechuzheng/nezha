package waf

import (
	"net/http"

	"github.com/gin-gonic/gin"

	"github.com/nezhahq/nezha/model"
	"github.com/nezhahq/nezha/pkg/utils"
	"github.com/nezhahq/nezha/service/singleton"
)

func plainResponse(c *gin.Context, code int, body string) {
	c.Header("Cache-Control", "private, no-store")
	c.Header("Content-Type", "text/plain; charset=utf-8")
	c.Header("X-Content-Type-Options", "nosniff")
	c.AbortWithStatus(code)
	if c.Request.Method != http.MethodHead {
		_, _ = c.Writer.WriteString(body)
	}
}

func HealthzHandler(c *gin.Context) { plainResponse(c, http.StatusOK, "ok\n") }

// LocalHealthz exempts only a direct host probe, never a proxied visitor.
// Header presence matters even for an empty or incorrect proxy secret.
func LocalHealthz(c *gin.Context) {
	r := c.Request
	if r.URL.Path != "/healthz" || (r.Method != http.MethodGet && r.Method != http.MethodHead) {
		return
	}
	conf := singleton.Conf
	peer, ok := utils.ParseRemoteAddr(r.RemoteAddr)
	if !ok || (!peer.IsLoopback() && !utils.IsTrustedPeer(peer, conf.TrustedProxyPrefixes())) || len(r.Header.Values(conf.ProxySecretHeaderName())) > 0 {
		return
	}
	if conf.TrustedProxySecret == "" {
		h, _ := conf.RealIPHeaders()
		if h != "" && h != model.ConfigUsePeerIP && len(r.Header.Values(h)) != 0 {
			return
		}
	}
	HealthzHandler(c)
}

const admittedWebAllowlistKey = "admitted_web_allowlist"

func AdmittedWebAllowlist(c *gin.Context) *model.CompiledWebAllowlist {
	value, _ := c.Get(admittedWebAllowlistKey)
	snapshot, _ := value.(*model.CompiledWebAllowlist)
	return snapshot
}

func WebAllowlist(c *gin.Context) {
	snapshot := singleton.Conf.WebAllowlistSnapshot()
	c.Set(admittedWebAllowlistKey, snapshot)
	if !snapshot.Allows(c.GetString(model.CtxKeyRealIPStr)) {
		plainResponse(c, http.StatusForbidden, "403 Forbidden\n")
	}
}
