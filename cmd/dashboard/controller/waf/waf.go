package waf

import (
	_ "embed"
	"net/http"
	"strings"

	"github.com/gin-gonic/gin"

	"github.com/nezhahq/nezha/model"
	"github.com/nezhahq/nezha/pkg/utils"
	"github.com/nezhahq/nezha/service/singleton"
)

//go:embed waf.html
var errorPageTemplate string

// ClientIP resolves the address WAF accounting and session binding key on:
// the TCP peer, or web_real_ip_header when the peer is a trusted proxy that
// (if trusted_proxy_secret is set) also presented the proxy secret.
func ClientIP(r *http.Request) (string, bool) {
	ip, ok, _ := ResolveRequestIP(r)
	return ip, ok
}

const (
	viaTrustedProxyKey  = "via_trusted_proxy"
	webSourceVersionKey = "web_real_ip_version"
)

func WebRealIPVersion(c *gin.Context) uint64 { return c.GetUint64(webSourceVersionKey) }

func ViaTrustedProxy(c *gin.Context) bool { return c.GetBool(viaTrustedProxyKey) }

// ResolveRequestIP returns the address, validity and authenticated proxy origin.
func ResolveRequestIP(r *http.Request) (string, bool, bool) {
	header, _ := singleton.Conf.WebRealIPSource()
	return resolveWithHeader(r, header)
}

func resolveWithHeader(r *http.Request, header string) (string, bool, bool) {
	if header == model.ConfigUsePeerIP {
		header = ""
	}
	if header != "" && !singleton.Conf.ProxyAuthenticated(r.Header.Values(singleton.Conf.ProxySecretHeaderName())) {
		header = ""
	}
	var vals []string
	if header != "" {
		vals = r.Header.Values(header)
	}
	peer, _ := utils.ParseRemoteAddr(r.RemoteAddr)
	ip, ok, via := utils.ResolveClientIPWithSource(peer, header, vals, singleton.Conf.TrustedProxyPrefixes())
	if !ok {
		return "", false, false
	}
	return ip.String(), true, via
}

// RealIp always populates CtxKeyRealIPStr so the WAF can never be skipped.
func RealIp(c *gin.Context) {
	header, version := singleton.Conf.WebRealIPSource()
	ip, ok, via := resolveWithHeader(c.Request, header)
	c.Set(webSourceVersionKey, version)
	if !ok {
		c.AbortWithStatusJSON(http.StatusBadRequest, model.CommonResponse[any]{Success: false, Error: "cannot determine client ip"})
		return
	}
	c.Set(model.CtxKeyRealIPStr, ip)
	c.Set(viaTrustedProxyKey, via)
	c.Next()
}

// Waf runs before every handler, so a banned address never reaches bcrypt
// in the login handler.
func Waf(c *gin.Context) {
	if err := model.CheckIP(singleton.DB, c.GetString(model.CtxKeyRealIPStr), model.WAFScopeWeb); err != nil {
		ShowBlockPage(c, err)
		return
	}
	c.Next()
}

func ShowBlockPage(c *gin.Context, err error) {
	var errMsg string
	if err != nil {
		errMsg = err.Error()
	} else {
		errMsg = "you were blocked by nezha WAF"
	}
	c.Writer.WriteHeader(http.StatusForbidden)
	c.Header("Content-Type", "text/html; charset=utf-8")
	c.Writer.WriteString(strings.Replace(errorPageTemplate, "{error}", errMsg, 1))
	c.Abort()
}
