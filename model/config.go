package model

import (
	"encoding/json"
	"fmt"
	"log"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/go-viper/mapstructure/v2"
	kmaps "github.com/knadh/koanf/maps"
	"github.com/knadh/koanf/providers/env"
	"github.com/knadh/koanf/providers/file"
	"github.com/knadh/koanf/v2"
	"sigs.k8s.io/yaml"

	"github.com/nezhahq/nezha/pkg/utils"
)

// JWTSecretEnvKey is the canonical environment variable that injects the JWT
// signing key. When set, the dashboard never writes the key to disk and the
// version-driven rotation in RotateJWTSecretKeyIfNeeded is skipped so that
// rotation is fully controlled by the operator / KMS.
const JWTSecretEnvKey = "NZ_JWTSECRETKEY" // #nosec G101 -- environment variable name, not a hardcoded secret value.

const (
	ConfigUsePeerIP                     = "NZ::Use-Peer-IP"
	JWTSecretKeyRotationBaselineVersion = "v2.0.13"
)

// DefaultTrustedProxySecretHeader carries trusted_proxy_secret from the
// reverse proxy when trusted_proxy_secret_header is not set.
const DefaultTrustedProxySecretHeader = "X-Nezha-Proxy-Auth"

// jwt_ip_binding values.
const (
	JWTIPBindingPrefix = "prefix" // default: IPv4 /24, IPv6 /64
	JWTIPBindingExact  = "exact"
	JWTIPBindingOff    = "off"
)

// minAgentSecretKeyLen is the length of a generated agent_secret_key; shorter
// operator supplied keys are accepted but warned about, because a banned
// address may still authenticate with a valid agent secret (see
// WAFConfig.GRPCStrictBlock) and the key alone has to resist guessing.
const minAgentSecretKeyLen = 32

const (
	ConfigCoverAll = iota + 1
	ConfigCoverIgnoreAll
)

type ConfigForGuests struct {
	Language            string `koanf:"language" json:"language"` // 系统语言，默认 zh_CN
	SiteName            string `koanf:"site_name" json:"site_name"`
	CustomCode          string `koanf:"custom_code" json:"custom_code,omitempty"`
	CustomCodeDashboard string `koanf:"custom_code_dashboard" json:"custom_code_dashboard,omitempty"`
}

type ConfigDashboard struct {
	InstallHost string `koanf:"install_host" json:"install_host,omitempty"`
	// AgentTLS controls the transport emitted by Agent installation commands.
	// false intentionally supports trusted private networks and does not provide
	// Dashboard peer authentication; Internet-facing control planes must use
	// verified TLS. Changing this compatibility default belongs in the installer
	// migration path, not in the gRPC task authorization model.
	AgentTLS bool `koanf:"tls" json:"tls,omitempty"`

	// DashboardHost 是 dashboard 对外访问的主机名，专用于 OAuth2 回调地址。
	// 它与 InstallHost（agent 连接用主机名）解耦：两者可以是不同域名。
	// 为空时，OAuth2 回调放行请求 Host（信任请求头），不做强制重写。
	DashboardHost string `koanf:"dashboard_host" json:"dashboard_host,omitempty"`

	WebRealIPHeader   string `koanf:"web_real_ip_header" json:"web_real_ip_header,omitempty"`     // 前端真实IP
	AgentRealIPHeader string `koanf:"agent_real_ip_header" json:"agent_real_ip_header,omitempty"` // Agent真实IP
	UserTemplate      string `koanf:"user_template" json:"user_template,omitempty"`
	AdminTemplate     string `koanf:"admin_template" json:"admin_template,omitempty"`

	EnablePlainIPInNotification bool `koanf:"enable_plain_ip_in_notification" json:"enable_plain_ip_in_notification,omitempty"` // 通知信息IP不打码

	EnableMCP bool `koanf:"enable_mcp" json:"enable_mcp,omitempty"` // 是否启用 MCP 入口（默认关闭；启用前请审视 PAT scope/whitelist）

	// GHSA-x6fg-52vr-hj4w：反代部署下 dashboard 的对外域名进程自身看不到，
	// InstallHost/ListenHost 无法覆盖。运维在此用逗号分隔声明这些对外 host，
	// 成员便无法注册与之冲突的 NAT 域名抢占路由。
	ReservedHosts string `koanf:"reserved_hosts" json:"reserved_hosts,omitempty"`

	// IP变更提醒
	EnableIPChangeNotification  bool   `koanf:"enable_ip_change_notification" json:"enable_ip_change_notification,omitempty"`
	IPChangeNotificationGroupID uint64 `koanf:"ip_change_notification_group_id" json:"ip_change_notification_group_id"`
	Cover                       uint8  `koanf:"cover" json:"cover"`                                               // 覆盖范围（0:提醒未被 IgnoredIPNotification 包含的所有服务器; 1:仅提醒被 IgnoredIPNotification 包含的服务器;）
	IgnoredIPNotification       string `koanf:"ignored_ip_notification" json:"ignored_ip_notification,omitempty"` // 特定服务器IP（多个服务器用逗号分隔）

	DNSServers string `koanf:"dns_servers" json:"dns_servers,omitempty"`
}

type Config struct {
	ConfigForGuests
	ConfigDashboard

	AvgPingCount int `koanf:"avg_ping_count" json:"avg_ping_count,omitempty"`

	Debug          bool   `koanf:"debug" json:"debug,omitempty"`           // debug模式开关
	Location       string `koanf:"location" json:"location,omitempty"`     // 时区，默认为 Asia/Shanghai
	ForceAuth      bool   `koanf:"force_auth" json:"force_auth,omitempty"` // 强制要求认证
	AgentSecretKey string `koanf:"agent_secret_key" json:"agent_secret_key,omitempty"`
	JWTTimeout     int    `koanf:"jwt_timeout" json:"jwt_timeout,omitempty"` // JWT token过期时间（小时）

	JWTSecretKey                   string `koanf:"jwt_secret_key" json:"-" yaml:"-"`
	JWTSecretKeyLastRotatedVersion string `koanf:"jwt_secret_key_last_rotated_version" json:"jwt_secret_key_last_rotated_version,omitempty"`
	ListenPort                     uint16 `koanf:"listen_port" json:"listen_port,omitempty"`
	ListenHost                     string `koanf:"listen_host" json:"listen_host,omitempty"`

	// TrustedProxies lists the peers (CIDR or bare IP) allowed to supply
	// web_real_ip_header / agent_real_ip_header. Requests from any other
	// peer are keyed on the TCP peer address and the header is ignored.
	// Empty = loopback only (127.0.0.0/8, ::1/128). A reverse proxy on the
	// docker host reaches the container from the bridge gateway (for example
	// 172.24.0.1/32), which must be listed here explicitly.
	TrustedProxies []string `koanf:"trusted_proxies" json:"trusted_proxies,omitempty"`
	// TrustedProxySecret, when set, must also be presented by the trusted
	// proxy in TrustedProxySecretHeader before the real-IP header is honoured.
	// It closes the docker-proxy / hairpin path where an Internet client
	// reaches the published port but appears to come from the bridge gateway.
	// Never returned by the settings API (it lives outside ConfigDashboard).
	TrustedProxySecret string `koanf:"trusted_proxy_secret" json:"trusted_proxy_secret,omitempty"`
	// TrustedProxySecretHeader names the header carrying TrustedProxySecret
	// (default X-Nezha-Proxy-Auth). gRPC metadata uses the same name.
	TrustedProxySecretHeader string `koanf:"trusted_proxy_secret_header" json:"trusted_proxy_secret_header,omitempty"`
	// JWTIPBinding: how strictly a web session is tied to the client IP it
	// was issued to: prefix (default; IPv4 /24, IPv6 /64), exact or off.
	// Read it through SessionIPBinding().
	JWTIPBinding string `koanf:"jwt_ip_binding" json:"jwt_ip_binding,omitempty"`
	// WAF tunes brute-force bans; see model.WAFConfig.
	WAF WAFConfig `koanf:"waf" json:"waf"`

	// WebAllowlist covers Web routes only. Never embed it in public settings.
	WebAllowlist           WebAllowlistConfig                   `koanf:"web_allowlist" json:"web_allowlist"`
	webAllowlist           atomic.Pointer[CompiledWebAllowlist] `koanf:"-" json:"-" yaml:"-"`
	webRealIPHeaderVersion uint64                               `koanf:"-" json:"-" yaml:"-"`
	realIPHeaders          atomic.Pointer[realIPHeaders]        `koanf:"-" json:"-" yaml:"-"`
	mu                     sync.RWMutex                         `koanf:"-" json:"-" yaml:"-"`
	trustedProxies         []netip.Prefix                       `koanf:"-" json:"-" yaml:"-"`

	jwtSecretFromEnv  bool `koanf:"-" json:"-" yaml:"-"`
	jwtSecretFromYAML bool `koanf:"-" json:"-" yaml:"-"`

	// mcpEnabled：EnableMCP 的并发安全镜像，kill switch 跨 goroutine 读写走
	// MCPEnabled()/SetMCPEnabled()。放外层 Config 而非 ConfigDashboard，避免
	// SettingResponse 按值拷贝 ConfigDashboard 触发 copylocks。
	mcpEnabled atomic.Bool `koanf:"-" json:"-" yaml:"-"`

	// oauth2 配置
	Oauth2 map[string]*Oauth2Config `koanf:"oauth2" json:"oauth2,omitempty"`

	// HTTPS 配置
	HTTPS HTTPSConf `koanf:"https" json:"https"`

	// TSDB 配置
	TSDB TSDBConf `koanf:"tsdb" json:"tsdb"`

	// 内存配置
	Memory MemoryConf `koanf:"memory" json:"memory"`

	k        *koanf.Koanf `json:"-"`
	filePath string       `json:"-"`
}

type HTTPSConf struct {
	InsecureTLS bool   `koanf:"insecure_tls" json:"insecure_tls,omitempty"`
	ListenPort  uint16 `koanf:"listen_port" json:"listen_port,omitempty"`
	TLSCertPath string `koanf:"tls_cert_path" json:"tls_cert_path,omitempty"`
	TLSKeyPath  string `koanf:"tls_key_path" json:"tls_key_path,omitempty"`
}

// TSDBConf TSDB 配置
type TSDBConf struct {
	DataPath                 string  `koanf:"data_path" json:"data_path,omitempty"`
	RetentionDays            uint16  `koanf:"retention_days" json:"retention_days,omitempty"`
	MinFreeDiskSpaceGB       float64 `koanf:"min_free_disk_space_gb" json:"min_free_disk_space_gb,omitempty"`
	MaxMemoryMB              int64   `koanf:"max_memory_mb" json:"max_memory_mb,omitempty"`
	WriteBufferSize          int     `koanf:"write_buffer_size" json:"write_buffer_size,omitempty"`
	WriteBufferFlushInterval int     `koanf:"write_buffer_flush_interval" json:"write_buffer_flush_interval,omitempty"`
}

// MemoryConf 内存配置
type MemoryConf struct {
	// GoMemLimitMB Go 运行时内存限制(MB)，0 表示不限制
	GoMemLimitMB int64 `koanf:"go_mem_limit_mb" json:"go_mem_limit_mb,omitempty"`
}

// Preserve integer IDs through koanf's untyped map and startup YAML
// patches. The default JSON float64 conversion rounds IDs above 2^53.
type configYAML struct{ utils.KubeYAML }

func keepConfigNumbers(dec *json.Decoder) *json.Decoder {
	dec.UseNumber()
	return dec
}

func (configYAML) Unmarshal(data []byte) (map[string]any, error) {
	var raw map[string]any
	err := yaml.Unmarshal(data, &raw, keepConfigNumbers)
	return raw, err
}

// Read 读取配置文件并应用
func (c *Config) Read(path string, frontendTemplates []FrontendTemplate) error {
	c.k = koanf.New(".")
	c.filePath = path

	err := c.k.Load(env.Provider("NZ_", ".", func(s string) string {
		return strings.ReplaceAll(strings.ToLower(strings.TrimPrefix(s, "NZ_")), "_", ".")
	}), nil)
	if err != nil {
		return err
	}

	if _, err := os.Stat(path); err == nil {
		err = c.k.Load(file.Provider(path), new(configYAML), koanf.WithMergeFunc(mergeDedup))
		if err != nil {
			return err
		}
	} else if !os.IsNotExist(err) {
		return err
	}

	// The legacy merge loads YAML last. Preserve an explicit operator
	// override for this switch even when both sources provide a value.
	if raw, ok := os.LookupEnv("NZ_WEBALLOWLIST_ENABLED"); ok {
		enabled, err := strconv.ParseBool(raw)
		if err != nil {
			return fmt.Errorf("NZ_WEBALLOWLIST_ENABLED: expected a boolean")
		}
		if err := c.k.Set("weballowlist.enabled", enabled); err != nil {
			return err
		}
	}
	err = c.k.UnmarshalWithConf("", c, koanfConf(c))
	if err != nil {
		return err
	}

	// Reject an invalid policy before generating secrets or changing the file.
	compiled, err := compileWebAllowlist(c.WebAllowlist)
	if err != nil {
		return fmt.Errorf("web_allowlist: %w", err)
	}
	c.WebAllowlist = compiled.Config()
	c.webAllowlist.Store(compiled)
	c.publishRealIPHeaders()
	c.mcpEnabled.Store(c.EnableMCP)

	if c.ListenPort == 0 {
		c.ListenPort = 8008
	}
	if c.Language == "" {
		c.Language = "en_US"
	}
	if c.Location == "" {
		c.Location = "Asia/Shanghai"
	}
	var userTemplateValid, adminTemplateValid bool
	for _, v := range frontendTemplates {
		if !userTemplateValid && v.Path == c.UserTemplate && !v.IsAdmin {
			userTemplateValid = true
		}
		if !adminTemplateValid && v.Path == c.AdminTemplate && v.IsAdmin {
			adminTemplateValid = true
		}
		if userTemplateValid && adminTemplateValid {
			break
		}
	}
	if c.UserTemplate == "" || !userTemplateValid {
		c.UserTemplate = "user-dist"
	}
	if c.AdminTemplate == "" || !adminTemplateValid {
		c.AdminTemplate = "admin-dist"
	}
	if c.AvgPingCount == 0 {
		c.AvgPingCount = 2
	}
	if c.Cover == 0 {
		c.Cover = 1
	}
	if envSecret := os.Getenv(JWTSecretEnvKey); envSecret != "" {
		c.JWTSecretKey = envSecret
		c.jwtSecretFromEnv = true
	} else if c.JWTSecretKey != "" {
		c.jwtSecretFromYAML = true
		log.Printf("NEZHA>> jwt_secret_key loaded from config.yaml; recommend injecting via env %s to keep it off disk", JWTSecretEnvKey)
	}

	if c.JWTSecretKey == "" {
		generated, err := utils.GenerateRandomString(1024)
		if err != nil {
			return err
		}
		c.JWTSecretKey = generated
		c.jwtSecretFromYAML = true
		log.Printf("NEZHA>> generated new jwt_secret_key; wrote to config.yaml. For production, inject via env %s and remove the field from config.yaml.", JWTSecretEnvKey)
		if err := c.patchYAMLField("jwt_secret_key", generated); err != nil {
			return err
		}
	}

	// Add JWTTimeout default check
	if c.JWTTimeout == 0 {
		c.JWTTimeout = 1
	}

	if c.AgentSecretKey == "" {
		c.AgentSecretKey, err = utils.GenerateRandomString(32)
		if err != nil {
			return err
		}
		if err = c.Save(); err != nil {
			return err
		}
	}

	if err := c.SetTrustedProxies(c.TrustedProxies); err != nil {
		return err
	}
	switch c.JWTIPBinding {
	case "", JWTIPBindingPrefix, JWTIPBindingExact, JWTIPBindingOff:
	default:
		return fmt.Errorf("jwt_ip_binding: %q is not one of prefix, exact, off", c.JWTIPBinding)
	}
	if c.WAF.IPv6Prefix < 0 || c.WAF.IPv6Prefix > 128 {
		return fmt.Errorf("waf.ipv6_prefix: %d is outside 0..128 (0 = default 64)", c.WAF.IPv6Prefix)
	}
	SetWAFConfig(c.WAF)
	if c.WebRealIPHeader != "" || c.AgentRealIPHeader != "" {
		log.Printf("NEZHA>> real IP headers (web=%q agent=%q) are honoured only from trusted_proxies %v; other peers are keyed on their TCP address",
			c.WebRealIPHeader, c.AgentRealIPHeader, c.TrustedProxyPrefixes())
	}
	// nginx and most proxies strip surrounding whitespace from header values,
	// and ProxySecretMatches trims the presented value, so a stray space
	// copied into config.yaml would otherwise make the secret never match.
	c.TrustedProxySecret = strings.TrimSpace(c.TrustedProxySecret)
	for _, w := range c.StartupWarnings() {
		log.Printf("NEZHA>> WARNING: %s", w)
	}

	return nil
}

// StartupWarnings lists risky but accepted settings. It never includes
// secret values.
func (c *Config) StartupWarnings() []string {
	var out []string
	if usesRealIPHeader(c.WebRealIPHeader) && c.TrustedProxySecret == "" {
		out = append(out, fmt.Sprintf("web_real_ip_header %q is set but trusted_proxy_secret is empty: any connection whose peer is in trusted_proxies %v may set the header. "+
			"When the dashboard runs in docker with a published port, Internet clients hairpinned through docker-proxy/NAT and other containers on the host also arrive from the bridge gateway, "+
			"so they can forge their address to dodge or redirect WAF bans. Set trusted_proxy_secret and have the reverse proxy send it in %s.",
			c.WebRealIPHeader, c.TrustedProxyPrefixes(), c.ProxySecretHeaderName()))
	}
	if usesRealIPHeader(c.AgentRealIPHeader) && c.TrustedProxySecret == "" {
		out = append(out, fmt.Sprintf("agent_real_ip_header %q is set but trusted_proxy_secret is empty; gRPC peers in trusted_proxies may forge their address", c.AgentRealIPHeader))
	}
	if n := len(c.TrustedProxySecret); n > 0 && n < minAgentSecretKeyLen {
		out = append(out, fmt.Sprintf("trusted_proxy_secret is only %d characters; use at least %d random characters", n, minAgentSecretKeyLen))
	}
	if n := len(c.AgentSecretKey); n > 0 && n < minAgentSecretKeyLen {
		out = append(out, fmt.Sprintf("agent_secret_key is only %d characters; use at least %d random characters", n, minAgentSecretKeyLen))
	}
	return out
}

// RealIPHeaderWarning returns a warning when a real-IP header is switched on
// while trusted_proxies is empty (loopback only), which almost always means
// the header will be ignored behind a dockerised or remote proxy. Empty when
// there is nothing to warn about.
func (c *Config) RealIPHeaderWarning(name, prev, next string) string {
	if next == prev || !usesRealIPHeader(next) || len(c.TrustedProxies) > 0 {
		return ""
	}
	return fmt.Sprintf("%s set to %q but trusted_proxies is empty: the header is only honoured from loopback (127.0.0.0/8, ::1). "+
		"Add the proxy address (for example the docker bridge gateway) to trusted_proxies in config.yaml and set trusted_proxy_secret.", name, next)
}

func usesRealIPHeader(h string) bool {
	return h != "" && h != ConfigUsePeerIP
}

// ProxySecretHeaderName is trusted_proxy_secret_header or its default.
func (c *Config) ProxySecretHeaderName() string {
	if h := strings.TrimSpace(c.TrustedProxySecretHeader); h != "" {
		return h
	}
	return DefaultTrustedProxySecretHeader
}

// ProxyAuthenticated reports whether a trusted proxy presented
// trusted_proxy_secret (values are the secret header's values). With no
// secret configured every trusted proxy is accepted (trusted_proxies alone).
func (c *Config) ProxyAuthenticated(values []string) bool {
	if c.TrustedProxySecret == "" {
		return true
	}
	return utils.ProxySecretMatches(c.TrustedProxySecret, values)
}

// SessionIPBinding returns jwt_ip_binding with its default applied.
func (c *Config) SessionIPBinding() string {
	if c.JWTIPBinding == "" {
		return JWTIPBindingPrefix
	}
	return c.JWTIPBinding
}

// SetTrustedProxies validates and installs trusted_proxies.
func (c *Config) SetTrustedProxies(entries []string) error {
	parsed, err := utils.ParseTrustedProxies(entries)
	if err != nil {
		return fmt.Errorf("trusted_proxies: %w", err)
	}
	c.TrustedProxies = entries
	c.trustedProxies = parsed
	return nil
}

// TrustedProxyPrefixes returns the parsed trusted_proxies, or the loopback
// default when none are configured.
func (c *Config) TrustedProxyPrefixes() []netip.Prefix {
	if len(c.trustedProxies) == 0 {
		return utils.DefaultTrustedProxies
	}
	return c.trustedProxies
}

// MCPEnabled 并发安全地读取 MCP kill switch 状态。
func (c *Config) MCPEnabled() bool {
	return c.mcpEnabled.Load()
}

// SetMCPEnabled 并发安全地更新 MCP kill switch 状态。只写 atomic 镜像，不直接
// 写 EnableMCP 明文字段——后者会与 listConfig 的 *singleton.Conf 整体拷贝读发生
// 数据竞争。持久化由 save() 在 marshal 前从 atomic 同步明文字段完成。
func (c *Config) SetMCPEnabled(v bool) {
	c.mcpEnabled.Store(v)
}

// Save 保存配置文件
func (c *Config) Save() error {
	return c.save()
}

func (c *Config) RotateJWTSecretKeyIfNeeded(currentVersion string) (bool, error) {
	if c.jwtSecretFromEnv {
		return false, nil
	}

	currentVersion = strings.TrimSpace(currentVersion)
	if compareVersion(currentVersion, JWTSecretKeyRotationBaselineVersion) < 0 {
		return false, nil
	}

	initialMarker := c.JWTSecretKeyLastRotatedVersion
	shouldRotate := c.JWTSecretKeyLastRotatedVersion == "" || compareVersion(c.JWTSecretKeyLastRotatedVersion, JWTSecretKeyRotationBaselineVersion) < 0
	if shouldRotate {
		secret, err := utils.GenerateRandomString(1024)
		if err != nil {
			return false, err
		}
		c.JWTSecretKey = secret
	}

	c.JWTSecretKeyLastRotatedVersion = currentVersion

	if !shouldRotate && c.JWTSecretKeyLastRotatedVersion == initialMarker {
		return false, nil
	}
	if shouldRotate {
		if err := c.patchYAMLField("jwt_secret_key", c.JWTSecretKey); err != nil {
			return false, err
		}
	}
	if err := c.patchYAMLField("jwt_secret_key_last_rotated_version", c.JWTSecretKeyLastRotatedVersion); err != nil {
		return false, err
	}
	return shouldRotate, nil
}

func (c *Config) patchYAMLField(key string, value any) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	raw := map[string]any{}
	if data, err := os.ReadFile(c.filePath); err == nil {
		if err := yaml.Unmarshal(data, &raw, keepConfigNumbers); err != nil {
			return err
		}
		if raw == nil {
			raw = map[string]any{}
		}
	} else if !os.IsNotExist(err) {
		return err
	}
	raw[key] = value
	out, err := yaml.Marshal(raw)
	if err != nil {
		return err
	}
	return writeAtomic(c.filePath, out)
}

// Neither the Web nor the gRPC request path should wait on a settings
// fsync. Publish both names together after a successful settings write.
type realIPHeaders struct {
	web, agent string
	version    uint64
}

func (c *Config) publishRealIPHeaders() {
	c.realIPHeaders.Store(&realIPHeaders{c.WebRealIPHeader, c.AgentRealIPHeader, c.webRealIPHeaderVersion})
}

func (c *Config) RealIPHeaders() (web, agent string) {
	h := c.headerSnapshot()
	return h.web, h.agent
}

// WebRealIPSource binds the header name and its generation to one load.
func (c *Config) WebRealIPSource() (string, uint64) {
	h := c.headerSnapshot()
	return h.web, h.version
}

func (c *Config) headerSnapshot() realIPHeaders {
	if h := c.realIPHeaders.Load(); h != nil {
		return *h
	}
	// In-memory configurations constructed without Read.
	c.mu.RLock()
	defer c.mu.RUnlock()
	return realIPHeaders{c.WebRealIPHeader, c.AgentRealIPHeader, c.webRealIPHeaderVersion}
}

func (c *Config) RLock()   { c.mu.RLock() }
func (c *Config) RUnlock() { c.mu.RUnlock() }

// WithWriteLock serializes settings and derived singleton state with every
// config write. The supplied save function must only run inside fn.
func (c *Config) WithWriteLock(fn func(save func() error) error) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	previousHeader := c.WebRealIPHeader
	if err := fn(c.saveCandidateLocked); err != nil {
		return err
	}
	if previousHeader != c.WebRealIPHeader {
		c.webRealIPHeaderVersion++
	}
	c.publishRealIPHeaders()
	return nil
}

func (c *Config) save() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.saveLocked()
}

func (c *Config) saveLocked() error {
	c.EnableMCP = c.mcpEnabled.Load()
	return c.saveCandidateLocked()
}

// A settings transaction has already staged its prospective EnableMCP.
// Never read the live atomic switch over it or publish it before Rename.
func (c *Config) saveCandidateLocked() error {
	// Only the on-disk representation can include this field. Use a typed
	// wrapper to avoid rounding uint64 IDs via a map[string]any YAML roundtrip.
	var secret string
	if !c.jwtSecretFromEnv && c.JWTSecretKey != "" {
		hasKey := c.jwtSecretFromYAML
		if !hasKey {
			data, err := os.ReadFile(c.filePath)
			if err != nil && !os.IsNotExist(err) {
				return err
			}
			var raw map[string]any
			if err := yaml.Unmarshal(data, &raw, keepConfigNumbers); err != nil {
				return err
			}
			_, hasKey = raw["jwt_secret_key"]
		}
		if hasKey {
			secret = c.JWTSecretKey
		}
	}
	data, err := yaml.Marshal(struct {
		*Config
		Secret string `json:"jwt_secret_key,omitempty"`
	}{c, secret})
	if err != nil {
		return err
	}
	return writeAtomic(c.filePath, data)
}

func writeAtomic(path string, data []byte) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0750); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".config.yaml.tmp-*")
	if err != nil {
		return err
	}
	name := tmp.Name()
	if err = tmp.Chmod(0600); err == nil {
		if _, err = tmp.Write(data); err == nil {
			err = tmp.Sync()
		}
	}
	// Windows cannot replace the target while our temporary handle is open.
	if closeErr := tmp.Close(); err == nil {
		err = closeErr
	}
	if err == nil {
		err = os.Rename(name, path)
	}
	if err != nil {
		_ = os.Remove(name)
	}
	return err
}

func compareVersion(left, right string) int {
	leftParts, leftOK := parseVersion(left)
	rightParts, rightOK := parseVersion(right)
	if !leftOK || !rightOK {
		return -1
	}
	for i := range leftParts {
		if leftParts[i] < rightParts[i] {
			return -1
		}
		if leftParts[i] > rightParts[i] {
			return 1
		}
	}
	return 0
}

func parseVersion(version string) ([3]int, bool) {
	version = strings.TrimPrefix(strings.TrimSpace(version), "v")
	parts := strings.Split(version, ".")
	if len(parts) != 3 {
		return [3]int{}, false
	}
	var parsed [3]int
	for i, part := range parts {
		value, err := strconv.Atoi(part)
		if err != nil {
			return [3]int{}, false
		}
		parsed[i] = value
	}
	return parsed, true
}

func koanfConf(c any) koanf.UnmarshalConf {
	return koanf.UnmarshalConf{
		DecoderConfig: &mapstructure.DecoderConfig{
			DecodeHook: mapstructure.ComposeDecodeHookFunc(
				mapstructure.StringToTimeDurationHookFunc(),
				utils.TextUnmarshalerHookFunc(),
				func(from, to reflect.Type, data any) (any, error) {
					if from == reflect.TypeFor[string]() && to == reflect.TypeFor[WebAllowlistEntry]() {
						return WebAllowlistEntry{CIDR: data.(string)}, nil
					}
					return data, nil
				}),
			Metadata:         nil,
			Result:           c,
			WeaklyTypedInput: true,
			MatchName: func(mapKey, fieldName string) bool {
				return strings.EqualFold(mapKey, fieldName) ||
					strings.EqualFold(mapKey, strings.ReplaceAll(fieldName, "_", ""))
			},
			Squash: true,
		},
	}
}

func mergeDedup(src, dst map[string]any) error {
	for key := range src {
		if strings.IndexByte(key, '_') == -1 {
			continue
		}

		oldKey := strings.ReplaceAll(key, "_", "")
		if _, ok := dst[oldKey]; ok {
			src[oldKey] = src[key]
			delete(src, key)
		}
	}

	kmaps.Merge(src, dst)
	return nil
}
