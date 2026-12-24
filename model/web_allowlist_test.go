package model

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"

	"github.com/stretchr/testify/require"
	"sigs.k8s.io/yaml"
)

func TestWebAllowlistCanonicalAndImmutable(t *testing.T) {
	var zero *CompiledWebAllowlist
	require.True(t, zero.Allows(""))
	require.False(t, zero.Matches("1.2.3.4"))
	cfg := WebAllowlistConfig{Enabled: true, Entries: []WebAllowlistEntry{
		{" 10.20.30.99/24 ", "  网段  "}, {"2402:1f00:8000:800::1/48", ""}, {"::ffff:159.195.93.106/128", ""}, {"fe80::1%eth0", ""}, {"::ffff:192.0.2.19/120", ""}, {"2001:db8::A/128", strings.Repeat("字", 120)},
	}}
	w, err := compileWebAllowlist(cfg)
	require.NoError(t, err)
	cfg.Entries[0].CIDR = "outside"
	copy := w.Config()
	copy.Entries[0].CIDR = "outside"
	expected := []WebAllowlistEntry{
		{"10.20.30.0/24", "网段"}, {"2402:1f00:8000::/48", ""}, {"159.195.93.106", ""}, {"fe80::1", ""}, {"192.0.2.0/24", ""}, {"2001:db8::a", strings.Repeat("字", 120)},
	}
	require.Equal(t, expected, w.Config().Entries)
	again, err := compileWebAllowlist(w.Config())
	require.NoError(t, err)
	require.Equal(t, w, again)
	for _, ip := range []string{"::ffff:159.195.93.106", "10.20.30.1", "2402:1f00:8000:900::2", "fe80::1%lan", "192.0.2.255", "2001:db8::a"} {
		require.True(t, w.Allows(ip), ip)
	}
	for _, ip := range []string{"", "bad", "::", "0.0.0.0", "10.20.31.1", "2402:1f00:8001::1", "2001:db8::b", "159.195.93.107"} {
		require.False(t, w.Allows(ip), ip)
	}
	require.Zero(t, testing.AllocsPerRun(100, func() {
		if !w.Allows("2001:db8::a") {
			panic("not matched")
		}
	}))
	var entry WebAllowlistEntry
	require.NoError(t, json.Unmarshal([]byte(`{"cidr":"203.0.113.1","note":"note"}`), &entry))
	require.Equal(t, "note", entry.Note)
	require.Error(t, json.Unmarshal([]byte(`"203.0.113.1"`), &entry))
}

func TestWebAllowlistRejectsInvalidConfigBeforeWrites(t *testing.T) {
	for _, input := range []string{"enabled: true", "enabled: true\n  entries: []", "entries: [1.2.3.4, 1.2.3.4/32]", "entries: [10.0.0.1/24, 10.0.0.0/24]", "entries: [0.0.0.0/0]", "entries: ['::/64']", "entries: [not-an-ip]", "entries: ['::ffff:1.2.3.4/96']", "entries: ['[::1]']", "entries: ['fe80::1%lan/64']"} {
		p := filepath.Join(t.TempDir(), "config.yaml")
		raw := []byte("web_allowlist:\n  " + input + "\n")
		require.NoError(t, os.WriteFile(p, raw, 0600))
		require.Error(t, new(Config).Read(p, nil), input)
		got, err := os.ReadFile(p)
		require.NoError(t, err)
		require.Equal(t, raw, got)
	}
	cfg := WebAllowlistConfig{Enabled: true}
	for i := range MaxWebAllowlistEntries {
		cfg.Entries = append(cfg.Entries, WebAllowlistEntry{CIDR: fmt.Sprintf("192.0.%d.%d", i/256, i%256)})
	}
	_, err := compileWebAllowlist(cfg)
	require.NoError(t, err)
	for _, ip := range []string{"invalid", "", "::", "::ffff:0.0.0.0", "ff02::1", "255.255.255.255"} {
		_, err := new(Config).UpdateWebAllowlist(cfg, ip, 0)
		require.EqualError(t, err, "ApiErrorWebAllowlistCurrentIPUnavailable")
	}
}

func TestWebAllowlistSecretsAndAtomicity(t *testing.T) {
	for _, env := range []bool{false, true} {
		t.Run(fmt.Sprint("env=", env), func(t *testing.T) {
			t.Setenv(JWTSecretEnvKey, "")
			t.Setenv("NZ_AGENTSECRETKEY", "agent-test")
			if env {
				t.Setenv(JWTSecretEnvKey, "env-only-test")
			}
			path := filepath.Join(t.TempDir(), "config.yaml")
			raw := "jwt_secret_key: file-only-test\nagent_secret_key: agent-test\ntrusted_proxy_secret: proxy-test\nenable_mcp: true\nweb_allowlist:\n  enabled: true\n  entries:\n  - 192.0.2.1\n  - cidr: 10.2.3.4/16\n    note: 保留\n"
			require.NoError(t, os.WriteFile(path, []byte(raw), 0644))
			c := new(Config)
			require.NoError(t, c.Read(path, nil))
			require.True(t, c.MCPEnabled())
			w := c.WebAllowlistSnapshot()
			require.True(t, w.Allows("192.0.2.1"))
			require.Equal(t, WebAllowlistEntry{"10.2.0.0/16", "保留"}, w.Config().Entries[1])
			require.NoError(t, c.Save())
			next, err := c.UpdateWebAllowlist(w.Config(), "10.2.5.1", 0)
			require.NoError(t, err)
			data, err := os.ReadFile(path)
			require.NoError(t, err)
			var decoded map[string]any
			require.NoError(t, yaml.Unmarshal(data, &decoded))
			require.Equal(t, "agent-test", decoded["agent_secret_key"])
			require.Equal(t, "proxy-test", decoded["trusted_proxy_secret"])
			require.NotContains(t, string(data), "env-only-test")
			if env {
				require.NotContains(t, decoded, "jwt_secret_key")
			} else {
				require.Equal(t, "file-only-test", decoded["jwt_secret_key"])
			}
			info, err := os.Stat(path)
			require.NoError(t, err)
			if runtime.GOOS != "windows" {
				require.Equal(t, os.FileMode(0600), info.Mode().Perm())
			}
			reloaded := new(Config)
			require.NoError(t, reloaded.Read(path, nil))
			require.Equal(t, next.Config(), reloaded.WebAllowlistSnapshot().Config())
			require.Equal(t, c.JWTSecretKey, reloaded.JWTSecretKey)
			c.filePath = filepath.Join(filepath.Dir(path), "conflict")
			require.NoError(t, os.Mkdir(c.filePath, 0700)) // force rename over a directory, even as root
			_, err = c.UpdateWebAllowlist(WebAllowlistConfig{}, "", 0)
			require.EqualError(t, err, "ApiErrorWebAllowlistSaveFailed")
			require.Same(t, next, c.WebAllowlistSnapshot())
			require.Equal(t, next.Config(), c.WebAllowlist)
			files, err := filepath.Glob(filepath.Join(filepath.Dir(c.filePath), ".config.yaml.tmp-*"))
			require.NoError(t, err)
			require.Empty(t, files)
			unchanged, err := os.ReadFile(path)
			require.NoError(t, err)
			require.Equal(t, data, unchanged)
		})
	}
}

func TestWebAllowlistConcurrentConfigSave(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.yaml")
	c := new(Config)
	require.NoError(t, c.Read(path, nil))
	var wg sync.WaitGroup
	for range 4 {
		wg.Go(func() {
			for i := range 12 {
				if err := c.Save(); err != nil {
					t.Error(err)
				}
				if err := c.patchYAMLField("site_name", c.SiteName); err != nil {
					t.Error(err)
				}
				cfg := WebAllowlistConfig{Enabled: true, Entries: []WebAllowlistEntry{{"192.0.2.1", fmt.Sprint(i)}}}
				if _, err := c.UpdateWebAllowlist(cfg, "192.0.2.1", 0); err != nil {
					t.Error(err)
				}
				if !c.WebAllowlistSnapshot().Allows("192.0.2.1") {
					t.Error("partial snapshot")
				}
			}
		})
	}
	wg.Wait()
	restored := new(Config)
	require.NoError(t, restored.Read(path, nil))
	require.Equal(t, c.WebAllowlistSnapshot().Config(), restored.WebAllowlistSnapshot().Config())
}
