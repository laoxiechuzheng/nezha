package model

import (
	"errors"
	"fmt"
	"log"
	"net/netip"
	"slices"
	"strings"
	"unicode/utf8"
)

const (
	MaxWebAllowlistEntries   = 500
	MaxWebAllowlistNoteRunes = 120
)

type WebAllowlistConfig struct {
	Enabled bool                `koanf:"enabled" json:"enabled"`
	Entries []WebAllowlistEntry `koanf:"entries" json:"entries,omitempty"`
}

type WebAllowlistEntry struct {
	CIDR string `koanf:"cidr" json:"cidr"`
	Note string `koanf:"note" json:"note,omitempty"`
}

// CompiledWebAllowlist is immutable after publication. Keep the actual
// prefixes independent of WAF's broader IPv6 rate-limit buckets.
type CompiledWebAllowlist struct {
	enabled  bool
	entries  []WebAllowlistEntry
	prefixes []netip.Prefix
}

func (w *CompiledWebAllowlist) Config() WebAllowlistConfig {
	if w == nil {
		return WebAllowlistConfig{}
	}
	return WebAllowlistConfig{Enabled: w.enabled, Entries: slices.Clone(w.entries)}
}

func (w *CompiledWebAllowlist) Allows(ip string) bool {
	return w == nil || !w.enabled || w.Matches(ip)
}

func (w *CompiledWebAllowlist) Matches(ip string) bool {
	addr, err := netip.ParseAddr(ip)
	return err == nil && w.contains(addr.WithZone("").Unmap())
}

func (w *CompiledWebAllowlist) contains(addr netip.Addr) bool {
	if w == nil || !addr.IsValid() || addr.IsUnspecified() {
		return false
	}
	for _, p := range w.prefixes {
		if p.Contains(addr) {
			return true
		}
	}
	return false
}

func webPrefix(raw string) (netip.Prefix, string) {
	s := strings.TrimSpace(raw)
	var p netip.Prefix
	if s == "" {
		return p, "empty"
	}
	if strings.Contains(s, "/") {
		var err error
		p, err = netip.ParsePrefix(s)
		if err != nil {
			return p, "malformed"
		}
		if p.Addr().Is4In6() {
			if p.Bits() < 96 {
				return p, "mapped_prefix"
			}
			p = netip.PrefixFrom(p.Addr().Unmap(), p.Bits()-96)
		}
		p = p.Masked()
		if p.Bits() == 0 {
			return p, "zero_prefix"
		}
	} else {
		addr, err := netip.ParseAddr(s)
		if err != nil {
			return p, "malformed"
		}
		addr = addr.WithZone("").Unmap()
		p = netip.PrefixFrom(addr, addr.BitLen())
	}
	if !p.IsValid() || p.Addr().IsUnspecified() {
		return p, "unspecified"
	}
	return p, ""
}

func compileWebAllowlist(cfg WebAllowlistConfig) (*CompiledWebAllowlist, error) {
	if len(cfg.Entries) > MaxWebAllowlistEntries {
		return nil, errors.New("ApiErrorWebAllowlistTooManyEntries")
	}
	if cfg.Enabled && len(cfg.Entries) == 0 {
		return nil, errors.New("ApiErrorWebAllowlistEmpty")
	}
	w := &CompiledWebAllowlist{enabled: cfg.Enabled, entries: slices.Clone(cfg.Entries), prefixes: make([]netip.Prefix, len(cfg.Entries))}
	seen := make(map[netip.Prefix]int, len(w.entries))
	for i, e := range w.entries {
		p, reason := webPrefix(e.CIDR)
		note := strings.TrimSpace(e.Note)
		if reason == "" {
			switch {
			case strings.IndexFunc(e.Note, func(r rune) bool { return r < 0x20 || r == 0x7f }) >= 0:
				reason = "note_control_char"
			case utf8.RuneCountInString(note) > MaxWebAllowlistNoteRunes:
				reason = "note_too_long"
			}
		}
		if reason != "" {
			return nil, fmt.Errorf("ApiErrorWebAllowlistInvalidEntry:%d:%s", i, reason)
		}
		if first, ok := seen[p]; ok {
			return nil, fmt.Errorf("ApiErrorWebAllowlistDuplicateEntry:%d:%d", i, first)
		}
		seen[p] = i
		canonical := p.String()
		if p.IsSingleIP() {
			canonical = p.Addr().String()
		}
		w.entries[i] = WebAllowlistEntry{CIDR: canonical, Note: note}
		w.prefixes[i] = p
	}
	return w, nil
}

func (c *Config) WebAllowlistSnapshot() *CompiledWebAllowlist { return c.webAllowlist.Load() }

// UpdateWebAllowlist validates the requesting administrator's address before
// taking the lock. Startup uses compileWebAllowlist without a request.
func (c *Config) UpdateWebAllowlist(next WebAllowlistConfig, currentIP string, sourceVersion uint64) (*CompiledWebAllowlist, error) {
	w, err := compileWebAllowlist(next)
	if err != nil {
		return nil, err
	}
	if w.enabled {
		ip, err := netip.ParseAddr(currentIP)
		ip = ip.WithZone("").Unmap()
		if err != nil || ip.IsUnspecified() || ip.IsMulticast() || ip == netip.AddrFrom4([4]byte{255, 255, 255, 255}) {
			return nil, errors.New("ApiErrorWebAllowlistCurrentIPUnavailable")
		}
		if !w.contains(ip) {
			return nil, errors.New("ApiErrorWebAllowlistCurrentIPNotIncluded")
		}
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	// A settings PATCH may have committed while the body was being read.
	// Even a change away and back invalidates the request's IP attribution.
	if sourceVersion != c.webRealIPHeaderVersion {
		return nil, errors.New("ApiErrorWebAllowlistCurrentIPUnavailable")
	}
	prev := c.WebAllowlist
	c.WebAllowlist = w.Config()
	if err = c.saveLocked(); err != nil {
		c.WebAllowlist = prev
		log.Printf("NEZHA>> could not persist web allowlist: %v", err)
		return nil, errors.New("ApiErrorWebAllowlistSaveFailed")
	}
	c.webAllowlist.Store(w)
	return w, nil
}
