package controller

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"

	"github.com/gin-gonic/gin"

	"github.com/nezhahq/nezha/cmd/dashboard/controller/waf"
	"github.com/nezhahq/nezha/model"
	"github.com/nezhahq/nezha/service/singleton"
)

const maxWebAllowlistBodyBytes = 64 * 1024

type WebAllowlistState struct {
	Enabled          bool                      `json:"enabled"`
	Entries          []model.WebAllowlistEntry `json:"entries"`
	CurrentIP        string                    `json:"current_ip"`
	CurrentIPMatched bool                      `json:"current_ip_matched"`
	CurrentIPAllowed bool                      `json:"current_ip_allowed"`
	ViaTrustedProxy  bool                      `json:"via_trusted_proxy"`
	MaxEntries       int                       `json:"max_entries"`
	MaxNoteRunes     int                       `json:"max_note_runes"`
}

// Also cover authentication and CSRF failures before the maintenance group.
func webAllowlistNoStore(c *gin.Context) {
	if c.FullPath() == "/api/v1/dashboard/web-allowlist" {
		c.Header("Cache-Control", "no-store")
	}
}

func webAllowlistState(c *gin.Context, w *model.CompiledWebAllowlist) WebAllowlistState {
	cfg := w.Config()
	if cfg.Entries == nil {
		cfg.Entries = []model.WebAllowlistEntry{}
	}
	ip := c.GetString(model.CtxKeyRealIPStr)
	matched := w.Matches(ip)
	return WebAllowlistState{
		Enabled: cfg.Enabled, Entries: cfg.Entries, CurrentIP: ip, CurrentIPMatched: matched,
		CurrentIPAllowed: !cfg.Enabled || matched, ViaTrustedProxy: waf.ViaTrustedProxy(c),
		MaxEntries: model.MaxWebAllowlistEntries, MaxNoteRunes: model.MaxWebAllowlistNoteRunes,
	}
}

func getWebAllowlist(c *gin.Context) (WebAllowlistState, error) {
	return webAllowlistState(c, waf.AdmittedWebAllowlist(c)), nil
}

// encoding/json otherwise accepts null as a string's zero value. A missing
// optional note is valid, an explicit non-string note is a schema error.
type webAllowlistText string

func (s *webAllowlistText) UnmarshalJSON(raw []byte) error {
	if len(raw) == 0 || raw[0] != '"' {
		return errors.New("expected a string")
	}
	return json.Unmarshal(raw, (*string)(s))
}

func putWebAllowlist(c *gin.Context) (WebAllowlistState, error) {
	var req struct {
		Enabled *bool `json:"enabled"`
		Entries []*struct {
			CIDR webAllowlistText `json:"cidr"`
			Note webAllowlistText `json:"note"`
		} `json:"entries"`
	}
	dec := json.NewDecoder(http.MaxBytesReader(c.Writer, c.Request.Body, maxWebAllowlistBodyBytes))
	dec.DisallowUnknownFields()
	badRequest := errors.New("ApiErrorWebAllowlistBadRequest")
	if dec.Decode(&req) != nil || dec.Decode(new(json.RawMessage)) != io.EOF || req.Enabled == nil || req.Entries == nil {
		return WebAllowlistState{}, badRequest
	}
	entries := make([]model.WebAllowlistEntry, len(req.Entries))
	for i, e := range req.Entries {
		if e == nil {
			return WebAllowlistState{}, badRequest
		}
		entries[i] = model.WebAllowlistEntry{CIDR: string(e.CIDR), Note: string(e.Note)}
	}
	saved, err := singleton.Conf.UpdateWebAllowlist(model.WebAllowlistConfig{Enabled: *req.Enabled, Entries: entries}, c.GetString(model.CtxKeyRealIPStr), waf.WebRealIPVersion(c))
	if err != nil {
		return WebAllowlistState{}, err
	}
	return webAllowlistState(c, saved), nil
}
