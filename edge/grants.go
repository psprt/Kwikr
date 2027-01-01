package main

import (
	"crypto/subtle"
	"fmt"
	"net/http"
	"net/netip"
	"strings"
	"time"
)

// Grant defines a scoped, optionally expiring access token (KTP Grants)
// for fine-grained authorization across KTP Funnel, Shell, TCP, Proxy, and WOL.
type Grant struct {
	ID           string   `json:"id"`
	Secret       string   `json:"secret"`
	Scopes       []string `json:"scopes"`                 // "*", "lan", "tcp", "proxy", "funnel", "ssh", "wol", "drive"
	AllowedCIDRs []string `json:"allowedCidrs,omitempty"` // optional target IP CIDR restriction
	AllowedPorts []uint16 `json:"allowedPorts,omitempty"` // optional target port restriction
	ExpiresAt    string   `json:"expiresAt,omitempty"`    // optional RFC3339 expiration timestamp

	prefixes  []netip.Prefix
	portSet   map[uint16]bool
	scopeSet  map[string]bool
	expiresAt time.Time
	hasExpiry bool
}

func (g *Grant) normalize() error {
	if strings.TrimSpace(g.ID) == "" {
		return fmt.Errorf("kwikr-edge: grant id is required")
	}
	if strings.TrimSpace(g.Secret) == "" {
		return fmt.Errorf("kwikr-edge: grant %q secret is required", g.ID)
	}
	g.scopeSet = make(map[string]bool, len(g.Scopes))
	for _, s := range g.Scopes {
		s = strings.ToLower(strings.TrimSpace(s))
		if s != "" {
			g.scopeSet[s] = true
		}
	}
	if len(g.scopeSet) == 0 {
		return fmt.Errorf("kwikr-edge: grant %q must declare at least one scope", g.ID)
	}
	g.prefixes = nil
	for _, raw := range g.AllowedCIDRs {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			continue
		}
		p, err := netip.ParsePrefix(raw)
		if err != nil {
			return fmt.Errorf("kwikr-edge: grant %q invalid allowedCidrs %q: %w", g.ID, raw, err)
		}
		g.prefixes = append(g.prefixes, p)
	}
	if len(g.AllowedPorts) > 0 {
		g.portSet = make(map[uint16]bool, len(g.AllowedPorts))
		for _, pt := range g.AllowedPorts {
			g.portSet[pt] = true
		}
	} else {
		g.portSet = nil
	}
	if strings.TrimSpace(g.ExpiresAt) != "" {
		t, err := time.Parse(time.RFC3339, strings.TrimSpace(g.ExpiresAt))
		if err != nil {
			return fmt.Errorf("kwikr-edge: grant %q invalid expiresAt %q (expected RFC3339): %w", g.ID, g.ExpiresAt, err)
		}
		g.expiresAt = t
		g.hasExpiry = true
	}
	return nil
}

// HasScope reports whether the grant authorizes scope.
func (g *Grant) HasScope(scope string) bool {
	if g == nil {
		return false
	}
	s := strings.ToLower(strings.TrimSpace(scope))
	return g.scopeSet["*"] || g.scopeSet[s]
}

// Expired reports whether the grant has passed its RFC3339 expiration timestamp.
func (g *Grant) Expired(now time.Time) bool {
	return g != nil && g.hasExpiry && !now.Before(g.expiresAt)
}

// AllowsTarget checks optional CIDR and port restrictions on the grant.
func (g *Grant) AllowsTarget(addr netip.Addr, port int) bool {
	if g == nil {
		return true
	}
	if len(g.prefixes) > 0 {
		addr = addr.Unmap()
		ok := false
		for _, p := range g.prefixes {
			if p.Contains(addr) {
				ok = true
				break
			}
		}
		if !ok {
			return false
		}
	}
	if len(g.portSet) > 0 {
		if port < 1 || port > 65535 || !g.portSet[uint16(port)] {
			return false
		}
	}
	return true
}

func extractRequestTokens(r *http.Request) []string {
	var out []string
	if q := r.URL.Query().Get("token"); q != "" {
		out = append(out, q)
	}
	if h := r.Header.Get("X-Kwikr-Token"); h != "" {
		out = append(out, h)
	}
	if auth := r.Header.Get("Authorization"); strings.HasPrefix(strings.ToLower(auth), "bearer ") {
		if b := strings.TrimSpace(auth[7:]); b != "" {
			out = append(out, b)
		}
	}
	return out
}

// authorize verifies the request against AuthToken (wildcard scope) and scoped Grants.
// When neither AuthToken nor Grants are configured, returns (nil, true) for dev/local compatibility.
func (s *Server) authorize(r *http.Request, requiredScope string) (*Grant, bool) {
	hasAuth := s.cfg.AuthToken != "" || len(s.cfg.Grants) > 0
	if !hasAuth {
		return nil, true
	}
	candidates := extractRequestTokens(r)
	if len(candidates) == 0 {
		return nil, false
	}
	now := time.Now()

	if s.cfg.AuthToken != "" {
		want := []byte(s.cfg.AuthToken)
		for _, c := range candidates {
			if subtle.ConstantTimeCompare([]byte(c), want) == 1 {
				return &Grant{
					ID:       "master",
					Secret:   s.cfg.AuthToken,
					scopeSet: map[string]bool{"*": true},
				}, true
			}
		}
	}

	for i := range s.cfg.Grants {
		g := &s.cfg.Grants[i]
		want := []byte(g.Secret)
		for _, c := range candidates {
			if subtle.ConstantTimeCompare([]byte(c), want) == 1 {
				if g.Expired(now) {
					return nil, false
				}
				if requiredScope != "" && !g.HasScope(requiredScope) {
					return nil, false
				}
				return g, true
			}
		}
	}
	return nil, false
}

// handleGrants exposes masked KTP Grants metadata (never secret values).
func (s *Server) handleGrants(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Access-Control-Allow-Origin", "*")
	w.Header().Set("Access-Control-Allow-Methods", "GET, OPTIONS")
	w.Header().Set("Access-Control-Allow-Headers", "Authorization, Content-Type, X-Kwikr-Token")
	if r.Method == http.MethodOptions {
		w.WriteHeader(http.StatusNoContent)
		return
	}
	if r.Method != http.MethodGet {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"ok": false, "error": "method not allowed"})
		return
	}
	if _, ok := s.authorize(r, ""); !ok {
		writeJSON(w, http.StatusUnauthorized, map[string]any{"ok": false, "error": "unauthorized"})
		return
	}
	now := time.Now()
	items := make([]map[string]any, 0, len(s.cfg.Grants))
	for i := range s.cfg.Grants {
		g := &s.cfg.Grants[i]
		items = append(items, map[string]any{
			"id":           g.ID,
			"scopes":       g.Scopes,
			"allowedCidrs": g.AllowedCIDRs,
			"allowedPorts": g.AllowedPorts,
			"expiresAt":    g.ExpiresAt,
			"expired":      g.Expired(now),
		})
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":     true,
		"grants": items,
	})
}
