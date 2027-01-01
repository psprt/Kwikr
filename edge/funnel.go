package main

import (
	"fmt"
	"net/http"
	"net/http/httputil"
	"net/url"
	"strings"
)

const FunnelPrefix = "/ktp-funnel/"

// FunnelRule exposes a named local HTTP/WebSocket service via /ktp-funnel/<name>/...
type FunnelRule struct {
	Name        string `json:"name"`
	Target      string `json:"target"`      // e.g. "http://127.0.0.1:3000"
	RequireAuth *bool  `json:"requireAuth"` // defaults to true
	StripPrefix *bool  `json:"stripPrefix"` // defaults to true

	parsedURL *url.URL
	proxy     *httputil.ReverseProxy
}

func (f *FunnelRule) shouldRequireAuth() bool {
	return f.RequireAuth == nil || *f.RequireAuth
}

func (f *FunnelRule) shouldStripPrefix() bool {
	return f.StripPrefix == nil || *f.StripPrefix
}

func (f *FunnelRule) normalize() error {
	name := strings.Trim(strings.TrimSpace(f.Name), "/")
	if name == "" || strings.ContainsAny(name, "/\\?#") {
		return fmt.Errorf("kwikr-edge: invalid funnel name %q", f.Name)
	}
	f.Name = name
	u, err := url.Parse(strings.TrimSpace(f.Target))
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return fmt.Errorf("kwikr-edge: invalid funnel %q target %q (expected http:// or https:// URL)", f.Name, f.Target)
	}
	f.parsedURL = u
	proxy := httputil.NewSingleHostReverseProxy(u)
	origDirector := proxy.Director
	strip := f.shouldStripPrefix()
	prefix := FunnelPrefix + f.Name
	proxy.Director = func(req *http.Request) {
		origDirector(req)
		if strip {
			trimmed := strings.TrimPrefix(req.URL.Path, prefix)
			if trimmed == "" {
				trimmed = "/"
			}
			req.URL.Path = trimmed
			req.URL.RawPath = ""
		}
		// Never leak KTP auth credentials to the upstream local service.
		q := req.URL.Query()
		q.Del("token")
		req.URL.RawQuery = q.Encode()
		req.Header.Del("X-Kwikr-Token")
	}
	f.proxy = proxy
	return nil
}

func (s *Server) handleFunnel(w http.ResponseWriter, r *http.Request) {
	rest := strings.TrimPrefix(r.URL.Path, FunnelPrefix)
	name := rest
	if idx := strings.IndexByte(rest, '/'); idx >= 0 {
		name = rest[:idx]
	}
	rule, ok := s.funnels[name]
	if !ok {
		http.NotFound(w, r)
		return
	}
	if rule.shouldRequireAuth() {
		if _, allowed := s.authorize(r, "funnel"); !allowed {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
	}
	rule.proxy.ServeHTTP(w, r)
}
