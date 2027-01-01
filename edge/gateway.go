package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	edgeVersion = "1.1.0"
	ktpAppVer   = "1.0.0"
)

var allowedProxyMethods = map[string]bool{
	"GET":      true,
	"HEAD":     true,
	"PUT":      true,
	"POST":     true,
	"DELETE":   true,
	"PROPFIND": true,
	"MKCOL":    true,
	"MOVE":     true,
	"COPY":     true,
	"OPTIONS":  true,
}

var allowedProxyReqHeaders = []string{
	"authorization",
	"content-type",
	"depth",
	"destination",
	"overwrite",
	"range",
	"if-none-match",
	"accept",
	"x-amz-date",
	"x-amz-content-sha256",
	"x-amz-security-token",
}

var allowedProxyRespHeaders = []string{
	"content-type",
	"etag",
	"last-modified",
	"content-range",
}

func setProxyCORS(h http.Header) {
	h.Set("Access-Control-Allow-Origin", "*")
	h.Set("Access-Control-Allow-Methods", "GET, HEAD, PUT, POST, DELETE, PROPFIND, MKCOL, MOVE, COPY, OPTIONS")
	h.Set("Access-Control-Allow-Headers", "Authorization, Content-Type, Depth, Destination, Overwrite, Range, If-None-Match, X-Amz-Date, X-Amz-Content-Sha256, X-Amz-Security-Token, X-Kwikr-Auth, X-Kwikr-Token")
	h.Set("Access-Control-Expose-Headers", "ETag, Content-Length, Content-Type, Last-Modified, Content-Range")
}

func (s *Server) checkAuth(r *http.Request) bool {
	_, ok := s.authorize(r, "")
	return ok
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func (s *Server) handleHealth(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Access-Control-Allow-Origin", "*")
	if r.Method == http.MethodOptions {
		w.WriteHeader(http.StatusNoContent)
		return
	}
	rooms, peers := s.hub.Stats()
	wolNames := make([]string, 0, len(s.cfg.WOLHosts))
	for _, h := range s.cfg.WOLHosts {
		wolNames = append(wolNames, h.Name)
	}
	funnelNames := make([]string, 0, len(s.funnels))
	for name := range s.funnels {
		funnelNames = append(funnelNames, name)
	}
	sshNames := make([]string, 0, len(s.sshTargets))
	for name := range s.sshTargets {
		sshNames = append(sshNames, name)
	}
	payload := map[string]any{
		"ok":           true,
		"protocol":     "KTP/1",
		"edge":         true,
		"version":      ktpAppVer,
		"edgeVersion":  edgeVersion,
		"nodeName":     s.cfg.EdgePeer.Name,
		"uptimeSec":    int64(time.Since(s.startedAt).Seconds()),
		"authRequired": s.cfg.AuthToken != "" || len(s.cfg.Grants) > 0,
		"rooms":        rooms,
		"peers":        peers,
		"grantsCount":  len(s.cfg.Grants),
		"wolHosts":     wolNames,
		"funnels":      funnelNames,
		"sshTargets":   sshNames,
		"capabilities": map[string]bool{
			"tcp":    true,
			"proxy":  true,
			"lanTcp": true,
			"wol":    true,
			"grants": len(s.cfg.Grants) > 0,
			"funnel": len(s.funnels) > 0,
			"ssh":    len(s.sshTargets) > 0,
			"drive":  s.cfg.EdgePeer.Enabled && s.cfg.EdgePeer.DriveDir != "",
			"inbox":  s.cfg.EdgePeer.Enabled && s.cfg.EdgePeer.InboxDir != "",
			"turn":   s.turnSrv != nil,
		},
	}
	if s.turnSrv != nil {
		payload["turnListen"] = s.turnSrv.Addr().String()
		payload["turnRealm"] = s.cfg.TURN.Realm
	}
	writeJSON(w, http.StatusOK, payload)
}

func (s *Server) handleWOL(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Access-Control-Allow-Origin", "*")
	w.Header().Set("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
	w.Header().Set("Access-Control-Allow-Headers", "Authorization, Content-Type, X-Kwikr-Token")
	if r.Method == http.MethodOptions {
		w.WriteHeader(http.StatusNoContent)
		return
	}
	if _, ok := s.authorize(r, "wol"); !ok {
		writeJSON(w, http.StatusUnauthorized, map[string]any{"ok": false, "error": "unauthorized"})
		return
	}
	if r.Method == http.MethodGet {
		names := make([]string, 0, len(s.cfg.WOLHosts))
		for _, h := range s.cfg.WOLHosts {
			names = append(names, h.Name)
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "hosts": names})
		return
	}
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"ok": false, "error": "method not allowed"})
		return
	}
	var req struct {
		Name      string `json:"name"`
		MAC       string `json:"mac"`
		Broadcast string `json:"broadcast"`
		Port      int    `json:"port"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "invalid json"})
		return
	}

	mac := strings.TrimSpace(req.MAC)
	broadcast := strings.TrimSpace(req.Broadcast)
	port := req.Port
	targetName := strings.TrimSpace(req.Name)

	if targetName != "" {
		h, ok := ResolveWOLHost(s.cfg.WOLHosts, targetName)
		if !ok {
			writeJSON(w, http.StatusNotFound, map[string]any{"ok": false, "error": "unknown wol host"})
			return
		}
		mac = h.MAC
		if broadcast == "" {
			broadcast = h.Broadcast
		}
		if port == 0 {
			port = h.Port
		}
	}
	if err := SendWOL(mac, broadcast, port); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "name": targetName, "mac": mac})
}

func (s *Server) handleTCP(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.authorize(r, "tcp"); !ok {
		http.Error(w, "Unauthorized", http.StatusUnauthorized)
		return
	}
	q := r.URL.Query()
	host := strings.TrimSpace(q.Get("host"))
	port, err := strconv.Atoi(strings.TrimSpace(q.Get("port")))
	if host == "" || err != nil || port < 1 || port > 65535 {
		http.Error(w, "Invalid host or port", http.StatusBadRequest)
		return
	}

	dialAddr, err := s.resolveAllowedTCPAddr(r.Context(), host, port)
	if err != nil {
		http.Error(w, err.Error(), http.StatusForbidden)
		return
	}

	tcpConn, err := net.DialTimeout("tcp", dialAddr, 8*time.Second)
	if err != nil {
		http.Error(w, fmt.Sprintf("TCP dial failed: %v", err), http.StatusBadGateway)
		return
	}
	if tc, ok := tcpConn.(*net.TCPConn); ok {
		_ = tc.SetNoDelay(true)
	}

	ws, err := UpgradeWebSocket(w, r)
	if err != nil {
		_ = tcpConn.Close()
		return
	}

	var closeOnce sync.Once
	teardown := func() {
		closeOnce.Do(func() {
			_ = tcpConn.Close()
			_ = ws.Close(1000, "")
		})
	}
	defer teardown()

	go func() {
		defer teardown()
		buf := make([]byte, 32*1024)
		for {
			n, rerr := tcpConn.Read(buf)
			if n > 0 {
				if err := ws.SendBinary(buf[:n]); err != nil {
					return
				}
			}
			if rerr != nil {
				return
			}
		}
	}()

	for {
		_, data, rerr := ws.ReadMessage()
		if rerr != nil {
			return
		}
		if len(data) > 0 {
			if err := writeAll(tcpConn, data); err != nil {
				return
			}
		}
	}
}

func (s *Server) resolveAllowedTCPAddr(ctx context.Context, host string, port int) (string, error) {
	if addr, err := netip.ParseAddr(host); err == nil {
		if !s.cfg.IsAllowedTCP(addr) {
			return "", fmt.Errorf("target IP %s not allowed by TCP allowlist", addr)
		}
		return net.JoinHostPort(addr.Unmap().String(), strconv.Itoa(port)), nil
	}
	ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
	if err != nil || len(ips) == 0 {
		return "", fmt.Errorf("failed to resolve host %q", host)
	}
	for _, ip := range ips {
		if !s.cfg.IsAllowedTCP(ip) {
			return "", fmt.Errorf("resolved IP %s not allowed by TCP allowlist", ip)
		}
	}
	return net.JoinHostPort(ips[0].Unmap().String(), strconv.Itoa(port)), nil
}

func (s *Server) handleProxy(w http.ResponseWriter, r *http.Request) {
	setProxyCORS(w.Header())
	if r.Method == http.MethodOptions {
		w.WriteHeader(http.StatusNoContent)
		return
	}
	if _, ok := s.authorize(r, "proxy"); !ok {
		writeJSON(w, http.StatusUnauthorized, map[string]any{"error": "unauthorized"})
		return
	}
	targetRaw := strings.TrimSpace(r.URL.Query().Get("url"))
	targetURL, err := url.Parse(targetRaw)
	if err != nil || targetURL.Host == "" {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "Invalid target url"})
		return
	}
	scheme := strings.ToLower(targetURL.Scheme)
	if scheme != "http" && scheme != "https" {
		writeJSON(w, http.StatusForbidden, map[string]any{"error": "Only http/https allowed"})
		return
	}
	method := strings.ToUpper(r.Method)
	if !allowedProxyMethods[method] {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "Method not allowed: " + method})
		return
	}

	var body io.Reader
	if method != http.MethodGet && method != http.MethodHead {
		body = r.Body
	}
	upReq, err := http.NewRequestWithContext(r.Context(), method, targetURL.String(), body)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	for _, h := range allowedProxyReqHeaders {
		if v := r.Header.Get(h); v != "" {
			upReq.Header.Set(h, v)
		}
	}
	if ka := r.Header.Get("X-Kwikr-Auth"); ka != "" && upReq.Header.Get("Authorization") == "" {
		upReq.Header.Set("Authorization", ka)
	}
	if r.ContentLength >= 0 {
		upReq.ContentLength = r.ContentLength
	}

	resp, err := s.proxyClient.Do(upReq)
	if err != nil {
		status := http.StatusBadGateway
		if errors.Is(err, errProxyBlockedIP) {
			status = http.StatusForbidden
		}
		writeJSON(w, status, map[string]any{"error": err.Error()})
		return
	}
	defer resp.Body.Close()

	w.Header().Set("Cache-Control", "no-store")
	for _, h := range allowedProxyRespHeaders {
		if v := resp.Header.Get(h); v != "" {
			w.Header().Set(h, v)
		}
	}
	if resp.ContentLength >= 0 {
		w.Header().Set("Content-Length", strconv.FormatInt(resp.ContentLength, 10))
	}
	w.WriteHeader(resp.StatusCode)
	_, _ = io.Copy(w, resp.Body)
}

var errProxyBlockedIP = errors.New("proxy target IP blocked by SSRF policy")

func (s *Server) newProxyClient() *http.Client {
	dialer := &net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}
	tr := &http.Transport{
		Proxy: nil,
		DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
			host, port, err := net.SplitHostPort(address)
			if err != nil {
				return nil, err
			}
			if addr, err := netip.ParseAddr(host); err == nil {
				if !s.cfg.IsAllowedProxyIP(addr) {
					return nil, fmt.Errorf("%w: %s", errProxyBlockedIP, addr)
				}
				return dialer.DialContext(ctx, network, net.JoinHostPort(addr.Unmap().String(), port))
			}
			ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
			if err != nil || len(ips) == 0 {
				return nil, fmt.Errorf("resolve %q: %w", host, err)
			}
			for _, ip := range ips {
				if !s.cfg.IsAllowedProxyIP(ip) {
					return nil, fmt.Errorf("%w: %s", errProxyBlockedIP, ip)
				}
			}
			return dialer.DialContext(ctx, network, net.JoinHostPort(ips[0].Unmap().String(), port))
		},
		MaxIdleConns:          32,
		IdleConnTimeout:       60 * time.Second,
		ResponseHeaderTimeout: 30 * time.Second,
	}
	return &http.Client{
		Transport: tr,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}
