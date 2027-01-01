package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log"
	"mime"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"
)

var staticMIME = map[string]string{
	".html":        "text/html; charset=utf-8",
	".js":          "application/javascript; charset=utf-8",
	".mjs":         "application/javascript; charset=utf-8",
	".css":         "text/css; charset=utf-8",
	".svg":         "image/svg+xml",
	".png":         "image/png",
	".jpg":         "image/jpeg",
	".jpeg":        "image/jpeg",
	".webp":        "image/webp",
	".zip":         "application/zip",
	".json":        "application/json; charset=utf-8",
	".webmanifest": "application/manifest+json; charset=utf-8",
	".ico":         "image/x-icon",
	".txt":         "text/plain; charset=utf-8",
	".py":          "text/x-python; charset=utf-8",
}

// Server wraps the HTTP server, KTP/1 Hub, EdgePeer, optional STUN/TURN server, and SSRF-hardened proxy client.
type Server struct {
	cfg         *Config
	hub         *Hub
	edgePeer    *EdgePeer
	turnSrv     *TURNServer
	proxyClient *http.Client
	httpServer  *http.Server
	startedAt   time.Time
	funnels     map[string]*FunnelRule
	sshTargets  map[string]string
}

// NewServer constructs a fully wired kwikr-edge Server without starting the HTTP listener.
// If cfg.TURN.Enabled is true, the STUN/TURN UDP listener is bound immediately.
func NewServer(cfg *Config) (*Server, error) {
	if err := cfg.Normalize(); err != nil {
		return nil, err
	}
	hub := NewHub(cfg)
	var ep *EdgePeer
	if cfg.EdgePeer.Enabled {
		var err error
		ep, err = NewEdgePeer(cfg, hub)
		if err != nil {
			return nil, err
		}
		hub.AttachEdgePeer(ep)
	}
	var ts *TURNServer
	if cfg.TURN.Enabled {
		var err error
		ts, err = NewTURNServer(&cfg.TURN)
		if err != nil {
			return nil, err
		}
	}
	s := &Server{
		cfg:        cfg,
		hub:        hub,
		edgePeer:   ep,
		turnSrv:    ts,
		startedAt:  time.Now(),
		funnels:    make(map[string]*FunnelRule, len(cfg.Funnels)),
		sshTargets: make(map[string]string, len(cfg.SSHTargets)),
	}
	for i := range cfg.Funnels {
		s.funnels[cfg.Funnels[i].Name] = &cfg.Funnels[i]
	}
	for _, st := range cfg.SSHTargets {
		s.sshTargets[st.Name] = st.Addr
	}
	s.proxyClient = s.newProxyClient()

	mux := http.NewServeMux()
	mux.HandleFunc("/api/health", s.handleHealth)
	mux.HandleFunc("/api/grants", s.handleGrants)
	mux.HandleFunc("/api/wol", s.handleWOL)
	mux.HandleFunc("/api/proxy", s.handleProxy)
	mux.HandleFunc("/ws", hub.HandleWS)
	mux.HandleFunc("/tcp", s.handleTCP)
	mux.HandleFunc(FunnelPrefix, s.handleFunnel)
	mux.HandleFunc(SSHPath, s.handleSSH)
	mux.HandleFunc("/", s.handleStatic)

	s.httpServer = &http.Server{
		Addr:              cfg.Listen,
		Handler:           mux,
		ReadHeaderTimeout: 15 * time.Second,
	}
	return s, nil
}

// Handler returns the underlying HTTP handler (useful for httptest or embedding).
func (s *Server) Handler() http.Handler {
	return s.httpServer.Handler
}

// Shutdown gracefully stops accepting connections, stops TURN, and cleans up temp transfer files.
func (s *Server) Shutdown(ctx context.Context) error {
	s.hub.CloseAll()
	if s.edgePeer != nil {
		s.edgePeer.Cleanup()
	}
	if s.turnSrv != nil {
		_ = s.turnSrv.Close()
	}
	return s.httpServer.Shutdown(ctx)
}

func (s *Server) handleStatic(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
		return
	}
	if s.cfg.PublicDir == "" {
		http.NotFound(w, r)
		return
	}
	rel := r.URL.Path
	if rel == "/" || rel == "" {
		rel = "/index.html"
	}
	cleaned := filepath.Clean(filepath.FromSlash(rel))
	cleaned = strings.TrimPrefix(cleaned, string(filepath.Separator))
	if cleaned == "." {
		cleaned = "index.html"
	}
	full := filepath.Join(s.cfg.PublicDir, cleaned)
	check, err := filepath.Rel(s.cfg.PublicDir, full)
	if err != nil || check == ".." || strings.HasPrefix(check, ".."+string(filepath.Separator)) {
		http.Error(w, "Forbidden", http.StatusForbidden)
		return
	}
	info, err := os.Stat(full)
	if err != nil || info.IsDir() {
		http.NotFound(w, r)
		return
	}
	ext := strings.ToLower(filepath.Ext(full))
	ct := staticMIME[ext]
	if ct == "" {
		ct = mime.TypeByExtension(ext)
	}
	if ct == "" {
		ct = "application/octet-stream"
	}
	w.Header().Set("Content-Type", ct)
	if ext == ".html" {
		w.Header().Set("Cache-Control", "no-store")
	} else {
		w.Header().Set("Cache-Control", "public, max-age=300")
	}
	http.ServeFile(w, r, full)
}

func main() {
	var (
		configPath string
		listen     string
		publicDir  string
		driveDir   string
		inboxDir   string
		space      string
		nodeName   string
		authToken    string
		readonly     bool
		showVer      bool
		turnEnabled  bool
		turnListen   string
		turnPublicIP string
		turnUser     string
		turnPass     string
	)
	flag.StringVar(&configPath, "config", "", "Path to JSON config file")
	flag.StringVar(&listen, "listen", "", "Listen address (e.g. :8787 or 127.0.0.1:8787)")
	flag.StringVar(&publicDir, "public", "", "Path to Kwikr public static assets")
	flag.StringVar(&driveDir, "drive", "", "Directory to expose as 24x7 LAN Drive")
	flag.StringVar(&inboxDir, "inbox", "", "Directory for Drop-to-Home Inbox (default: <drive>/Inbox)")
	flag.StringVar(&space, "space", "", "Optional Personal Space code for EdgePeer to join")
	flag.StringVar(&nodeName, "name", "", "Display name of the EdgePeer node")
	flag.StringVar(&authToken, "token", "", "Bearer/query token protecting /tcp, /api/proxy, /api/wol")
	flag.BoolVar(&readonly, "readonly", false, "Serve LAN Drive in read-only mode")
	flag.BoolVar(&turnEnabled, "turn", false, "Enable built-in pure-Go STUN/TURN UDP server")
	flag.StringVar(&turnListen, "turn-listen", "", "TURN UDP listen address (default :3478)")
	flag.StringVar(&turnPublicIP, "turn-public-ip", "", "Explicit public IPv4/IPv6 for TURN XOR-RELAYED-ADDRESS")
	flag.StringVar(&turnUser, "turn-user", "", "Static TURN username")
	flag.StringVar(&turnPass, "turn-pass", "", "Static TURN password")
	flag.BoolVar(&showVer, "version", false, "Print version and exit")
	flag.Parse()

	if showVer {
		fmt.Printf("kwikr-edge %s (KTP/1 v%s)\n", edgeVersion, ktpAppVer)
		return
	}

	cfg, err := LoadConfig(configPath)
	if err != nil {
		log.Fatalf("config error: %v", err)
	}
	if listen != "" {
		cfg.Listen = listen
	}
	if publicDir != "" {
		cfg.PublicDir = publicDir
	}
	if driveDir != "" {
		cfg.EdgePeer.DriveDir = driveDir
	}
	if inboxDir != "" {
		cfg.EdgePeer.InboxDir = inboxDir
	}
	if space != "" {
		for _, part := range strings.Split(space, ",") {
			if sp := SanitizeSpace(part); sp != "" {
				cfg.EdgePeer.Spaces = append(cfg.EdgePeer.Spaces, sp)
			}
		}
	}
	if nodeName != "" {
		cfg.EdgePeer.Name = nodeName
	}
	if authToken != "" {
		cfg.AuthToken = authToken
	}
	if readonly {
		cfg.EdgePeer.DriveWritable = false
	}
	if turnEnabled {
		cfg.TURN.Enabled = true
	}
	if turnListen != "" {
		cfg.TURN.Listen = turnListen
	}
	if turnPublicIP != "" {
		cfg.TURN.PublicIP = turnPublicIP
	}
	if turnUser != "" {
		cfg.TURN.Username = turnUser
	}
	if turnPass != "" {
		cfg.TURN.Password = turnPass
	}

	srv, err := NewServer(cfg)
	if err != nil {
		log.Fatalf("init error: %v", err)
	}

	ln, err := net.Listen("tcp", cfg.Listen)
	if err != nil {
		log.Fatalf("listen %s: %v", cfg.Listen, err)
	}
	scheme := "http"
	if cfg.TLS.CertFile != "" && cfg.TLS.KeyFile != "" {
		scheme = "https"
	}
	log.Printf("kwikr-edge %s (KTP/1 v%s) listening on %s://%s (public=%s drive=%s inbox=%s)",
		edgeVersion, ktpAppVer, scheme, ln.Addr().String(), cfg.PublicDir, cfg.EdgePeer.DriveDir, cfg.EdgePeer.InboxDir)
	if srv.turnSrv != nil {
		log.Printf("turn: STUN/TURN UDP listening on %s (realm=%s relayPorts=%d-%d)",
			srv.turnSrv.Addr().String(), cfg.TURN.Realm, cfg.TURN.RelayMinPort, cfg.TURN.RelayMaxPort)
	}

	errCh := make(chan error, 1)
	go func() {
		if cfg.TLS.CertFile != "" && cfg.TLS.KeyFile != "" {
			errCh <- srv.httpServer.ServeTLS(ln, cfg.TLS.CertFile, cfg.TLS.KeyFile)
		} else {
			errCh <- srv.httpServer.Serve(ln)
		}
	}()

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	select {
	case sig := <-sigCh:
		log.Printf("received %s, shutting down...", sig)
	case err := <-errCh:
		if !errors.Is(err, http.ErrServerClosed) {
			log.Fatalf("server error: %v", err)
		}
		return
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := srv.Shutdown(ctx); err != nil {
		log.Printf("shutdown warning: %v", err)
	}
}
