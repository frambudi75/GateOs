package api

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"os/exec"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	"gateos/internal/auth"
	"gateos/internal/config"
	"gateos/internal/discovery"
	"gateos/internal/executor"
	"gateos/internal/feeds"
	"gateos/internal/monitor"
	"gateos/internal/renderer"
	"gateos/internal/vpn"
	"gateos/internal/web"
)

// Server exposes the GateOS REST API and embedded Web UI.
type Server struct {
	mu          sync.RWMutex
	cfg         *config.Config
	lastSaved   *config.Config
	configPath  string
	sysfsPath   string
	execMgr     *executor.Manager
	feedUpdater *feeds.Updater
	authMgr     *auth.Manager
}

// NewServer creates a new API server instance.
func NewServer(cfg *config.Config, configPath, sysfsPath string, execMgr *executor.Manager, feedUpdater *feeds.Updater, authMgr *auth.Manager) *Server {
	s := &Server{
		cfg:         cfg,
		lastSaved:   cfg.Clone(),
		configPath:  configPath,
		sysfsPath:   sysfsPath,
		execMgr:     execMgr,
		feedUpdater: feedUpdater,
		authMgr:     authMgr,
	}
	return s
}

// SetConfig updates the in-memory config (used by rollback callback).
func (s *Server) SetConfig(cfg *config.Config) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.cfg = cfg
	s.lastSaved = cfg.Clone()
}

// Routes returns the HTTP handler with all GateOS v1 endpoints, Web UI, and auth middleware.
func (s *Server) Routes() http.Handler {
	mux := s.Mux()
	if s.authMgr != nil {
		return s.authMgr.Middleware(mux)
	}
	return mux
}

// Mux returns the raw HTTP handler without auth middleware (for loopback TUI access).
func (s *Server) Mux() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/v1/health", s.handleHealth)
	mux.HandleFunc("POST /api/v1/auth/login", s.handleLogin)
	mux.HandleFunc("POST /api/v1/auth/logout", s.handleLogout)
	mux.HandleFunc("GET /api/v1/auth/status", s.handleAuthStatus)
	mux.HandleFunc("GET /api/v1/nics", s.handleListNICs)
	mux.HandleFunc("GET /api/v1/config", s.handleGetConfig)
	mux.HandleFunc("POST /api/v1/config/render", s.handleRenderPreview)
	mux.HandleFunc("POST /api/v1/config/apply", s.handleApply)
	mux.HandleFunc("POST /api/v1/config/confirm", s.handleConfirm)
	mux.HandleFunc("POST /api/v1/config/rollback", s.handleRollback)
	mux.HandleFunc("GET /api/v1/config/status", s.handleStatus)
	mux.HandleFunc("PUT /api/v1/interfaces/{id}", s.handleUpdateInterface)
	mux.HandleFunc("DELETE /api/v1/interfaces/{id}", s.handleDeleteInterface)
	mux.HandleFunc("POST /api/v1/interfaces/vlan", s.handleCreateVLAN)
	mux.HandleFunc("PUT /api/v1/security/filter", s.handleUpdateThreatFilter)
	mux.HandleFunc("GET /api/v1/security/feeds", s.handleGetFeeds)
	mux.HandleFunc("POST /api/v1/security/feeds/update", s.handleUpdateFeeds)
	mux.HandleFunc("PUT /api/v1/system/settings", s.handleUpdateSystemSettings)
	mux.HandleFunc("GET /api/v1/monitor/overview", s.handleMonitorOverview)
	mux.HandleFunc("POST /api/v1/diagnostics", s.handleDiagnostics)
	mux.HandleFunc("PUT /api/v1/vpn/wireguard", s.handleUpdateWireGuard)
	mux.HandleFunc("POST /api/v1/vpn/wireguard/keygen", s.handleWGKeygen)
	mux.HandleFunc("POST /api/v1/vpn/wireguard/client", s.handleWGProvisionClient)
	mux.HandleFunc("DELETE /api/v1/vpn/wireguard/peers/{name}", s.handleDeleteWGPeer)
	mux.HandleFunc("POST /api/v1/policies", s.handleAddPolicy)
	mux.HandleFunc("DELETE /api/v1/policies/{id}", s.handleDeletePolicy)
	mux.HandleFunc("POST /api/v1/nat", s.handleAddNAT)
	mux.HandleFunc("DELETE /api/v1/nat/{id}", s.handleDeleteNAT)
	mux.Handle("/", web.Handler())
	return mux
}

func (s *Server) handleHealth(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]string{
		"status":  "ok",
		"service": "gateosd",
	})
}

func (s *Server) handleListNICs(w http.ResponseWriter, _ *http.Request) {
	nics, err := discovery.ScanNICs(s.sysfsPath)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"nics": nics})
}

func (s *Server) handleGetConfig(w http.ResponseWriter, _ *http.Request) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	writeJSON(w, http.StatusOK, s.cfg)
}

func (s *Server) handleRenderPreview(w http.ResponseWriter, _ *http.Request) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	nftConf, err := renderer.RenderNFTables(s.cfg)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	dnsConf := renderer.RenderDnsmasq(s.cfg)

	writeJSON(w, http.StatusOK, map[string]any{
		"nftables_conf":  nftConf,
		"dnsmasq_conf":   dnsConf,
		"networkd":       renderer.RenderNetworkd(s.cfg),
		"timesyncd_conf": renderer.RenderTimesyncd(s.cfg),
		"snmpd_conf":     renderer.RenderSNMPd(s.cfg),
		"wireguard_conf": renderer.RenderWireGuard(s.cfg),
	})
}

func (s *Server) handleApply(w http.ResponseWriter, _ *http.Request) {
	s.mu.Lock()
	prev := s.lastSaved.Clone()
	curr := s.cfg.Clone()
	s.mu.Unlock()

	st, err := s.execMgr.Apply(prev, curr)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, st)
}

func (s *Server) handleConfirm(w http.ResponseWriter, _ *http.Request) {
	st := s.execMgr.Confirm()
	s.mu.Lock()
	s.lastSaved = s.cfg.Clone()
	s.mu.Unlock()
	writeJSON(w, http.StatusOK, st)
}

func (s *Server) handleRollback(w http.ResponseWriter, _ *http.Request) {
	st, err := s.execMgr.Rollback()
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, st)
}

func (s *Server) handleStatus(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, s.execMgr.Status())
}

func (s *Server) handleUpdateInterface(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	var patch config.Interface
	if err := json.NewDecoder(r.Body).Decode(&patch); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid json payload"})
		return
	}
	if patch.IPCIDR != "" {
		if _, _, err := net.ParseCIDR(patch.IPCIDR); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid ip_cidr"})
			return
		}
	}
	if patch.Gateway != "" && net.ParseIP(patch.Gateway) == nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid gateway IP"})
		return
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	for i := range s.cfg.Interfaces {
		if s.cfg.Interfaces[i].ID == id {
			if patch.Zone != "" {
				s.cfg.Interfaces[i].Zone = patch.Zone
			}
			if patch.Mode != "" {
				s.cfg.Interfaces[i].Mode = patch.Mode
				if patch.Mode == config.ModeDHCP || patch.Mode == config.ModeDisabled {
					s.cfg.Interfaces[i].IPCIDR = ""
					s.cfg.Interfaces[i].Gateway = ""
				}
			}
			if patch.IPCIDR != "" {
				s.cfg.Interfaces[i].IPCIDR = patch.IPCIDR
			}
			if patch.Gateway != "" {
				s.cfg.Interfaces[i].Gateway = patch.Gateway
			}
			if err := config.Save(s.configPath, s.cfg); err != nil {
				writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
				return
			}
			writeJSON(w, http.StatusOK, s.cfg.Interfaces[i])
			return
		}
	}
	writeJSON(w, http.StatusNotFound, map[string]string{"error": "interface not found"})
}

func (s *Server) handleCreateVLAN(w http.ResponseWriter, r *http.Request) {
	var req struct {
		ParentID string               `json:"parent_id"`
		VLANID   int                  `json:"vlan_id"`
		Zone     string               `json:"zone"`
		Mode     config.InterfaceMode `json:"mode"`
		IPCIDR   string               `json:"ip_cidr"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid json payload"})
		return
	}
	if req.ParentID == "" || req.VLANID < 1 || req.VLANID > 4094 {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "parent_id and vlan_id (1-4094) are required"})
		return
	}
	if req.IPCIDR != "" {
		if _, _, err := net.ParseCIDR(req.IPCIDR); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid ip_cidr"})
			return
		}
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	var parentOS string
	parentFound := false
	for _, iface := range s.cfg.Interfaces {
		if iface.ID == req.ParentID {
			parentFound = true
			parentOS = iface.OSName
			break
		}
	}
	if !parentFound {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "parent interface not found"})
		return
	}

	vlanLogicalID := fmt.Sprintf("%s.%d", req.ParentID, req.VLANID)
	for _, iface := range s.cfg.Interfaces {
		if iface.ID == vlanLogicalID {
			writeJSON(w, http.StatusConflict, map[string]string{"error": "vlan already exists"})
			return
		}
	}

	osName := vlanLogicalID
	if parentOS != "" {
		osName = fmt.Sprintf("%s.%d", parentOS, req.VLANID)
	}
	mode := req.Mode
	if mode == "" {
		mode = config.ModeStatic
	}

	vlan := config.Interface{
		ID:       vlanLogicalID,
		OSName:   osName,
		Zone:     req.Zone,
		Mode:     mode,
		IPCIDR:   req.IPCIDR,
		VLANID:   req.VLANID,
		ParentID: req.ParentID,
		MTU:      1500,
	}
	s.cfg.Interfaces = append(s.cfg.Interfaces, vlan)

	if err := config.Save(s.configPath, s.cfg); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusCreated, vlan)
}

func (s *Server) handleUpdateThreatFilter(w http.ResponseWriter, r *http.Request) {
	var tf config.ThreatFilter
	if err := json.NewDecoder(r.Body).Decode(&tf); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid json payload"})
		return
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	s.cfg.ThreatFilter = tf
	if err := config.Save(s.configPath, s.cfg); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, s.cfg.ThreatFilter)
}

func (s *Server) handleGetFeeds(w http.ResponseWriter, _ *http.Request) {
	if s.feedUpdater == nil {
		writeJSON(w, http.StatusOK, map[string]any{"feeds": []any{}})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"feeds": s.feedUpdater.LoadStatus()})
}

func (s *Server) handleUpdateFeeds(w http.ResponseWriter, _ *http.Request) {
	if s.feedUpdater == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "feed updater not configured"})
		return
	}
	s.mu.RLock()
	curr := s.cfg.Clone()
	s.mu.RUnlock()

	statuses, err := s.feedUpdater.SyncEnabled(curr.ThreatFilter)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	if s.execMgr != nil {
		s.execMgr.ReloadThreatSet(curr)
	}
	writeJSON(w, http.StatusOK, map[string]any{"feeds": statuses})
}

func (s *Server) handleLogin(w http.ResponseWriter, r *http.Request) {
	if s.authMgr == nil {
		writeJSON(w, http.StatusOK, map[string]any{"authenticated": true, "username": "admin"})
		return
	}
	clientIP, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		clientIP = r.RemoteAddr
	}
	if !s.authMgr.AllowLoginAttempt(clientIP) {
		writeJSON(w, http.StatusTooManyRequests, map[string]string{"error": "too many failed login attempts, try again in 1 minute"})
		return
	}
	var req struct {
		Username string `json:"username"`
		Password string `json:"password"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid json payload"})
		return
	}
	tok, ok := s.authMgr.Login(req.Username, req.Password)
	if !ok {
		s.authMgr.RecordFailure(clientIP)
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "invalid username or password"})
		return
	}
	s.authMgr.ClearFailures(clientIP)
	http.SetCookie(w, &http.Cookie{
		Name:     auth.SessionCookieName,
		Value:    tok,
		Path:     "/",
		HttpOnly: true,
		Secure:   r.TLS != nil,
		SameSite: http.SameSiteLaxMode,
	})
	writeJSON(w, http.StatusOK, map[string]any{
		"authenticated": true,
		"username":      req.Username,
		"mode":          s.authMgr.Mode(),
	})
}

func (s *Server) handleLogout(w http.ResponseWriter, r *http.Request) {
	if s.authMgr != nil {
		s.authMgr.Logout(auth.ExtractToken(r))
	}
	http.SetCookie(w, &http.Cookie{
		Name:     auth.SessionCookieName,
		Value:    "",
		Path:     "/",
		MaxAge:   -1,
		HttpOnly: true,
	})
	writeJSON(w, http.StatusOK, map[string]bool{"authenticated": false})
}

func (s *Server) handleAuthStatus(w http.ResponseWriter, r *http.Request) {
	if s.authMgr == nil {
		writeJSON(w, http.StatusOK, map[string]any{"enabled": false, "authenticated": true, "username": "admin"})
		return
	}
	user, ok := s.authMgr.CheckRequest(r)
	writeJSON(w, http.StatusOK, map[string]any{
		"enabled":       s.authMgr.Enabled(),
		"authenticated": ok,
		"username":      user,
		"mode":          s.authMgr.Mode(),
	})
}

func (s *Server) handleUpdateSystemSettings(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Hostname string                `json:"hostname"`
		System   config.SystemSettings `json:"system"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid json payload"})
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if req.Hostname != "" {
		s.cfg.Hostname = req.Hostname
	}
	s.cfg.System = req.System
	if err := config.Save(s.configPath, s.cfg); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"hostname": s.cfg.Hostname, "system": s.cfg.System})
}

func (s *Server) handleUpdateWireGuard(w http.ResponseWriter, r *http.Request) {
	var wg config.WireGuardConfig
	if err := json.NewDecoder(r.Body).Decode(&wg); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid json payload"})
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.cfg.WireGuard = wg
	if err := config.Save(s.configPath, s.cfg); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, s.cfg.WireGuard)
}

func (s *Server) handleMonitorOverview(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, monitor.Collect())
}

var diagTargetRe = regexp.MustCompile(`^[a-zA-Z0-9.:-]+$`)

func (s *Server) handleDiagnostics(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Type   string `json:"type"` // "ping" | "dns"
		Target string `json:"target"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid json payload"})
		return
	}
	target := strings.TrimSpace(req.Target)
	if len(target) == 0 || len(target) > 253 || !diagTargetRe.MatchString(target) {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid target host or IP"})
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), 8*time.Second)
	defer cancel()

	switch req.Type {
	case "dns":
		addrs, err := net.DefaultResolver.LookupHost(ctx, target)
		if err != nil {
			writeJSON(w, http.StatusOK, map[string]string{"output": fmt.Sprintf("DNS lookup failed: %v", err)})
			return
		}
		writeJSON(w, http.StatusOK, map[string]string{"output": strings.Join(addrs, "\n")})
	case "ping":
		flag := "-c"
		if runtime.GOOS == "windows" {
			flag = "-n"
		}
		var out bytes.Buffer
		cmd := exec.CommandContext(ctx, "ping", flag, "3", target)
		cmd.Stdout = &out
		cmd.Stderr = &out
		err := cmd.Run()
		res := out.String()
		if err != nil && res == "" {
			res = err.Error()
		}
		writeJSON(w, http.StatusOK, map[string]string{"output": res})
	default:
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "type must be ping or dns"})
	}
}

func (s *Server) handleWGKeygen(w http.ResponseWriter, _ *http.Request) {
	kp, err := vpn.GenerateKeyPair()
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	s.mu.Lock()
	s.cfg.WireGuard.PrivateKey = kp.PrivateKey
	err = config.Save(s.configPath, s.cfg)
	s.mu.Unlock()
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{
		"private_key": kp.PrivateKey,
		"public_key":  kp.PublicKey,
	})
}

func (s *Server) handleWGProvisionClient(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Name       string `json:"name"`
		Endpoint   string `json:"endpoint"`
		ClientIP   string `json:"client_ip"`
		TunnelMode string `json:"tunnel_mode"` // "split" | "full"
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid json payload"})
		return
	}
	if req.Name == "" || req.ClientIP == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "name and client_ip are required"})
		return
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	if s.cfg.WireGuard.PrivateKey == "" {
		srvKP, err := vpn.GenerateKeyPair()
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}
		s.cfg.WireGuard.PrivateKey = srvKP.PrivateKey
	}

	srvPub, err := vpn.PublicFromPrivate(s.cfg.WireGuard.PrivateKey)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid server private key"})
		return
	}

	cliKP, err := vpn.GenerateKeyPair()
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}

	ip := net.ParseIP(strings.TrimSpace(req.ClientIP))
	if ip == nil || ip.To4() == nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "client_ip must be a valid IPv4 address"})
		return
	}
	allowed := ip.String() + "/32"
	s.cfg.WireGuard.Peers = append(s.cfg.WireGuard.Peers, config.WireGuardPeer{
		Name:       req.Name,
		PublicKey:  cliKP.PublicKey,
		AllowedIPs: allowed,
	})
	if err := config.Save(s.configPath, s.cfg); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}

	dnsServer := "10.10.1.1"
	for _, iface := range s.cfg.Interfaces {
		if iface.Zone == "LAN" && iface.IPCIDR != "" {
			if host, _, err := net.ParseCIDR(iface.IPCIDR); err == nil {
				dnsServer = host.String()
				break
			}
		}
	}

	clientConf := vpn.RenderClientConfig(vpn.ClientConfigParams{
		ClientPrivateKey: cliKP.PrivateKey,
		ClientAddress:    allowed,
		ServerPublicKey:  srvPub,
		ServerEndpoint:   req.Endpoint,
		ListenPort:       s.cfg.WireGuard.ListenPort,
		TunnelMode:       req.TunnelMode,
		DNSServer:        dnsServer,
	})

	writeJSON(w, http.StatusCreated, map[string]string{
		"name":        req.Name,
		"public_key":  cliKP.PublicKey,
		"client_conf": clientConf,
	})
}

func (s *Server) handleAddPolicy(w http.ResponseWriter, r *http.Request) {
	var p config.Policy
	if err := json.NewDecoder(r.Body).Decode(&p); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid json payload"})
		return
	}
	if !isValidAddrOrAny(p.SrcAddr) || !isValidAddrOrAny(p.DstAddr) {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "src_addr and dst_addr must be 'any', an IP, or a CIDR"})
		return
	}
	for _, port := range p.Ports {
		if port < 1 || port > 65535 {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "ports must be between 1 and 65535"})
			return
		}
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	maxID := 0
	for _, existing := range s.cfg.Policies {
		if existing.ID > maxID {
			maxID = existing.ID
		}
	}
	if p.ID == 0 {
		p.ID = maxID + 1
	}
	if p.Priority == 0 {
		p.Priority = (len(s.cfg.Policies) + 1) * 100
	}
	s.cfg.Policies = append(s.cfg.Policies, p)

	if err := config.Save(s.configPath, s.cfg); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusCreated, p)
}

func (s *Server) handleAddNAT(w http.ResponseWriter, r *http.Request) {
	var nat config.NATRule
	if err := json.NewDecoder(r.Body).Decode(&nat); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid json payload"})
		return
	}
	if net.ParseIP(nat.IntIP) == nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "int_ip must be a valid IP address"})
		return
	}
	if nat.ExtPort < 1 || nat.ExtPort > 65535 || nat.IntPort < 1 || nat.IntPort > 65535 {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "ports must be between 1 and 65535"})
		return
	}
	proto := strings.ToLower(nat.Protocol)
	if proto != "tcp" && proto != "udp" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "protocol must be tcp or udp"})
		return
	}
	nat.Protocol = proto

	s.mu.Lock()
	defer s.mu.Unlock()

	maxID := 0
	for _, existing := range s.cfg.NATRules {
		if existing.ID > maxID {
			maxID = existing.ID
		}
	}
	if nat.ID == 0 {
		nat.ID = maxID + 1
	}
	s.cfg.NATRules = append(s.cfg.NATRules, nat)

	if err := config.Save(s.configPath, s.cfg); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusCreated, nat)
}

func (s *Server) handleDeleteInterface(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	s.mu.Lock()
	defer s.mu.Unlock()
	for i, iface := range s.cfg.Interfaces {
		if iface.ID == id {
			if iface.VLANID == 0 {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": "physical ports cannot be deleted"})
				return
			}
			s.cfg.Interfaces = append(s.cfg.Interfaces[:i], s.cfg.Interfaces[i+1:]...)
			if err := config.Save(s.configPath, s.cfg); err != nil {
				writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
				return
			}
			writeJSON(w, http.StatusOK, map[string]string{"deleted": id})
			return
		}
	}
	writeJSON(w, http.StatusNotFound, map[string]string{"error": "interface not found"})
}

func (s *Server) handleDeletePolicy(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.Atoi(r.PathValue("id"))
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid policy id"})
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for i, p := range s.cfg.Policies {
		if p.ID == id {
			s.cfg.Policies = append(s.cfg.Policies[:i], s.cfg.Policies[i+1:]...)
			if err := config.Save(s.configPath, s.cfg); err != nil {
				writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
				return
			}
			writeJSON(w, http.StatusOK, map[string]int{"deleted": id})
			return
		}
	}
	writeJSON(w, http.StatusNotFound, map[string]string{"error": "policy not found"})
}

func (s *Server) handleDeleteNAT(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.Atoi(r.PathValue("id"))
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid nat id"})
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for i, n := range s.cfg.NATRules {
		if n.ID == id {
			s.cfg.NATRules = append(s.cfg.NATRules[:i], s.cfg.NATRules[i+1:]...)
			if err := config.Save(s.configPath, s.cfg); err != nil {
				writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
				return
			}
			writeJSON(w, http.StatusOK, map[string]int{"deleted": id})
			return
		}
	}
	writeJSON(w, http.StatusNotFound, map[string]string{"error": "nat rule not found"})
}

func (s *Server) handleDeleteWGPeer(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	s.mu.Lock()
	defer s.mu.Unlock()
	for i, p := range s.cfg.WireGuard.Peers {
		if p.Name == name {
			s.cfg.WireGuard.Peers = append(s.cfg.WireGuard.Peers[:i], s.cfg.WireGuard.Peers[i+1:]...)
			if err := config.Save(s.configPath, s.cfg); err != nil {
				writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
				return
			}
			writeJSON(w, http.StatusOK, map[string]string{"deleted": name})
			return
		}
	}
	writeJSON(w, http.StatusNotFound, map[string]string{"error": "peer not found"})
}

func isValidAddrOrAny(s string) bool {
	if s == "" || s == "any" {
		return true
	}
	if net.ParseIP(s) != nil {
		return true
	}
	_, _, err := net.ParseCIDR(s)
	return err == nil
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
