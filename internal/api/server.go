package api

import (
	"bytes"
	"context"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"gateos/internal/audit"
	"gateos/internal/auth"
	"gateos/internal/config"
	"gateos/internal/discovery"
	"gateos/internal/executor"
	"gateos/internal/feeds"
	"gateos/internal/monitor"
	"gateos/internal/renderer"
	"gateos/internal/version"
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
	auditLog    *audit.Logger
}

// NewServer creates a new API server instance.
func NewServer(cfg *config.Config, configPath, sysfsPath string, execMgr *executor.Manager, feedUpdater *feeds.Updater, authMgr *auth.Manager) *Server {
	auditPath := ""
	if configPath != "" {
		auditPath = filepath.Join(filepath.Dir(configPath), "audit.jsonl")
	}
	auditLog := audit.NewLogger(auditPath)
	s := &Server{
		cfg:         cfg,
		lastSaved:   cfg.Clone(),
		configPath:  configPath,
		sysfsPath:   sysfsPath,
		execMgr:     execMgr,
		feedUpdater: feedUpdater,
		authMgr:     authMgr,
		auditLog:    auditLog,
	}
	if authMgr != nil {
		authMgr.SetAuditFunc(func(actor, role, clientIP, action, resource, outcome, detail string) {
			auditLog.Log(audit.Entry{
				Actor:    actor,
				Role:     role,
				ClientIP: clientIP,
				Action:   action,
				Resource: resource,
				Outcome:  outcome,
				Detail:   detail,
			})
		})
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
	mux.HandleFunc("POST /api/v1/auth/setup", s.handleSetup)
	mux.HandleFunc("POST /api/v1/auth/login", s.handleLogin)
	mux.HandleFunc("POST /api/v1/auth/logout", s.handleLogout)
	mux.HandleFunc("GET /api/v1/auth/status", s.handleAuthStatus)
	mux.HandleFunc("GET /api/v1/users", s.handleListUsers)
	mux.HandleFunc("POST /api/v1/users", s.handleUpsertUser)
	mux.HandleFunc("DELETE /api/v1/users/{username}", s.handleDeleteUser)
	mux.HandleFunc("GET /api/v1/audit", s.handleListAudit)
	mux.HandleFunc("GET /api/v1/nics", s.handleListNICs)
	mux.HandleFunc("GET /api/v1/config", s.handleGetConfig)
	mux.HandleFunc("GET /api/v1/config/export", s.handleExportConfig)
	mux.HandleFunc("POST /api/v1/config/import", s.handleImportConfig)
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
	mux.HandleFunc("PUT /api/v1/security/ids", s.handleUpdateIDS)
	mux.HandleFunc("POST /api/v1/security/ids/update", s.handleUpdateIDSRules)
	mux.HandleFunc("GET /api/v1/security/events", s.handleSecurityEvents)
	mux.HandleFunc("PUT /api/v1/system/settings", s.handleUpdateSystemSettings)
	mux.HandleFunc("GET /api/v1/system/hardware", s.handleSystemHardware)
	mux.HandleFunc("GET /api/v1/system/version", s.handleSystemVersion)
	mux.HandleFunc("GET /api/v1/system/update/check", s.handleUpdateCheck)
	mux.HandleFunc("POST /api/v1/system/update/apply", s.handleUpdateApply)
	mux.HandleFunc("POST /api/v1/system/power", s.handleSystemPower)
	mux.HandleFunc("GET /api/v1/system/status", s.handleSystemStatus)
	mux.HandleFunc("GET /api/v1/system/backup", s.handleBackupBundle)
	mux.HandleFunc("POST /api/v1/system/restore", s.handleRestoreBundle)
	mux.HandleFunc("PUT /api/v1/system/ha", s.handleUpdateHA)
	mux.HandleFunc("PUT /api/v1/system/controller", s.handleUpdateController)
	mux.HandleFunc("GET /api/v1/system/node-status", s.handleNodeStatus)
	mux.HandleFunc("GET /api/v1/monitor/overview", s.handleMonitorOverview)
	mux.HandleFunc("GET /api/v1/monitor/conntrack", s.handleMonitorConntrack)
	mux.HandleFunc("GET /api/v1/monitor/firewall-logs", s.handleMonitorFirewallLogs)
	mux.HandleFunc("GET /api/v1/monitor/listening-ports", s.handleListeningPorts)
	mux.HandleFunc("GET /api/v1/monitor/ws", s.handleMonitorWS)
	mux.HandleFunc("POST /api/v1/diagnostics", s.handleDiagnostics)
	mux.HandleFunc("PUT /api/v1/vpn/wireguard", s.handleUpdateWireGuard)
	mux.HandleFunc("POST /api/v1/vpn/wireguard/keygen", s.handleWGKeygen)
	mux.HandleFunc("POST /api/v1/vpn/wireguard/client", s.handleWGProvisionClient)
	mux.HandleFunc("DELETE /api/v1/vpn/wireguard/peers/{name}", s.handleDeleteWGPeer)
	mux.HandleFunc("PUT /api/v1/vpn/ipsec", s.handleUpdateIPsec)
	mux.HandleFunc("POST /api/v1/policies", s.handleAddPolicy)
	mux.HandleFunc("PUT /api/v1/policies/{id}/toggle", s.handleTogglePolicy)
	mux.HandleFunc("DELETE /api/v1/policies/{id}", s.handleDeletePolicy)
	mux.HandleFunc("POST /api/v1/nat", s.handleAddNAT)
	mux.HandleFunc("PUT /api/v1/nat/{id}/toggle", s.handleToggleNAT)
	mux.HandleFunc("DELETE /api/v1/nat/{id}", s.handleDeleteNAT)
	mux.HandleFunc("POST /api/v1/routes", s.handleAddRoute)
	mux.HandleFunc("DELETE /api/v1/routes/{id}", s.handleDeleteRoute)
	mux.HandleFunc("POST /api/v1/routing/policy", s.handleAddPolicyRoute)
	mux.HandleFunc("DELETE /api/v1/routing/policy/{id}", s.handleDeletePolicyRoute)
	mux.HandleFunc("GET /api/v1/network/multiwan", s.handleMultiWANStatus)
	mux.HandleFunc("GET /api/v1/services/dhcp/leases", s.handleDHCPLeases)
	mux.HandleFunc("PUT /api/v1/services/dhcp/{interface_id}", s.handleUpsertDHCPPool)
	mux.HandleFunc("DELETE /api/v1/services/dhcp/{interface_id}", s.handleDeleteDHCPPool)
	mux.HandleFunc("PUT /api/v1/services/dns", s.handleUpdateDNS)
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
		if os.IsNotExist(err) {
			writeJSON(w, http.StatusOK, map[string]any{"nics": []discovery.PhysicalNIC{}})
			return
		}
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	if nics == nil {
		nics = []discovery.PhysicalNIC{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"nics": nics})
}

func (s *Server) handleGetConfig(w http.ResponseWriter, r *http.Request) {
	s.mu.RLock()
	out := s.cfg.Clone()
	s.mu.RUnlock()

	if p, ok := auth.PrincipalFromContext(r.Context()); ok && p.Role == auth.RoleViewer {
		redactViewerSecrets(out)
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) handleExportConfig(w http.ResponseWriter, r *http.Request) {
	s.mu.RLock()
	out := s.cfg.Clone()
	s.mu.RUnlock()

	if p, ok := auth.PrincipalFromContext(r.Context()); ok && p.Role == auth.RoleViewer {
		redactViewerSecrets(out)
	}
	w.Header().Set("Content-Disposition", `attachment; filename="gateos-config.json"`)
	writeJSON(w, http.StatusOK, out)
}

func redactViewerSecrets(cfg *config.Config) {
	if cfg.WireGuard.PrivateKey != "" {
		cfg.WireGuard.PrivateKey = "[REDACTED]"
	}
	if cfg.System.SNMP.Community != "" {
		cfg.System.SNMP.Community = "[REDACTED]"
	}
	for i := range cfg.IPsec.Tunnels {
		if cfg.IPsec.Tunnels[i].PSK != "" {
			cfg.IPsec.Tunnels[i].PSK = "[REDACTED]"
		}
	}
}

func (s *Server) handleImportConfig(w http.ResponseWriter, r *http.Request) {
	var imported config.Config
	if err := json.NewDecoder(r.Body).Decode(&imported); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid json payload"})
		return
	}
	discovery.SyncVLANNames(&imported)
	if err := renderer.ValidateFirewall(&imported); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	s.cfg = &imported
	if err := s.saveStagedLocked(); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	s.recordAudit(r, "config.import", "system", "success", fmt.Sprintf("interfaces=%d policies=%d routes=%d", len(imported.Interfaces), len(imported.Policies), len(imported.Routes)))
	writeJSON(w, http.StatusOK, map[string]any{
		"imported":   true,
		"interfaces": len(imported.Interfaces),
		"policies":   len(imported.Policies),
		"routes":     len(imported.Routes),
	})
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
		"swanctl_conf":    renderer.RenderIPsec(s.cfg),
		"suricata_conf":   renderer.RenderIDS(s.cfg),
		"keepalived_conf": renderer.RenderKeepalived(s.cfg),
	})
}

func (s *Server) handleApply(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	prev := s.lastSaved.Clone()
	curr := s.cfg.Clone()
	s.mu.Unlock()

	st, err := s.execMgr.Apply(prev, curr)
	if err != nil {
		s.recordAudit(r, "config.apply", "system", "failed", err.Error())
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	s.recordAudit(r, "config.apply", "system", "success", "pending confirmation")
	writeJSON(w, http.StatusOK, st)
}

func (s *Server) handleConfirm(w http.ResponseWriter, r *http.Request) {
	st := s.execMgr.Confirm()
	s.mu.Lock()
	s.lastSaved = s.cfg.Clone()
	if s.configPath != "" {
		_ = config.Save(s.configPath, s.lastSaved)
		_ = os.Remove(s.stagedPath())
	}
	s.mu.Unlock()
	s.recordAudit(r, "config.confirm", "system", "success", "committed")
	writeJSON(w, http.StatusOK, st)
}

func (s *Server) handleRollback(w http.ResponseWriter, r *http.Request) {
	st, err := s.execMgr.Rollback()
	if err != nil {
		s.recordAudit(r, "config.rollback", "system", "failed", err.Error())
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	s.mu.Lock()
	s.cfg = s.lastSaved.Clone()
	if s.configPath != "" {
		_ = os.Remove(s.stagedPath())
	}
	s.mu.Unlock()
	s.recordAudit(r, "config.rollback", "system", "success", "restored")
	writeJSON(w, http.StatusOK, st)
}

func (s *Server) handleStatus(w http.ResponseWriter, _ *http.Request) {
	st := s.execMgr.Status()
	s.mu.RLock()
	hasStaged := configChecksum(s.cfg) != configChecksum(s.lastSaved)
	s.mu.RUnlock()
	writeJSON(w, http.StatusOK, map[string]any{
		"pending_confirm":    st.PendingConfirm,
		"remaining_sec":      st.RemainingSec,
		"last_applied_at":    st.LastAppliedAt,
		"dry_run_platform":   st.DryRunPlatform,
		"has_staged_changes": hasStaged,
	})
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

	candidate := s.cfg.Clone()
	for i := range candidate.Interfaces {
		if candidate.Interfaces[i].ID == id {
			if patch.MAC != "" {
				if candidate.Interfaces[i].VLANID > 0 {
					writeJSON(w, http.StatusBadRequest, map[string]string{"error": "cannot bind physical MAC to a VLAN interface"})
					return
				}
				hw, err := net.ParseMAC(patch.MAC)
				if err != nil {
					writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid mac address"})
					return
				}
				candidate.Interfaces[i].MAC = strings.ToLower(hw.String())
				if s.sysfsPath != "" {
					if nics, err := discovery.ScanNICs(s.sysfsPath); err == nil {
						for _, nic := range nics {
							if nic.MAC == candidate.Interfaces[i].MAC {
								candidate.Interfaces[i].OSName = nic.OSName
								candidate.Interfaces[i].Driver = nic.Driver
								break
							}
						}
					}
				}
			}
			if patch.OSName != "" && candidate.Interfaces[i].VLANID == 0 {
				candidate.Interfaces[i].OSName = patch.OSName
			}
			if patch.MTU > 0 {
				candidate.Interfaces[i].MTU = patch.MTU
			}
			if patch.WANPriority > 0 {
				candidate.Interfaces[i].WANPriority = patch.WANPriority
			}
			if patch.WANWeight > 0 {
				candidate.Interfaces[i].WANWeight = patch.WANWeight
			}
			if patch.Zone != "" {
				candidate.Interfaces[i].Zone = patch.Zone
			}
			if patch.Mode != "" {
				candidate.Interfaces[i].Mode = patch.Mode
				if patch.Mode == config.ModeDHCP || patch.Mode == config.ModeDisabled || patch.Mode == config.ModePPPoE {
					candidate.Interfaces[i].IPCIDR = ""
					candidate.Interfaces[i].Gateway = ""
				}
			}
			if patch.IPCIDR != "" {
				candidate.Interfaces[i].IPCIDR = patch.IPCIDR
			}
			if patch.Gateway != "" {
				candidate.Interfaces[i].Gateway = patch.Gateway
			}
			discovery.SyncVLANNames(candidate)
			if err := renderer.ValidateFirewall(candidate); err != nil {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
				return
			}
			s.cfg = candidate
			if err := s.saveStagedLocked(); err != nil {
				writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
				return
			}
			s.recordAudit(r, "interface.update", id, "success", fmt.Sprintf("zone=%s mode=%s", s.cfg.Interfaces[i].Zone, s.cfg.Interfaces[i].Mode))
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
	candidate := s.cfg.Clone()
	candidate.Interfaces = append(candidate.Interfaces, vlan)
	if err := renderer.ValidateFirewall(candidate); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	s.cfg = candidate

	if err := s.saveStagedLocked(); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	s.recordAudit(r, "vlan.create", vlanLogicalID, "success", fmt.Sprintf("zone=%s", vlan.Zone))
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
	if err := s.saveStagedLocked(); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	s.recordAudit(r, "security.filter.update", "threat_filter", "success", fmt.Sprintf("enabled=%v", tf.Enabled))
	writeJSON(w, http.StatusOK, s.cfg.ThreatFilter)
}

func (s *Server) handleGetFeeds(w http.ResponseWriter, _ *http.Request) {
	if s.feedUpdater == nil {
		writeJSON(w, http.StatusOK, map[string]any{"feeds": []any{}})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"feeds": s.feedUpdater.LoadStatus()})
}

func (s *Server) handleUpdateFeeds(w http.ResponseWriter, r *http.Request) {
	if s.feedUpdater == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "feed updater not configured"})
		return
	}
	s.mu.RLock()
	curr := s.cfg.Clone()
	s.mu.RUnlock()

	statuses, err := s.feedUpdater.SyncEnabled(curr.ThreatFilter)
	if err != nil {
		s.recordAudit(r, "security.feeds.update", "feeds", "failed", err.Error())
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	if s.execMgr != nil {
		s.execMgr.ReloadThreatSet(curr)
	}
	s.recordAudit(r, "security.feeds.update", "feeds", "success", fmt.Sprintf("synced=%d", len(statuses)))
	writeJSON(w, http.StatusOK, map[string]any{"feeds": statuses})
}

func (s *Server) handleSetup(w http.ResponseWriter, r *http.Request) {
	if s.authMgr == nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "authentication is disabled"})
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
	if err := s.authMgr.SetupAdmin(req.Username, req.Password); err != nil {
		if errors.Is(err, auth.ErrAlreadyConfigured) {
			writeJSON(w, http.StatusConflict, map[string]string{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	tok, principal, ok := s.authMgr.LoginSession(req.Username, req.Password)
	if !ok {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "failed to initialize session"})
		return
	}
	s.setAuthCookies(w, r, tok, principal.CSRFToken)
	s.auditLog.Log(audit.Entry{
		Actor:    principal.Username,
		Role:     string(principal.Role),
		ClientIP: clientIPFromRequest(r),
		Action:   "auth.setup",
		Resource: "auth",
		Outcome:  "success",
	})
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusCreated, map[string]any{
		"authenticated": true,
		"username":      principal.Username,
		"role":          principal.Role,
		"csrf_token":    principal.CSRFToken,
		"mode":          s.authMgr.Mode(),
	})
}

func (s *Server) handleLogin(w http.ResponseWriter, r *http.Request) {
	if s.authMgr == nil {
		writeJSON(w, http.StatusOK, map[string]any{"authenticated": true, "username": "admin", "role": auth.RoleAdmin})
		return
	}
	clientIP := clientIPFromRequest(r)
	if !s.authMgr.AllowLoginAttempt(clientIP) {
		s.auditLog.Log(audit.Entry{
			Actor:    "unknown",
			ClientIP: clientIP,
			Action:   "auth.login",
			Resource: "auth",
			Outcome:  "rate_limited",
		})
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
	tok, principal, ok := s.authMgr.LoginSession(req.Username, req.Password)
	if !ok {
		s.authMgr.RecordFailure(clientIP)
		s.auditLog.Log(audit.Entry{
			Actor:    req.Username,
			ClientIP: clientIP,
			Action:   "auth.login",
			Resource: "auth",
			Outcome:  "failed",
		})
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "invalid username or password"})
		return
	}
	s.authMgr.ClearFailures(clientIP)
	s.setAuthCookies(w, r, tok, principal.CSRFToken)
	s.auditLog.Log(audit.Entry{
		Actor:    principal.Username,
		Role:     string(principal.Role),
		ClientIP: clientIP,
		Action:   "auth.login",
		Resource: "auth",
		Outcome:  "success",
	})
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, map[string]any{
		"authenticated": true,
		"username":      principal.Username,
		"role":          principal.Role,
		"csrf_token":    principal.CSRFToken,
		"mode":          s.authMgr.Mode(),
	})
}

func (s *Server) handleLogout(w http.ResponseWriter, r *http.Request) {
	if s.authMgr != nil {
		if p, _, ok := s.authMgr.AuthenticateRequest(r); ok {
			s.auditLog.Log(audit.Entry{
				Actor:    p.Username,
				Role:     string(p.Role),
				ClientIP: clientIPFromRequest(r),
				Action:   "auth.logout",
				Resource: "auth",
				Outcome:  "success",
			})
		}
		s.authMgr.Logout(auth.ExtractToken(r))
	}
	s.clearAuthCookies(w, r)
	writeJSON(w, http.StatusOK, map[string]bool{"authenticated": false})
}

func (s *Server) handleAuthStatus(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if s.authMgr == nil {
		writeJSON(w, http.StatusOK, map[string]any{
			"enabled":       false,
			"authenticated": true,
			"username":      "admin",
			"role":          auth.RoleAdmin,
			"needs_setup":   false,
		})
		return
	}
	p, _, ok := s.authMgr.AuthenticateRequest(r)
	resp := map[string]any{
		"enabled":       s.authMgr.Enabled(),
		"authenticated": ok,
		"username":      p.Username,
		"mode":          s.authMgr.Mode(),
		"needs_setup":   s.authMgr.NeedsSetup(),
	}
	if ok {
		resp["role"] = p.Role
		resp["csrf_token"] = p.CSRFToken
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleListUsers(w http.ResponseWriter, _ *http.Request) {
	if s.authMgr == nil {
		writeJSON(w, http.StatusOK, map[string]any{"users": []any{}})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"users": s.authMgr.ListUsers()})
}

func (s *Server) handleUpsertUser(w http.ResponseWriter, r *http.Request) {
	if s.authMgr == nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "authentication is disabled"})
		return
	}
	var req struct {
		Username string    `json:"username"`
		Password string    `json:"password"`
		Role     auth.Role `json:"role"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid json payload"})
		return
	}
	user, err := s.authMgr.UpsertUser(req.Username, req.Password, req.Role)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	s.recordAudit(r, "user.upsert", user.Username, "success", "role="+string(user.Role))
	writeJSON(w, http.StatusCreated, user)
}

func (s *Server) handleDeleteUser(w http.ResponseWriter, r *http.Request) {
	if s.authMgr == nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "authentication is disabled"})
		return
	}
	username := r.PathValue("username")
	if err := s.authMgr.DeleteUser(username); err != nil {
		if errors.Is(err, auth.ErrUserNotFound) {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	s.recordAudit(r, "user.delete", username, "success", "")
	writeJSON(w, http.StatusOK, map[string]string{"deleted": username})
}

func (s *Server) handleListAudit(w http.ResponseWriter, r *http.Request) {
	limit := 100
	if raw := r.URL.Query().Get("limit"); raw != "" {
		if n, err := strconv.Atoi(raw); err == nil && n > 0 {
			limit = n
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"entries": s.auditLog.Recent(limit)})
}

func (s *Server) setAuthCookies(w http.ResponseWriter, r *http.Request, token, csrfToken string) {
	secure := isSecureRequest(r)
	http.SetCookie(w, &http.Cookie{
		Name:     auth.SessionCookieName,
		Value:    token,
		Path:     "/",
		HttpOnly: true,
		Secure:   secure,
		SameSite: http.SameSiteStrictMode,
	})
	http.SetCookie(w, &http.Cookie{
		Name:     auth.CSRFCookieName,
		Value:    csrfToken,
		Path:     "/",
		HttpOnly: false,
		Secure:   secure,
		SameSite: http.SameSiteStrictMode,
	})
}

func (s *Server) clearAuthCookies(w http.ResponseWriter, r *http.Request) {
	secure := isSecureRequest(r)
	http.SetCookie(w, &http.Cookie{
		Name:     auth.SessionCookieName,
		Value:    "",
		Path:     "/",
		MaxAge:   -1,
		HttpOnly: true,
		Secure:   secure,
		SameSite: http.SameSiteStrictMode,
	})
	http.SetCookie(w, &http.Cookie{
		Name:     auth.CSRFCookieName,
		Value:    "",
		Path:     "/",
		MaxAge:   -1,
		HttpOnly: false,
		Secure:   secure,
		SameSite: http.SameSiteStrictMode,
	})
}

func isSecureRequest(r *http.Request) bool {
	return r.TLS != nil || strings.EqualFold(r.Header.Get("X-Forwarded-Proto"), "https")
}

func (s *Server) recordAudit(r *http.Request, action, resource, outcome, detail string) {
	if s.auditLog == nil {
		return
	}
	actor := "system"
	role := ""
	if r != nil {
		if p, ok := auth.PrincipalFromContext(r.Context()); ok && p.Username != "" {
			actor = p.Username
			role = string(p.Role)
		}
	}
	s.auditLog.Log(audit.Entry{
		Actor:    actor,
		Role:     role,
		ClientIP: clientIPFromRequest(r),
		Action:   action,
		Resource: resource,
		Outcome:  outcome,
		Detail:   detail,
	})
}

func clientIPFromRequest(r *http.Request) string {
	if r == nil {
		return ""
	}
	ip, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return ip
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
	if err := s.saveStagedLocked(); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	s.recordAudit(r, "system.settings.update", "system", "success", "hostname="+s.cfg.Hostname)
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
	if err := s.saveStagedLocked(); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	s.recordAudit(r, "vpn.wireguard.update", "wg0", "success", fmt.Sprintf("enabled=%v", wg.Enabled))
	writeJSON(w, http.StatusOK, s.cfg.WireGuard)
}

func (s *Server) handleMonitorOverview(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, monitor.Collect())
}

func (s *Server) handleMonitorConntrack(w http.ResponseWriter, r *http.Request) {
	limit := 100
	if raw := r.URL.Query().Get("limit"); raw != "" {
		if n, err := strconv.Atoi(raw); err == nil && n > 0 && n <= 1000 {
			limit = n
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"connections": monitor.CollectConntrack(limit),
	})
}

func (s *Server) handleMonitorFirewallLogs(w http.ResponseWriter, r *http.Request) {
	limit := 100
	if raw := r.URL.Query().Get("limit"); raw != "" {
		if n, err := strconv.Atoi(raw); err == nil && n > 0 && n <= 1000 {
			limit = n
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"logs": monitor.CollectFirewallLogs(limit),
	})
}

func (s *Server) handleListeningPorts(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"ports": monitor.CollectListeningPorts(),
	})
}

func (s *Server) handleSystemStatus(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"version":  version.Version,
		"overview": monitor.Collect(),
		"services": monitor.CollectServiceStatuses(),
	})
}

func (s *Server) handleMonitorWS(w http.ResponseWriter, r *http.Request) {
	key := strings.TrimSpace(r.Header.Get("Sec-WebSocket-Key"))
	if key == "" || !strings.EqualFold(r.Header.Get("Upgrade"), "websocket") {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "websocket upgrade required"})
		return
	}
	hj, ok := w.(http.Hijacker)
	if !ok {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "websocket hijack unsupported"})
		return
	}
	conn, buf, err := hj.Hijack()
	if err != nil {
		return
	}
	defer conn.Close()

	sum := sha1.Sum([]byte(key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"))
	accept := base64.StdEncoding.EncodeToString(sum[:])

	resp := "HTTP/1.1 101 Switching Protocols\r\n" +
		"Upgrade: websocket\r\n" +
		"Connection: Upgrade\r\n" +
		"Sec-WebSocket-Accept: " + accept + "\r\n\r\n"
	if _, err := buf.WriteString(resp); err != nil {
		return
	}
	if err := buf.Flush(); err != nil {
		return
	}

	sendSnapshot := func() error {
		payload := map[string]any{
			"timestamp": time.Now().UTC().Format(time.RFC3339),
			"overview":  monitor.Collect(),
		}
		if s.execMgr != nil {
			payload["apply_status"] = s.execMgr.Status()
		}
		data, err := json.Marshal(payload)
		if err != nil {
			return err
		}
		_ = conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
		return writeWSFrame(conn, 0x1, data)
	}

	if err := sendSnapshot(); err != nil {
		return
	}

	// Drain client frames/close in a goroutine so disconnect is detected immediately.
	closed := make(chan struct{})
	go func() {
		defer close(closed)
		tmp := make([]byte, 256)
		for {
			if _, err := conn.Read(tmp); err != nil {
				return
			}
		}
	}()

	ticker := time.NewTicker(2 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-r.Context().Done():
			return
		case <-closed:
			return
		case <-ticker.C:
			if err := sendSnapshot(); err != nil {
				return
			}
		}
	}
}

func writeWSFrame(conn net.Conn, opcode byte, payload []byte) error {
	var header []byte
	n := len(payload)
	switch {
	case n <= 125:
		header = []byte{0x80 | opcode, byte(n)}
	case n <= 65535:
		header = make([]byte, 4)
		header[0] = 0x80 | opcode
		header[1] = 126
		binary.BigEndian.PutUint16(header[2:], uint16(n))
	default:
		header = make([]byte, 10)
		header[0] = 0x80 | opcode
		header[1] = 127
		binary.BigEndian.PutUint64(header[2:], uint64(n))
	}
	if _, err := conn.Write(header); err != nil {
		return err
	}
	_, err := conn.Write(payload)
	return err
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

func (s *Server) handleWGKeygen(w http.ResponseWriter, r *http.Request) {
	kp, err := vpn.GenerateKeyPair()
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	s.mu.Lock()
	s.cfg.WireGuard.PrivateKey = kp.PrivateKey
	err = s.saveStagedLocked()
	s.mu.Unlock()
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	s.recordAudit(r, "vpn.wireguard.keygen", "wg0", "success", "")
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
	if err := s.saveStagedLocked(); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	s.recordAudit(r, "vpn.wireguard.peer.add", req.Name, "success", allowed)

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
	p.Protocol = strings.ToLower(strings.TrimSpace(p.Protocol))
	if p.Protocol == "" {
		p.Protocol = "any"
	}
	p.Action = strings.ToLower(strings.TrimSpace(p.Action))

	s.mu.Lock()
	defer s.mu.Unlock()

	candidate := s.cfg.Clone()
	maxID := 0
	for _, existing := range candidate.Policies {
		if existing.ID > maxID {
			maxID = existing.ID
		}
	}
	if p.ID == 0 {
		p.ID = maxID + 1
	}
	if p.Priority == 0 {
		p.Priority = (len(candidate.Policies) + 1) * 100
	}
	candidate.Policies = append(candidate.Policies, p)
	if err := renderer.ValidateFirewall(candidate); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	s.cfg = candidate

	if err := s.saveStagedLocked(); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	s.recordAudit(r, "policy.add", fmt.Sprintf("%d", p.ID), "success", p.Name)
	writeJSON(w, http.StatusCreated, p)
}

func (s *Server) handleAddNAT(w http.ResponseWriter, r *http.Request) {
	var nat config.NATRule
	if err := json.NewDecoder(r.Body).Decode(&nat); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid json payload"})
		return
	}
	nat.Protocol = strings.ToLower(strings.TrimSpace(nat.Protocol))

	s.mu.Lock()
	defer s.mu.Unlock()

	candidate := s.cfg.Clone()
	maxID := 0
	for _, existing := range candidate.NATRules {
		if existing.ID > maxID {
			maxID = existing.ID
		}
	}
	if nat.ID == 0 {
		nat.ID = maxID + 1
	}
	candidate.NATRules = append(candidate.NATRules, nat)
	if err := renderer.ValidateFirewall(candidate); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	s.cfg = candidate

	if err := s.saveStagedLocked(); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	s.recordAudit(r, "nat.add", fmt.Sprintf("%d", nat.ID), "success", nat.Name)
	writeJSON(w, http.StatusCreated, nat)
}

func (s *Server) handleDeleteInterface(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	s.mu.Lock()
	defer s.mu.Unlock()
	candidate := s.cfg.Clone()
	for i, iface := range candidate.Interfaces {
		if iface.ID == id {
			if iface.VLANID == 0 {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": "physical ports cannot be deleted"})
				return
			}
			candidate.Interfaces = append(candidate.Interfaces[:i], candidate.Interfaces[i+1:]...)
			if err := renderer.ValidateFirewall(candidate); err != nil {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
				return
			}
			s.cfg = candidate
			if err := s.saveStagedLocked(); err != nil {
				writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
				return
			}
			s.recordAudit(r, "interface.delete", id, "success", "")
			writeJSON(w, http.StatusOK, map[string]string{"deleted": id})
			return
		}
	}
	writeJSON(w, http.StatusNotFound, map[string]string{"error": "interface not found"})
}

func (s *Server) handleTogglePolicy(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.Atoi(r.PathValue("id"))
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid policy id"})
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := range s.cfg.Policies {
		if s.cfg.Policies[i].ID == id {
			s.cfg.Policies[i].Enabled = !s.cfg.Policies[i].Enabled
			if err := s.saveStagedLocked(); err != nil {
				writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
				return
			}
			state := "disabled"
			if s.cfg.Policies[i].Enabled {
				state = "enabled"
			}
			s.recordAudit(r, "policy.toggle", fmt.Sprintf("%d", id), "success", s.cfg.Policies[i].Name+" -> "+state)
			writeJSON(w, http.StatusOK, s.cfg.Policies[i])
			return
		}
	}
	writeJSON(w, http.StatusNotFound, map[string]string{"error": "policy not found"})
}

func (s *Server) handleToggleNAT(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.Atoi(r.PathValue("id"))
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid nat id"})
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := range s.cfg.NATRules {
		if s.cfg.NATRules[i].ID == id {
			s.cfg.NATRules[i].Enabled = !s.cfg.NATRules[i].Enabled
			if err := s.saveStagedLocked(); err != nil {
				writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
				return
			}
			state := "disabled"
			if s.cfg.NATRules[i].Enabled {
				state = "enabled"
			}
			s.recordAudit(r, "nat.toggle", fmt.Sprintf("%d", id), "success", s.cfg.NATRules[i].Name+" -> "+state)
			writeJSON(w, http.StatusOK, s.cfg.NATRules[i])
			return
		}
	}
	writeJSON(w, http.StatusNotFound, map[string]string{"error": "nat rule not found"})
}

func (s *Server) handleSystemPower(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Action string `json:"action"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid json"})
		return
	}
	var sysCmd string
	switch strings.ToLower(strings.TrimSpace(body.Action)) {
	case "reboot":
		sysCmd = "reboot"
	case "shutdown", "poweroff":
		sysCmd = "poweroff"
	default:
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "action must be reboot or shutdown"})
		return
	}
	s.recordAudit(r, "system.power", sysCmd, "success", "scheduled "+sysCmd)
	writeJSON(w, http.StatusOK, map[string]string{
		"status":  sysCmd,
		"message": "Appliance " + sysCmd + " initiated...",
	})
	go func() {
		time.Sleep(500 * time.Millisecond)
		_ = exec.Command("systemctl", sysCmd).Run()
	}()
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
			if err := s.saveStagedLocked(); err != nil {
				writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
				return
			}
			s.recordAudit(r, "policy.delete", fmt.Sprintf("%d", id), "success", p.Name)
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
			if err := s.saveStagedLocked(); err != nil {
				writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
				return
			}
			s.recordAudit(r, "nat.delete", fmt.Sprintf("%d", id), "success", n.Name)
			writeJSON(w, http.StatusOK, map[string]int{"deleted": id})
			return
		}
	}
	writeJSON(w, http.StatusNotFound, map[string]string{"error": "nat rule not found"})
}

func (s *Server) handleAddRoute(w http.ResponseWriter, r *http.Request) {
	var rt config.StaticRoute
	if err := json.NewDecoder(r.Body).Decode(&rt); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid json payload"})
		return
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	candidate := s.cfg.Clone()
	maxID := 0
	for _, existing := range candidate.Routes {
		if existing.ID > maxID {
			maxID = existing.ID
		}
	}
	if rt.ID == 0 {
		rt.ID = maxID + 1
	}
	candidate.Routes = append(candidate.Routes, rt)
	if err := renderer.ValidateFirewall(candidate); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	s.cfg = candidate

	if err := s.saveStagedLocked(); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	s.recordAudit(r, "route.add", fmt.Sprintf("%d", rt.ID), "success", rt.Destination+" via "+rt.Gateway)
	writeJSON(w, http.StatusCreated, rt)
}

func (s *Server) handleDeleteRoute(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.Atoi(r.PathValue("id"))
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid route id"})
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for i, rt := range s.cfg.Routes {
		if rt.ID == id {
			s.cfg.Routes = append(s.cfg.Routes[:i], s.cfg.Routes[i+1:]...)
			if err := s.saveStagedLocked(); err != nil {
				writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
				return
			}
			s.recordAudit(r, "route.delete", fmt.Sprintf("%d", id), "success", rt.Destination)
			writeJSON(w, http.StatusOK, map[string]int{"deleted": id})
			return
		}
	}
	writeJSON(w, http.StatusNotFound, map[string]string{"error": "route not found"})
}

func (s *Server) handleUpsertDHCPPool(w http.ResponseWriter, r *http.Request) {
	ifaceID := r.PathValue("interface_id")
	var pool config.DHCPPool
	if err := json.NewDecoder(r.Body).Decode(&pool); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid json payload"})
		return
	}
	pool.InterfaceID = ifaceID

	s.mu.Lock()
	defer s.mu.Unlock()

	candidate := s.cfg.Clone()
	replaced := false
	for i := range candidate.DHCPPools {
		if candidate.DHCPPools[i].InterfaceID == ifaceID {
			candidate.DHCPPools[i] = pool
			replaced = true
			break
		}
	}
	if !replaced {
		candidate.DHCPPools = append(candidate.DHCPPools, pool)
	}
	if err := renderer.ValidateFirewall(candidate); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	s.cfg = candidate
	if err := s.saveStagedLocked(); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	s.recordAudit(r, "dhcp.pool.upsert", ifaceID, "success", fmt.Sprintf("enabled=%v", pool.Enabled))
	writeJSON(w, http.StatusOK, pool)
}

func (s *Server) handleDeleteDHCPPool(w http.ResponseWriter, r *http.Request) {
	ifaceID := r.PathValue("interface_id")
	s.mu.Lock()
	defer s.mu.Unlock()

	for i, pool := range s.cfg.DHCPPools {
		if pool.InterfaceID == ifaceID {
			s.cfg.DHCPPools = append(s.cfg.DHCPPools[:i], s.cfg.DHCPPools[i+1:]...)
			if err := s.saveStagedLocked(); err != nil {
				writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
				return
			}
			s.recordAudit(r, "dhcp.pool.delete", ifaceID, "success", "")
			writeJSON(w, http.StatusOK, map[string]string{"deleted": ifaceID})
			return
		}
	}
	writeJSON(w, http.StatusNotFound, map[string]string{"error": "dhcp pool not found"})
}

func (s *Server) handleUpdateDNS(w http.ResponseWriter, r *http.Request) {
	var dns config.DNSConfig
	if err := json.NewDecoder(r.Body).Decode(&dns); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid json payload"})
		return
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	candidate := s.cfg.Clone()
	candidate.DNS = dns
	if err := renderer.ValidateFirewall(candidate); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	s.cfg = candidate
	if err := s.saveStagedLocked(); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	s.recordAudit(r, "dns.update", "dns", "success", "domain="+dns.LocalDomain)
	writeJSON(w, http.StatusOK, s.cfg.DNS)
}

func (s *Server) handleMultiWANStatus(w http.ResponseWriter, _ *http.Request) {
	type wanMember struct {
		ID           string               `json:"id"`
		OSName       string               `json:"os_name"`
		Mode         config.InterfaceMode `json:"mode"`
		Gateway      string               `json:"gateway,omitempty"`
		WANPriority  int                  `json:"wan_priority"`
		WANWeight    int                  `json:"wan_weight"`
		OperState    string               `json:"oper_state"`
		LinkDetected bool                 `json:"link_detected"`
	}

	nicByMAC := make(map[string]discovery.PhysicalNIC)
	nicByName := make(map[string]discovery.PhysicalNIC)
	if s.sysfsPath != "" {
		if nics, err := discovery.ScanNICs(s.sysfsPath); err == nil {
			for _, n := range nics {
				nicByMAC[n.MAC] = n
				nicByName[n.OSName] = n
			}
		}
	}

	s.mu.RLock()
	ifaces := append([]config.Interface(nil), s.cfg.Interfaces...)
	s.mu.RUnlock()

	members := make([]wanMember, 0)
	for _, iface := range ifaces {
		if iface.Zone != "WAN" || iface.Mode == config.ModeDisabled {
			continue
		}
		prio := iface.WANPriority
		if prio == 0 {
			prio = 1
		}
		weight := iface.WANWeight
		if weight == 0 {
			weight = 1
		}
		operState := "unknown"
		link := false
		if nic, ok := nicByMAC[strings.ToLower(iface.MAC)]; ok {
			operState = nic.OperState
			link = nic.LinkDetected
		} else if nic, ok := nicByName[iface.OSName]; ok {
			operState = nic.OperState
			link = nic.LinkDetected
		}
		members = append(members, wanMember{
			ID:           iface.ID,
			OSName:       iface.OSName,
			Mode:         iface.Mode,
			Gateway:      iface.Gateway,
			WANPriority:  prio,
			WANWeight:    weight,
			OperState:    operState,
			LinkDetected: link,
		})
	}

	sort.Slice(members, func(i, j int) bool {
		if members[i].WANPriority != members[j].WANPriority {
			return members[i].WANPriority < members[j].WANPriority
		}
		return members[i].ID < members[j].ID
	})

	writeJSON(w, http.StatusOK, map[string]any{"wan_members": members})
}

func (s *Server) handleAddPolicyRoute(w http.ResponseWriter, r *http.Request) {
	var pr config.PolicyRoute
	if err := json.NewDecoder(r.Body).Decode(&pr); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid json payload"})
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	candidate := s.cfg.Clone()
	maxID := 0
	for _, existing := range candidate.PolicyRoutes {
		if existing.ID > maxID {
			maxID = existing.ID
		}
	}
	if pr.ID == 0 {
		pr.ID = maxID + 1
	}
	if pr.Priority == 0 {
		pr.Priority = 100 + len(candidate.PolicyRoutes)*10
	}
	candidate.PolicyRoutes = append(candidate.PolicyRoutes, pr)
	if err := renderer.ValidateFirewall(candidate); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	s.cfg = candidate
	if err := s.saveStagedLocked(); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	s.recordAudit(r, "routing.policy.add", fmt.Sprintf("%d", pr.ID), "success", fmt.Sprintf("table=%d via=%s", pr.Table, pr.Gateway))
	writeJSON(w, http.StatusCreated, pr)
}

func (s *Server) handleDeletePolicyRoute(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.Atoi(r.PathValue("id"))
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid policy route id"})
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for i, pr := range s.cfg.PolicyRoutes {
		if pr.ID == id {
			s.cfg.PolicyRoutes = append(s.cfg.PolicyRoutes[:i], s.cfg.PolicyRoutes[i+1:]...)
			if err := s.saveStagedLocked(); err != nil {
				writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
				return
			}
			s.recordAudit(r, "routing.policy.delete", fmt.Sprintf("%d", id), "success", pr.Name)
			writeJSON(w, http.StatusOK, map[string]int{"deleted": id})
			return
		}
	}
	writeJSON(w, http.StatusNotFound, map[string]string{"error": "policy route not found"})
}

func (s *Server) handleUpdateIPsec(w http.ResponseWriter, r *http.Request) {
	var ipsec config.IPsecConfig
	if err := json.NewDecoder(r.Body).Decode(&ipsec); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid json payload"})
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	candidate := s.cfg.Clone()
	candidate.IPsec = ipsec
	if err := renderer.ValidateFirewall(candidate); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	s.cfg = candidate
	if err := s.saveStagedLocked(); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	s.recordAudit(r, "vpn.ipsec.update", "ipsec", "success", fmt.Sprintf("enabled=%v tunnels=%d", ipsec.Enabled, len(ipsec.Tunnels)))
	writeJSON(w, http.StatusOK, s.cfg.IPsec)
}

func (s *Server) handleUpdateIDS(w http.ResponseWriter, r *http.Request) {
	var ids config.IDSConfig
	if err := json.NewDecoder(r.Body).Decode(&ids); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid json payload"})
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	candidate := s.cfg.Clone()
	candidate.IDS = ids
	if err := renderer.ValidateFirewall(candidate); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	s.cfg = candidate
	if err := s.saveStagedLocked(); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	s.recordAudit(r, "security.ids.update", "suricata", "success", fmt.Sprintf("enabled=%v mode=%s", ids.Enabled, ids.Mode))
	writeJSON(w, http.StatusOK, s.cfg.IDS)
}

func (s *Server) handleSecurityEvents(w http.ResponseWriter, r *http.Request) {
	limit := 100
	if raw := r.URL.Query().Get("limit"); raw != "" {
		if n, err := strconv.Atoi(raw); err == nil && n > 0 && n <= 1000 {
			limit = n
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"events": monitor.CollectSecurityEvents(limit),
	})
}

type backupBundle struct {
	Version   string         `json:"version"`
	CreatedAt string         `json:"created_at"`
	Hostname  string         `json:"hostname"`
	SHA256    string         `json:"sha256"`
	Config    *config.Config `json:"config"`
}

func configChecksum(cfg *config.Config) string {
	b, _ := json.Marshal(cfg)
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func (s *Server) handleSystemHardware(w http.ResponseWriter, _ *http.Request) {
	nics, _ := discovery.ScanNICs(s.sysfsPath)
	if nics == nil {
		nics = []discovery.PhysicalNIC{}
	}
	archSupported := runtime.GOARCH == "amd64" || runtime.GOARCH == "arm64"
	writeJSON(w, http.StatusOK, map[string]any{
		"os":             runtime.GOOS,
		"arch":           runtime.GOARCH,
		"cpus":           runtime.NumCPU(),
		"arch_supported": archSupported,
		"nics":           nics,
		"nic_count":      len(nics),
	})
}

func (s *Server) handleSystemVersion(w http.ResponseWriter, _ *http.Request) {
	s.mu.RLock()
	sum := configChecksum(s.cfg)
	cfgHostname := s.cfg.Hostname
	s.mu.RUnlock()
	sys := readLinuxSystemInfo()
	if _, ok := sys["hostname"]; !ok {
		sys["hostname"] = cfgHostname
	}
	sys["product"] = "GateOS"
	sys["version"] = version.Version
	sys["commit"] = version.Commit
	sys["build_date"] = version.BuildDate
	sys["github_repo"] = version.Repo
	sys["go_version"] = runtime.Version()
	sys["os"] = runtime.GOOS
	sys["arch"] = runtime.GOARCH
	sys["cpus"] = runtime.NumCPU()
	sys["config_sha256"] = sum
	writeJSON(w, http.StatusOK, sys)
}

func (s *Server) handleBackupBundle(w http.ResponseWriter, r *http.Request) {
	s.mu.RLock()
	out := s.cfg.Clone()
	s.mu.RUnlock()
	if p, ok := auth.PrincipalFromContext(r.Context()); ok && p.Role == auth.RoleViewer {
		redactViewerSecrets(out)
	}
	bundle := backupBundle{
		Version:   "1",
		CreatedAt: time.Now().UTC().Format(time.RFC3339),
		Hostname:  out.Hostname,
		SHA256:    configChecksum(out),
		Config:    out,
	}
	w.Header().Set("Content-Disposition", `attachment; filename="gateos-backup.json"`)
	writeJSON(w, http.StatusOK, bundle)
}

func (s *Server) handleRestoreBundle(w http.ResponseWriter, r *http.Request) {
	var bundle backupBundle
	if err := json.NewDecoder(r.Body).Decode(&bundle); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid backup bundle json"})
		return
	}
	if bundle.Config == nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "backup bundle missing config"})
		return
	}
	if bundle.SHA256 != "" && !strings.EqualFold(bundle.SHA256, configChecksum(bundle.Config)) {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "backup checksum mismatch"})
		return
	}
	discovery.SyncVLANNames(bundle.Config)
	if err := renderer.ValidateFirewall(bundle.Config); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.cfg = bundle.Config
	if err := s.saveStagedLocked(); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	s.recordAudit(r, "system.backup.restore", bundle.Hostname, "success", "sha256="+configChecksum(bundle.Config))
	writeJSON(w, http.StatusOK, map[string]any{"restored": true, "hostname": bundle.Config.Hostname})
}

func (s *Server) handleUpdateHA(w http.ResponseWriter, r *http.Request) {
	var ha config.HAConfig
	if err := json.NewDecoder(r.Body).Decode(&ha); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid json payload"})
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	candidate := s.cfg.Clone()
	candidate.HA = ha
	if err := renderer.ValidateFirewall(candidate); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	s.cfg = candidate
	if err := s.saveStagedLocked(); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	s.recordAudit(r, "system.ha.update", ha.InterfaceID, "success", fmt.Sprintf("enabled=%v role=%s", ha.Enabled, ha.Role))
	writeJSON(w, http.StatusOK, s.cfg.HA)
}

func (s *Server) handleUpdateController(w http.ResponseWriter, r *http.Request) {
	var ctrl config.ControllerConfig
	if err := json.NewDecoder(r.Body).Decode(&ctrl); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid json payload"})
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.cfg.Controller = ctrl
	if err := s.saveStagedLocked(); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	s.recordAudit(r, "system.controller.update", ctrl.NodeID, "success", fmt.Sprintf("enabled=%v", ctrl.Enabled))
	writeJSON(w, http.StatusOK, s.cfg.Controller)
}

func (s *Server) handleNodeStatus(w http.ResponseWriter, _ *http.Request) {
	s.mu.RLock()
	nodeID := s.cfg.Controller.NodeID
	if nodeID == "" {
		nodeID = s.cfg.Hostname
	}
	hostname := s.cfg.Hostname
	haEnabled := s.cfg.HA.Enabled
	haRole := s.cfg.HA.Role
	ifaceCount := len(s.cfg.Interfaces)
	sum := configChecksum(s.cfg)
	s.mu.RUnlock()

	var pending bool
	if s.execMgr != nil {
		pending = s.execMgr.Status().PendingConfirm
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"node_id":         nodeID,
		"hostname":        hostname,
		"version":         "0.4.0",
		"arch":            runtime.GOARCH,
		"config_sha256":   sum,
		"ha_enabled":      haEnabled,
		"ha_role":         haRole,
		"interfaces":      ifaceCount,
		"pending_confirm": pending,
	})
}

func (s *Server) handleDeleteWGPeer(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	s.mu.Lock()
	defer s.mu.Unlock()
	for i, p := range s.cfg.WireGuard.Peers {
		if p.Name == name {
			s.cfg.WireGuard.Peers = append(s.cfg.WireGuard.Peers[:i], s.cfg.WireGuard.Peers[i+1:]...)
			if err := s.saveStagedLocked(); err != nil {
				writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
				return
			}
			s.recordAudit(r, "vpn.wireguard.peer.delete", name, "success", "")
			writeJSON(w, http.StatusOK, map[string]string{"deleted": name})
			return
		}
	}
	writeJSON(w, http.StatusNotFound, map[string]string{"error": "peer not found"})
}

func (s *Server) stagedPath() string {
	if s.configPath == "" {
		return ""
	}
	return s.configPath + ".staged.json"
}

func (s *Server) saveStagedLocked() error {
	if s.configPath == "" {
		return nil
	}
	return config.Save(s.stagedPath(), s.cfg)
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
