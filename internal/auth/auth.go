package auth

import (
	"bufio"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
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
)

const (
	SessionCookieName = "gateos_session"
	CSRFCookieName    = "gateos_csrf"
	CSRFHeaderName    = "X-CSRF-Token"

	maxFailedAttempts = 5
	rateLimitWindow   = 60 * time.Second
	defaultSessionTTL = 8 * time.Hour
	pbkdf2Iterations  = 100000
)

// Role defines an RBAC authorization level.
type Role string

const (
	RoleAdmin  Role = "admin"
	RoleViewer Role = "viewer"
)

var (
	ErrAlreadyConfigured = errors.New("initial administrator setup already completed")
	ErrUserNotFound      = errors.New("user not found")

	usernameRe = regexp.MustCompile(`^[a-zA-Z0-9._-]{1,64}$`)
)

// AdminGroups and ViewerGroups map Linux system groups to GateOS RBAC roles.
var (
	AdminGroups  = []string{"root", "sudo", "gateos-admin"}
	ViewerGroups = []string{"gateos-viewer"}
)

// Principal represents the authenticated caller attached to a request context.
type Principal struct {
	Username  string `json:"username"`
	Role      Role   `json:"role"`
	CSRFToken string `json:"csrf_token,omitempty"`
}

// UserInfo is the public view of a local GateOS user account (no secrets).
type UserInfo struct {
	Username  string `json:"username"`
	Role      Role   `json:"role"`
	CreatedAt string `json:"created_at"`
}

type storedUser struct {
	Username   string `json:"username"`
	Role       Role   `json:"role"`
	SaltHex    string `json:"salt_hex"`
	HashHex    string `json:"hash_hex"`
	Iterations int    `json:"iterations"`
	CreatedAt  string `json:"created_at"`
}

type session struct {
	Username  string    `json:"username"`
	Role      Role      `json:"role"`
	CSRFToken string    `json:"csrf_token"`
	ExpiresAt time.Time `json:"expires_at"`
}

type failRecord struct {
	count       int
	windowStart time.Time
}

type contextKey struct{}

// Manager handles authentication (Linux PAM, persistent PBKDF2 local users, or explicit dev creds),
// brute-force rate limiting, hashed persistent sessions, CSRF verification, and RBAC.
type Manager struct {
	mu           sync.RWMutex
	enabled      bool
	devUser      string
	devPass      string
	sessionTTL   time.Duration
	usersFile    string
	sessionsFile string
	users        map[string]storedUser
	sessions     map[string]session
	failures     map[string]failRecord
	auditFn      func(actor, role, clientIP, action, resource, outcome, detail string)
}

// NewManager creates an auth manager. Empty devPass disables any hardcoded default password,
// requiring either Linux PAM or initial setup via SetupAdmin.
func NewManager(enabled bool, devUser, devPass string) *Manager {
	if devUser == "" {
		devUser = "admin"
	}
	return &Manager{
		enabled:    enabled,
		devUser:    devUser,
		devPass:    devPass,
		sessionTTL: defaultSessionTTL,
		users:      make(map[string]storedUser),
		sessions:   make(map[string]session),
		failures:   make(map[string]failRecord),
	}
}

// SetSessionTTL overrides the session lifetime (defaults to 8h).
func (m *Manager) SetSessionTTL(d time.Duration) {
	if d <= 0 {
		return
	}
	m.mu.Lock()
	m.sessionTTL = d
	m.mu.Unlock()
}

// SetAuditFunc registers a callback for security/auth audit events.
func (m *Manager) SetAuditFunc(fn func(actor, role, clientIP, action, resource, outcome, detail string)) {
	m.mu.Lock()
	m.auditFn = fn
	m.mu.Unlock()
}

// SetUsersFile configures persistent local user storage and loads existing accounts if present.
func (m *Manager) SetUsersFile(path string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.usersFile = path
	if path == "" {
		return nil
	}
	data, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	var list []storedUser
	if err := json.Unmarshal(data, &list); err != nil {
		return err
	}
	loaded := make(map[string]storedUser, len(list))
	for _, u := range list {
		if u.Username != "" {
			loaded[u.Username] = u
		}
	}
	m.users = loaded
	return nil
}

// SetSessionsFile configures persistent session storage and loads non-expired sessions if present.
func (m *Manager) SetSessionsFile(path string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.sessionsFile = path
	if path == "" {
		return nil
	}
	data, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	var raw map[string]session
	if err := json.Unmarshal(data, &raw); err != nil {
		return err
	}
	now := time.Now()
	loaded := make(map[string]session, len(raw))
	for hash, sess := range raw {
		if now.Before(sess.ExpiresAt) && sess.Username != "" {
			if sess.Role == "" {
				sess.Role = RoleAdmin
			}
			loaded[hash] = sess
		}
	}
	m.sessions = loaded
	return nil
}

// Enabled reports whether authentication middleware is active.
func (m *Manager) Enabled() bool {
	return m.enabled
}

// Mode returns the active authentication backend mode.
func (m *Manager) Mode() string {
	if runtime.GOOS == "linux" {
		if _, err := exec.LookPath("pamtester"); err == nil {
			return "linux-pam"
		}
	}
	if m.devPass != "" {
		return "dev-local"
	}
	return "local-users"
}

// NeedsSetup reports whether an initial local administrator account must still be created.
func (m *Manager) NeedsSetup() bool {
	if !m.enabled || m.Mode() == "linux-pam" || m.devPass != "" {
		return false
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	return len(m.users) == 0
}

// SetupAdmin creates the initial administrator account when no local users exist yet.
func (m *Manager) SetupAdmin(username, password string) error {
	username = strings.TrimSpace(username)
	if !usernameRe.MatchString(username) {
		return errors.New("username must be 1-64 alphanumeric, dot, underscore, or hyphen characters")
	}
	if len(password) < 8 {
		return errors.New("password must be at least 8 characters")
	}

	m.mu.Lock()
	defer m.mu.Unlock()

	if !m.enabled || (runtime.GOOS == "linux" && hasPAM()) || m.devPass != "" || len(m.users) > 0 {
		return ErrAlreadyConfigured
	}

	saltHex, hashHex, err := hashPassword(password)
	if err != nil {
		return err
	}
	m.users[username] = storedUser{
		Username:   username,
		Role:       RoleAdmin,
		SaltHex:    saltHex,
		HashHex:    hashHex,
		Iterations: pbkdf2Iterations,
		CreatedAt:  time.Now().UTC().Format(time.RFC3339),
	}
	return m.saveUsersLocked()
}

// ListUsers returns all local or Linux PAM user accounts sorted by username without password hashes.
func (m *Manager) ListUsers() []UserInfo {
	if m.Mode() == "linux-pam" {
		return listLinuxPAMUsers()
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]UserInfo, 0, len(m.users))
	for _, u := range m.users {
		out = append(out, UserInfo{
			Username:  u.Username,
			Role:      u.Role,
			CreatedAt: u.CreatedAt,
		})
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].Username < out[j].Username
	})
	return out
}

func listLinuxPAMUsers() []UserInfo {
	f, err := os.Open("/etc/passwd")
	if err != nil {
		return []UserInfo{}
	}
	defer f.Close()

	var out []UserInfo
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		parts := strings.Split(scanner.Text(), ":")
		if len(parts) < 7 {
			continue
		}
		name := parts[0]
		uid, err := strconv.Atoi(parts[2])
		if err != nil {
			continue
		}
		shell := parts[6]
		if uid != 0 && (uid < 1000 || uid == 65534) {
			continue
		}
		if strings.HasSuffix(shell, "/nologin") || strings.HasSuffix(shell, "/false") {
			continue
		}
		role, ok := pamUserRole(name)
		if !ok {
			continue
		}
		out = append(out, UserInfo{
			Username:  name,
			Role:      role,
			CreatedAt: "linux-pam",
		})
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].Username < out[j].Username
	})
	return out
}

// UpsertUser creates or updates a local or Linux PAM user with RBAC role.
func (m *Manager) UpsertUser(username, password string, role Role) (UserInfo, error) {
	username = strings.TrimSpace(username)
	if !usernameRe.MatchString(username) {
		return UserInfo{}, errors.New("username must be 1-64 alphanumeric, dot, underscore, or hyphen characters")
	}
	if len(password) < 8 {
		return UserInfo{}, errors.New("password must be at least 8 characters")
	}
	if role != RoleAdmin && role != RoleViewer {
		return UserInfo{}, fmt.Errorf("invalid role %q: must be admin or viewer", role)
	}

	if m.Mode() == "linux-pam" {
		return upsertLinuxPAMUser(username, password, role)
	}

	m.mu.Lock()
	defer m.mu.Unlock()

	if existing, ok := m.users[username]; ok && existing.Role == RoleAdmin && role != RoleAdmin {
		if m.countAdminsLocked() <= 1 {
			return UserInfo{}, errors.New("cannot demote the last remaining admin user")
		}
	}

	saltHex, hashHex, err := hashPassword(password)
	if err != nil {
		return UserInfo{}, err
	}
	createdAt := time.Now().UTC().Format(time.RFC3339)
	if existing, ok := m.users[username]; ok && existing.CreatedAt != "" {
		createdAt = existing.CreatedAt
	}
	u := storedUser{
		Username:   username,
		Role:       role,
		SaltHex:    saltHex,
		HashHex:    hashHex,
		Iterations: pbkdf2Iterations,
		CreatedAt:  createdAt,
	}
	m.users[username] = u
	if err := m.saveUsersLocked(); err != nil {
		return UserInfo{}, err
	}
	return UserInfo{Username: u.Username, Role: u.Role, CreatedAt: u.CreatedAt}, nil
}

func upsertLinuxPAMUser(username, password string, role Role) (UserInfo, error) {
	if _, err := exec.Command("id", username).CombinedOutput(); err != nil {
		if out, err := exec.Command("/usr/sbin/useradd", "-m", "-s", "/bin/bash", username).CombinedOutput(); err != nil {
			return UserInfo{}, fmt.Errorf("useradd failed: %v (%s)", err, strings.TrimSpace(string(out)))
		}
	}
	chp := exec.Command("/usr/sbin/chpasswd")
	chp.Stdin = strings.NewReader(username + ":" + password + "\n")
	if out, err := chp.CombinedOutput(); err != nil {
		return UserInfo{}, fmt.Errorf("chpasswd failed: %v (%s)", err, strings.TrimSpace(string(out)))
	}
	_ = exec.Command("/usr/sbin/groupadd", "-f", "gateos-admin").Run()
	_ = exec.Command("/usr/sbin/groupadd", "-f", "gateos-viewer").Run()
	if role == RoleAdmin {
		_ = exec.Command("/usr/sbin/gpasswd", "-d", username, "gateos-viewer").Run()
		if out, err := exec.Command("/usr/sbin/usermod", "-aG", "gateos-admin", username).CombinedOutput(); err != nil {
			return UserInfo{}, fmt.Errorf("usermod failed: %v (%s)", err, strings.TrimSpace(string(out)))
		}
	} else {
		_ = exec.Command("/usr/sbin/gpasswd", "-d", username, "gateos-admin").Run()
		if out, err := exec.Command("/usr/sbin/usermod", "-aG", "gateos-viewer", username).CombinedOutput(); err != nil {
			return UserInfo{}, fmt.Errorf("usermod failed: %v (%s)", err, strings.TrimSpace(string(out)))
		}
	}
	return UserInfo{Username: username, Role: role, CreatedAt: "linux-pam"}, nil
}

// DeleteUser removes a local user and invalidates any active sessions owned by them.
func (m *Manager) DeleteUser(username string) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	u, ok := m.users[username]
	if !ok {
		return ErrUserNotFound
	}
	if u.Role == RoleAdmin && m.countAdminsLocked() <= 1 {
		return errors.New("cannot delete the last remaining admin user")
	}
	delete(m.users, username)
	for hash, sess := range m.sessions {
		if sess.Username == username {
			delete(m.sessions, hash)
		}
	}
	if err := m.saveUsersLocked(); err != nil {
		return err
	}
	return m.saveSessionsLocked()
}

// AllowLoginAttempt checks if clientKey (IP) is within the failed-login rate limit.
func (m *Manager) AllowLoginAttempt(clientKey string) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	rec, ok := m.failures[clientKey]
	if !ok {
		return true
	}
	if time.Since(rec.windowStart) > rateLimitWindow {
		delete(m.failures, clientKey)
		return true
	}
	return rec.count < maxFailedAttempts
}

// RecordFailure increments the failed login counter for clientKey.
func (m *Manager) RecordFailure(clientKey string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	rec, ok := m.failures[clientKey]
	if !ok || time.Since(rec.windowStart) > rateLimitWindow {
		m.failures[clientKey] = failRecord{count: 1, windowStart: time.Now()}
		return
	}
	rec.count++
	m.failures[clientKey] = rec
}

// ClearFailures resets failed login attempts after a successful login.
func (m *Manager) ClearFailures(clientKey string) {
	m.mu.Lock()
	delete(m.failures, clientKey)
	m.mu.Unlock()
}

// LoginSession verifies credentials and returns a raw session token plus the authenticated Principal.
func (m *Manager) LoginSession(username, password string) (string, Principal, bool) {
	role, ok := m.verifyCredentialsRole(username, password)
	if !ok {
		return "", Principal{}, false
	}

	rawToken := randomToken()
	csrf := randomToken()
	tokenHash := sha256Hex(rawToken)

	m.mu.Lock()
	now := time.Now()
	for t, s := range m.sessions {
		if now.After(s.ExpiresAt) {
			delete(m.sessions, t)
		}
	}
	for k, f := range m.failures {
		if now.Sub(f.windowStart) > rateLimitWindow {
			delete(m.failures, k)
		}
	}
	m.sessions[tokenHash] = session{
		Username:  username,
		Role:      role,
		CSRFToken: csrf,
		ExpiresAt: now.Add(m.sessionTTL),
	}
	_ = m.saveSessionsLocked()
	m.mu.Unlock()

	return rawToken, Principal{
		Username:  username,
		Role:      role,
		CSRFToken: csrf,
	}, true
}

// Login verifies credentials and returns a session token.
func (m *Manager) Login(username, password string) (string, bool) {
	tok, _, ok := m.LoginSession(username, password)
	return tok, ok
}

// Logout invalidates a session token.
func (m *Manager) Logout(token string) {
	if token == "" {
		return
	}
	m.mu.Lock()
	delete(m.sessions, sha256Hex(token))
	_ = m.saveSessionsLocked()
	m.mu.Unlock()
}

// AuthenticateRequest extracts and validates a session from cookie or Bearer header.
func (m *Manager) AuthenticateRequest(r *http.Request) (Principal, bool, bool) {
	if !m.enabled {
		return Principal{Username: m.devUser, Role: RoleAdmin}, false, true
	}
	token, viaCookie := extractTokenSource(r)
	if token == "" {
		return Principal{}, false, false
	}
	m.mu.RLock()
	sess, ok := m.sessions[sha256Hex(token)]
	m.mu.RUnlock()
	if !ok || time.Now().After(sess.ExpiresAt) {
		return Principal{}, viaCookie, false
	}
	role := sess.Role
	if role == "" {
		role = RoleAdmin
	}
	return Principal{
		Username:  sess.Username,
		Role:      role,
		CSRFToken: sess.CSRFToken,
	}, viaCookie, true
}

// CheckRequest extracts and validates a session from cookie or Bearer header.
func (m *Manager) CheckRequest(r *http.Request) (string, bool) {
	p, _, ok := m.AuthenticateRequest(r)
	return p.Username, ok
}

// WithPrincipal attaches an authenticated Principal to ctx.
func WithPrincipal(ctx context.Context, p Principal) context.Context {
	return context.WithValue(ctx, contextKey{}, p)
}

// PrincipalFromContext retrieves the authenticated Principal from ctx.
func PrincipalFromContext(ctx context.Context) (Principal, bool) {
	p, ok := ctx.Value(contextKey{}).(Principal)
	return p, ok
}

// Middleware adds security headers and enforces auth, CSRF, and RBAC on API routes.
func (m *Manager) Middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Referrer-Policy", "same-origin")

		if !m.enabled {
			p := Principal{Username: m.devUser, Role: RoleAdmin}
			next.ServeHTTP(w, r.WithContext(WithPrincipal(r.Context(), p)))
			return
		}
		if !strings.HasPrefix(r.URL.Path, "/api/v1/") {
			next.ServeHTTP(w, r)
			return
		}
		if r.URL.Path == "/api/v1/health" ||
			r.URL.Path == "/api/v1/auth/login" ||
			r.URL.Path == "/api/v1/auth/setup" ||
			r.URL.Path == "/api/v1/auth/status" {
			next.ServeHTTP(w, r)
			return
		}

		p, viaCookie, ok := m.AuthenticateRequest(r)
		if !ok {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"error":"authentication required"}`))
			return
		}

		if viaCookie && isMutatingMethod(r.Method) {
			hdr := r.Header.Get(CSRFHeaderName)
			if hdr == "" || p.CSRFToken == "" || subtle.ConstantTimeCompare([]byte(hdr), []byte(p.CSRFToken)) != 1 {
				m.emitAudit(p.Username, string(p.Role), clientIPFromReq(r), "csrf.denied", r.URL.Path, "denied", r.Method)
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusForbidden)
				_, _ = w.Write([]byte(`{"error":"invalid or missing csrf token"}`))
				return
			}
		}

		if requiresAdminRole(r) && p.Role != RoleAdmin {
			m.emitAudit(p.Username, string(p.Role), clientIPFromReq(r), "rbac.denied", r.URL.Path, "denied", r.Method)
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte(`{"error":"insufficient permissions: admin role required"}`))
			return
		}

		next.ServeHTTP(w, r.WithContext(WithPrincipal(r.Context(), p)))
	})
}

// ExtractToken reads the session token from cookie or Authorization Bearer header.
func ExtractToken(r *http.Request) string {
	tok, _ := extractTokenSource(r)
	return tok
}

func extractTokenSource(r *http.Request) (string, bool) {
	if c, err := r.Cookie(SessionCookieName); err == nil && c.Value != "" {
		return c.Value, true
	}
	authz := r.Header.Get("Authorization")
	if strings.HasPrefix(authz, "Bearer ") {
		return strings.TrimSpace(strings.TrimPrefix(authz, "Bearer ")), false
	}
	return "", false
}

func isMutatingMethod(method string) bool {
	return method == http.MethodPost ||
		method == http.MethodPut ||
		method == http.MethodPatch ||
		method == http.MethodDelete
}

func requiresAdminRole(r *http.Request) bool {
	if r.URL.Path == "/api/v1/users" || strings.HasPrefix(r.URL.Path, "/api/v1/users/") {
		return true
	}
	return isMutatingMethod(r.Method) && r.URL.Path != "/api/v1/auth/logout"
}

func (m *Manager) verifyCredentialsRole(username, password string) (Role, bool) {
	if username == "" || password == "" || strings.ContainsAny(username, " \t\r\n") {
		return "", false
	}
	if runtime.GOOS == "linux" {
		if path, err := exec.LookPath("pamtester"); err == nil {
			// PAM is authoritative when present: no dev-password fallback on real appliances.
			cmd := exec.Command(path, "login", username, "authenticate")
			cmd.Stdin = strings.NewReader(password + "\n")
			if cmd.Run() != nil {
				return "", false
			}
			return pamUserRole(username)
		}
	}

	m.mu.RLock()
	u, hasLocal := m.users[username]
	devUser := m.devUser
	devPass := m.devPass
	m.mu.RUnlock()

	if hasLocal {
		if verifyPasswordHash(password, u) {
			return u.Role, true
		}
		return "", false
	}
	if devPass != "" {
		userMatch := subtle.ConstantTimeCompare([]byte(username), []byte(devUser)) == 1
		passMatch := subtle.ConstantTimeCompare([]byte(password), []byte(devPass)) == 1
		if userMatch && passMatch {
			return RoleAdmin, true
		}
	}
	return "", false
}

func hasPAM() bool {
	_, err := exec.LookPath("pamtester")
	return err == nil
}

func pamUserRole(username string) (Role, bool) {
	out, err := exec.Command("id", "-nG", username).Output()
	if err != nil {
		return "", false
	}
	s := string(out)
	if hasAdminGroup(s) {
		return RoleAdmin, true
	}
	if hasGroup(s, ViewerGroups) {
		return RoleViewer, true
	}
	return "", false
}

func hasAdminGroup(idOutput string) bool {
	return hasGroup(idOutput, AdminGroups)
}

func hasGroup(idOutput string, allowedGroups []string) bool {
	for _, g := range strings.Fields(idOutput) {
		for _, allowed := range allowedGroups {
			if g == allowed {
				return true
			}
		}
	}
	return false
}

func (m *Manager) countAdminsLocked() int {
	count := 0
	for _, u := range m.users {
		if u.Role == RoleAdmin {
			count++
		}
	}
	return count
}

func (m *Manager) saveUsersLocked() error {
	if m.usersFile == "" {
		return nil
	}
	list := make([]storedUser, 0, len(m.users))
	for _, u := range m.users {
		list = append(list, u)
	}
	sort.Slice(list, func(i, j int) bool {
		return list[i].Username < list[j].Username
	})
	return writeJSONAtomically(m.usersFile, list)
}

func (m *Manager) saveSessionsLocked() error {
	if m.sessionsFile == "" {
		return nil
	}
	return writeJSONAtomically(m.sessionsFile, m.sessions)
}

func writeJSONAtomically(path string, v any) error {
	if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
		return err
	}
	data, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, 0600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

func (m *Manager) emitAudit(actor, role, clientIP, action, resource, outcome, detail string) {
	m.mu.RLock()
	fn := m.auditFn
	m.mu.RUnlock()
	if fn != nil {
		fn(actor, role, clientIP, action, resource, outcome, detail)
	}
}

func clientIPFromReq(r *http.Request) string {
	ip, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return ip
}

func hashPassword(password string) (saltHex, hashHex string, err error) {
	salt := make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		return "", "", err
	}
	dk := pbkdf2SHA256([]byte(password), salt, pbkdf2Iterations)
	return hex.EncodeToString(salt), hex.EncodeToString(dk), nil
}

func verifyPasswordHash(password string, u storedUser) bool {
	salt, err := hex.DecodeString(u.SaltHex)
	if err != nil || len(salt) == 0 {
		return false
	}
	want, err := hex.DecodeString(u.HashHex)
	if err != nil || len(want) == 0 {
		return false
	}
	iter := u.Iterations
	if iter <= 0 {
		iter = pbkdf2Iterations
	}
	got := pbkdf2SHA256([]byte(password), salt, iter)
	return subtle.ConstantTimeCompare(got, want) == 1
}

// pbkdf2SHA256 derives a 32-byte key using PBKDF2-HMAC-SHA256 (RFC 2898, single block).
func pbkdf2SHA256(password, salt []byte, iterations int) []byte {
	prf := hmac.New(sha256.New, password)
	prf.Write(salt)
	prf.Write([]byte{0, 0, 0, 1})
	u := prf.Sum(nil)
	dk := make([]byte, len(u))
	copy(dk, u)

	for i := 2; i <= iterations; i++ {
		prf.Reset()
		prf.Write(u)
		u = prf.Sum(nil)
		for j := range dk {
			dk[j] ^= u[j]
		}
	}
	return dk
}

func sha256Hex(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

func randomToken() string {
	b := make([]byte, 32)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}
