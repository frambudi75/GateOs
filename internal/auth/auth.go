package auth

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"net/http"
	"os/exec"
	"runtime"
	"strings"
	"sync"
	"time"
)

const (
	SessionCookieName = "gateos_session"
	maxFailedAttempts = 5
	rateLimitWindow   = 60 * time.Second
)

type session struct {
	username  string
	expiresAt time.Time
}

type failRecord struct {
	count       int
	windowStart time.Time
}

// Manager handles authentication (Linux PAM/pamtester on Linux, dev fallback on Windows/dev),
// brute-force rate limiting, and in-memory HTTP session management.
type Manager struct {
	mu       sync.RWMutex
	enabled  bool
	devUser  string
	devPass  string
	sessions map[string]session
	failures map[string]failRecord
}

// NewManager creates an auth manager. If devUser/devPass are empty, defaults to admin/gateos.
func NewManager(enabled bool, devUser, devPass string) *Manager {
	if devUser == "" {
		devUser = "admin"
	}
	if devPass == "" {
		devPass = "gateos"
	}
	return &Manager{
		enabled:  enabled,
		devUser:  devUser,
		devPass:  devPass,
		sessions: make(map[string]session),
		failures: make(map[string]failRecord),
	}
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
	return "dev-local"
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

// Login verifies credentials and returns a session token.
func (m *Manager) Login(username, password string) (string, bool) {
	if !m.verifyCredentials(username, password) {
		return "", false
	}
	tok := randomToken()
	m.mu.Lock()
	now := time.Now()
	for t, s := range m.sessions {
		if now.After(s.expiresAt) {
			delete(m.sessions, t)
		}
	}
	for k, f := range m.failures {
		if now.Sub(f.windowStart) > rateLimitWindow {
			delete(m.failures, k)
		}
	}
	m.sessions[tok] = session{
		username:  username,
		expiresAt: time.Now().Add(12 * time.Hour),
	}
	m.mu.Unlock()
	return tok, true
}

// Logout invalidates a session token.
func (m *Manager) Logout(token string) {
	m.mu.Lock()
	delete(m.sessions, token)
	m.mu.Unlock()
}

// CheckRequest extracts and validates a session from cookie or Bearer header.
func (m *Manager) CheckRequest(r *http.Request) (string, bool) {
	if !m.enabled {
		return m.devUser, true
	}
	token := ExtractToken(r)
	if token == "" {
		return "", false
	}
	m.mu.RLock()
	sess, ok := m.sessions[token]
	m.mu.RUnlock()
	if !ok || time.Now().After(sess.expiresAt) {
		return "", false
	}
	return sess.username, true
}

// Middleware adds security headers and protects API routes when auth is enabled.
func (m *Manager) Middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Referrer-Policy", "same-origin")

		if !m.enabled || !strings.HasPrefix(r.URL.Path, "/api/v1/") {
			next.ServeHTTP(w, r)
			return
		}
		if r.URL.Path == "/api/v1/health" ||
			r.URL.Path == "/api/v1/auth/login" ||
			r.URL.Path == "/api/v1/auth/logout" ||
			r.URL.Path == "/api/v1/auth/status" {
			next.ServeHTTP(w, r)
			return
		}
		if _, ok := m.CheckRequest(r); !ok {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"error":"authentication required"}`))
			return
		}
		next.ServeHTTP(w, r)
	})
}

// ExtractToken reads the session token from cookie or Authorization Bearer header.
func ExtractToken(r *http.Request) string {
	if c, err := r.Cookie(SessionCookieName); err == nil && c.Value != "" {
		return c.Value
	}
	authz := r.Header.Get("Authorization")
	if strings.HasPrefix(authz, "Bearer ") {
		return strings.TrimSpace(strings.TrimPrefix(authz, "Bearer "))
	}
	return ""
}

func (m *Manager) verifyCredentials(username, password string) bool {
	if username == "" || password == "" || strings.ContainsAny(username, " \t\r\n") {
		return false
	}
	if runtime.GOOS == "linux" {
		if path, err := exec.LookPath("pamtester"); err == nil {
			// PAM is authoritative when present: no dev-password fallback on real appliances.
			cmd := exec.Command(path, "login", username, "authenticate")
			cmd.Stdin = strings.NewReader(password + "\n")
			return cmd.Run() == nil && isAdminUser(username)
		}
	}
	userMatch := subtle.ConstantTimeCompare([]byte(username), []byte(m.devUser)) == 1
	passMatch := subtle.ConstantTimeCompare([]byte(password), []byte(m.devPass)) == 1
	return userMatch && passMatch
}

// AdminGroups are the Linux groups allowed to manage GateOS.
var AdminGroups = []string{"root", "sudo", "gateos-admin"}

func isAdminUser(username string) bool {
	out, err := exec.Command("id", "-nG", username).Output()
	if err != nil {
		return false
	}
	return hasAdminGroup(string(out))
}

func hasAdminGroup(idOutput string) bool {
	for _, g := range strings.Fields(idOutput) {
		for _, allowed := range AdminGroups {
			if g == allowed {
				return true
			}
		}
	}
	return false
}

func randomToken() string {
	b := make([]byte, 32)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}
