package audit

import (
	"bufio"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

const defaultMaxMemory = 500

// Entry represents a single immutable administrative or security audit event.
type Entry struct {
	Timestamp string `json:"timestamp"`
	Actor     string `json:"actor"`
	Role      string `json:"role,omitempty"`
	ClientIP  string `json:"client_ip,omitempty"`
	Action    string `json:"action"`
	Resource  string `json:"resource,omitempty"`
	Outcome   string `json:"outcome"`
	Detail    string `json:"detail,omitempty"`
}

// Logger writes structured JSONL audit records to disk and retains recent entries in memory.
type Logger struct {
	mu        sync.Mutex
	path      string
	maxMemory int
	entries   []Entry
}

// NewLogger creates an audit logger backed by path (or in-memory only when path is empty).
func NewLogger(path string) *Logger {
	l := &Logger{
		path:      path,
		maxMemory: defaultMaxMemory,
	}
	if path != "" {
		l.loadExisting()
	}
	return l
}

// Log records an audit entry, sanitizing control characters and appending to the JSONL file.
func (l *Logger) Log(e Entry) {
	if l == nil {
		return
	}
	if e.Timestamp == "" {
		e.Timestamp = time.Now().UTC().Format(time.RFC3339)
	}
	e.Timestamp = cleanField(e.Timestamp)
	e.Actor = cleanField(e.Actor)
	e.Role = cleanField(e.Role)
	e.ClientIP = cleanField(e.ClientIP)
	e.Action = cleanField(e.Action)
	e.Resource = cleanField(e.Resource)
	e.Outcome = cleanField(e.Outcome)
	e.Detail = cleanField(e.Detail)

	l.mu.Lock()
	defer l.mu.Unlock()

	l.entries = append(l.entries, e)
	if len(l.entries) > l.maxMemory {
		l.entries = append([]Entry(nil), l.entries[len(l.entries)-l.maxMemory:]...)
	}

	if l.path == "" {
		return
	}
	if err := os.MkdirAll(filepath.Dir(l.path), 0755); err != nil {
		return
	}
	f, err := os.OpenFile(l.path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0600)
	if err != nil {
		return
	}
	defer f.Close()
	line, err := json.Marshal(e)
	if err != nil {
		return
	}
	_, _ = f.Write(append(line, '\n'))
}

// Recent returns up to limit audit entries ordered newest-first.
func (l *Logger) Recent(limit int) []Entry {
	if l == nil {
		return []Entry{}
	}
	if limit <= 0 {
		limit = 100
	}
	if limit > l.maxMemory {
		limit = l.maxMemory
	}

	l.mu.Lock()
	defer l.mu.Unlock()

	n := len(l.entries)
	if n == 0 {
		return []Entry{}
	}
	if limit > n {
		limit = n
	}
	out := make([]Entry, 0, limit)
	for i := n - 1; i >= n-limit; i-- {
		out = append(out, l.entries[i])
	}
	return out
}

func (l *Logger) loadExisting() {
	f, err := os.Open(l.path)
	if err != nil {
		return
	}
	defer f.Close()

	var loaded []Entry
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		var e Entry
		if err := json.Unmarshal([]byte(line), &e); err == nil {
			loaded = append(loaded, e)
		}
	}
	if len(loaded) > l.maxMemory {
		loaded = loaded[len(loaded)-l.maxMemory:]
	}
	l.entries = loaded
}

func cleanField(s string) string {
	s = strings.ReplaceAll(s, "\r", " ")
	s = strings.ReplaceAll(s, "\n", " ")
	return strings.TrimSpace(s)
}
