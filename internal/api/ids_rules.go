package api

import (
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

const emergingThreatsURL = "https://rules.emergingthreats.net/open/suricata-6.0/emerging-all.rules"

func (s *Server) handleUpdateIDSRules(w http.ResponseWriter, r *http.Request) {
	rulesDir := "/var/lib/suricata/rules"
	if err := os.MkdirAll(rulesDir, 0755); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}

	client := &http.Client{Timeout: 45 * time.Second}
	req, err := http.NewRequest(http.MethodGet, emergingThreatsURL, nil)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	req.Header.Set("User-Agent", "GateOS-IDS-Updater")

	resp, err := client.Do(req)
	if err != nil {
		s.recordAudit(r, "security.ids.rules", "emerging-threats", "failed", err.Error())
		writeJSON(w, http.StatusBadGateway, map[string]string{"error": "download ET rules: " + err.Error()})
		return
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		msg := fmt.Sprintf("ET rules server returned HTTP %d", resp.StatusCode)
		s.recordAudit(r, "security.ids.rules", "emerging-threats", "failed", msg)
		writeJSON(w, http.StatusBadGateway, map[string]string{"error": msg})
		return
	}

	dst := filepath.Join(rulesDir, "suricata.rules")
	tmp, err := os.CreateTemp(rulesDir, "suricata.rules.*")
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	tmpPath := tmp.Name()
	n, err := io.Copy(tmp, io.LimitReader(resp.Body, 64<<20))
	_ = tmp.Close()
	if err != nil || n < 1024 {
		_ = os.Remove(tmpPath)
		msg := "downloaded ruleset invalid or incomplete"
		if err != nil {
			msg = err.Error()
		}
		s.recordAudit(r, "security.ids.rules", "emerging-threats", "failed", msg)
		writeJSON(w, http.StatusBadGateway, map[string]string{"error": msg})
		return
	}
	_ = os.Chmod(tmpPath, 0644)
	if err := os.Rename(tmpPath, dst); err != nil {
		_ = os.Remove(tmpPath)
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}

	// Count active alert/drop rules for feedback.
	raw, _ := os.ReadFile(dst)
	ruleCount := 0
	for _, line := range strings.Split(string(raw), "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "alert ") || strings.HasPrefix(trimmed, "drop ") {
			ruleCount++
		}
	}

	// Reload Suricata if active.
	_ = exec.Command("systemctl", "reload-or-restart", "suricata").Run()
	s.recordAudit(r, "security.ids.rules", "emerging-threats", "success", fmt.Sprintf("rules=%d", ruleCount))
	writeJSON(w, http.StatusOK, map[string]any{
		"rules":   ruleCount,
		"bytes":   n,
		"source":  emergingThreatsURL,
		"message": fmt.Sprintf("Updated Emerging Threats Open ruleset (%d active rules).", ruleCount),
	})
}
