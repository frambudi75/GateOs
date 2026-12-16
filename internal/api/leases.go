package api

import (
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"
)

// DHCPLease represents an active client lease from dnsmasq.
type DHCPLease struct {
	ExpiresAt    string `json:"expires_at"`
	ExpiresInSec int64  `json:"expires_in_sec"`
	MAC          string `json:"mac"`
	IP           string `json:"ip"`
	Hostname     string `json:"hostname"`
	ClientID     string `json:"client_id,omitempty"`
}

var dnsmasqLeasesPath = "/var/lib/misc/dnsmasq.leases"

func parseDHCPLeases(raw string, now time.Time) []DHCPLease {
	leases := []DHCPLease{}
	for _, line := range strings.Split(raw, "\n") {
		fields := strings.Fields(strings.TrimSpace(line))
		if len(fields) < 4 {
			continue
		}
		expEpoch, err := strconv.ParseInt(fields[0], 10, 64)
		if err != nil {
			continue
		}
		var expAt string
		var expIn int64
		if expEpoch == 0 {
			expAt = "static"
			expIn = -1
		} else {
			t := time.Unix(expEpoch, 0).UTC()
			expAt = t.Format(time.RFC3339)
			expIn = expEpoch - now.Unix()
			if expIn < 0 {
				expIn = 0
			}
		}
		host := fields[3]
		if host == "*" {
			host = "-"
		}
		clientID := ""
		if len(fields) >= 5 && fields[4] != "*" {
			clientID = fields[4]
		}
		leases = append(leases, DHCPLease{
			ExpiresAt:    expAt,
			ExpiresInSec: expIn,
			MAC:          fields[1],
			IP:           fields[2],
			Hostname:     host,
			ClientID:     clientID,
		})
	}
	return leases
}

func (s *Server) handleDHCPLeases(w http.ResponseWriter, _ *http.Request) {
	raw, err := os.ReadFile(dnsmasqLeasesPath)
	if err != nil {
		if os.IsNotExist(err) {
			writeJSON(w, http.StatusOK, map[string]any{"leases": []DHCPLease{}})
			return
		}
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"leases": parseDHCPLeases(string(raw), time.Now())})
}
