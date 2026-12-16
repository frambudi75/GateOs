package api

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"

	"gateos/internal/version"
)

type ghReleaseAsset struct {
	Name               string `json:"name"`
	Size               int64  `json:"size"`
	BrowserDownloadURL string `json:"browser_download_url"`
}

type ghRelease struct {
	TagName     string           `json:"tag_name"`
	Name        string           `json:"name"`
	Body        string           `json:"body"`
	Draft       bool             `json:"draft"`
	Prerelease  bool             `json:"prerelease"`
	PublishedAt string           `json:"published_at"`
	HTMLURL     string           `json:"html_url"`
	Assets      []ghReleaseAsset `json:"assets"`
}

type updateCheckResult struct {
	CurrentVersion  string `json:"current_version"`
	LatestVersion   string `json:"latest_version"`
	TagName         string `json:"tag_name"`
	UpdateAvailable bool   `json:"update_available"`
	ReleaseName     string `json:"release_name,omitempty"`
	ReleaseNotes    string `json:"release_notes,omitempty"`
	PublishedAt     string `json:"published_at,omitempty"`
	HTMLURL         string `json:"html_url,omitempty"`
	AssetName       string `json:"asset_name,omitempty"`
	AssetURL        string `json:"asset_url,omitempty"`
	AssetSize       int64  `json:"asset_size,omitempty"`
	SHA256URL       string `json:"sha256_url,omitempty"`
	Message         string `json:"message,omitempty"`
}

var (
	githubAPIBase = "https://api.github.com"
	githubWebBase = "https://github.com"
)

func normalizeVer(v string) string {
	return strings.TrimPrefix(strings.TrimSpace(v), "v")
}

func isNewerVersion(latest, current string) bool {
	l := normalizeVer(latest)
	c := normalizeVer(current)
	if l == "" || l == c {
		return false
	}
	lp := strings.Split(strings.Split(l, "-")[0], ".")
	cp := strings.Split(strings.Split(c, "-")[0], ".")
	for i := 0; i < 3; i++ {
		var lv, cv int
		if i < len(lp) {
			lv, _ = strconv.Atoi(lp[i])
		}
		if i < len(cp) {
			cv, _ = strconv.Atoi(cp[i])
		}
		if lv != cv {
			return lv > cv
		}
	}
	return l != c
}

func fetchLatestGitHubRelease(repo string) (*ghRelease, int, error) {
	url := fmt.Sprintf("%s/repos/%s/releases/latest", strings.TrimRight(githubAPIBase, "/"), repo)
	req, err := http.NewRequest(http.MethodGet, url, nil)
	if err != nil {
		return nil, 0, err
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("User-Agent", "GateOS-Updater/"+version.Version)

	client := &http.Client{Timeout: 15 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return nil, 0, err
	}
	defer resp.Body.Close()

	if resp.StatusCode == http.StatusNotFound {
		return nil, http.StatusNotFound, nil
	}
	if resp.StatusCode == http.StatusForbidden || resp.StatusCode == http.StatusTooManyRequests {
		return fetchLatestGitHubReleaseViaRedirect(repo)
	}
	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return nil, resp.StatusCode, fmt.Errorf("github api %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}

	var rel ghRelease
	if err := json.NewDecoder(resp.Body).Decode(&rel); err != nil {
		return nil, resp.StatusCode, err
	}
	return &rel, http.StatusOK, nil
}

// fetchLatestGitHubReleaseViaRedirect avoids api.github.com rate limits by
// following /releases/latest HTTP 302 Location -> /releases/tag/<tag>.
func fetchLatestGitHubReleaseViaRedirect(repo string) (*ghRelease, int, error) {
	noRedirectClient := &http.Client{
		Timeout: 15 * time.Second,
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	latestURL := fmt.Sprintf("%s/%s/releases/latest", strings.TrimRight(githubWebBase, "/"), repo)
	req, err := http.NewRequest(http.MethodGet, latestURL, nil)
	if err != nil {
		return nil, 0, err
	}
	req.Header.Set("User-Agent", "GateOS-Updater/"+version.Version)

	resp, err := noRedirectClient.Do(req)
	if err != nil {
		return nil, 0, err
	}
	defer resp.Body.Close()

	if resp.StatusCode == http.StatusNotFound {
		return nil, http.StatusNotFound, nil
	}
	loc := resp.Header.Get("Location")
	idx := strings.LastIndex(loc, "/releases/tag/")
	if idx == -1 {
		return nil, http.StatusNotFound, nil
	}
	tag := strings.TrimSpace(loc[idx+len("/releases/tag/"):])
	if tag == "" {
		return nil, http.StatusNotFound, nil
	}

	assetName := fmt.Sprintf("gateosd-%s-%s", runtime.GOOS, runtime.GOARCH)
	dlURL := fmt.Sprintf("%s/%s/releases/download/%s/%s", strings.TrimRight(githubWebBase, "/"), repo, tag, assetName)
	shaURL := fmt.Sprintf("%s/%s/releases/download/%s/checksums.txt", strings.TrimRight(githubWebBase, "/"), repo, tag)

	rel := &ghRelease{
		TagName: tag,
		Name:    "GateOS " + tag,
		HTMLURL: fmt.Sprintf("%s/%s/releases/tag/%s", strings.TrimRight(githubWebBase, "/"), repo, tag),
		Assets:  []ghReleaseAsset{},
	}

	headClient := &http.Client{Timeout: 10 * time.Second}
	if hReq, err := http.NewRequest(http.MethodHead, dlURL, nil); err == nil {
		hReq.Header.Set("User-Agent", "GateOS-Updater/"+version.Version)
		if hResp, err := headClient.Do(hReq); err == nil {
			_ = hResp.Body.Close()
			if hResp.StatusCode == http.StatusOK {
				rel.Assets = append(rel.Assets, ghReleaseAsset{
					Name:               assetName,
					Size:               hResp.ContentLength,
					BrowserDownloadURL: dlURL,
				})
			}
		}
	}
	if sReq, err := http.NewRequest(http.MethodHead, shaURL, nil); err == nil {
		sReq.Header.Set("User-Agent", "GateOS-Updater/"+version.Version)
		if sResp, err := headClient.Do(sReq); err == nil {
			_ = sResp.Body.Close()
			if sResp.StatusCode == http.StatusOK {
				rel.Assets = append(rel.Assets, ghReleaseAsset{
					Name:               "checksums.txt",
					BrowserDownloadURL: shaURL,
				})
			}
		}
	}
	return rel, http.StatusOK, nil
}

func findReleaseAssets(rel *ghRelease, goos, goarch string) (bin *ghReleaseAsset, shaURL string) {
	want := fmt.Sprintf("gateosd-%s-%s", goos, goarch)
	for i := range rel.Assets {
		a := &rel.Assets[i]
		if a.Name == want {
			bin = a
		} else if a.Name == want+".sha256" || a.Name == "checksums.txt" {
			shaURL = a.BrowserDownloadURL
		}
	}
	return bin, shaURL
}

func (s *Server) handleUpdateCheck(w http.ResponseWriter, _ *http.Request) {
	rel, status, err := fetchLatestGitHubRelease(version.Repo)
	if err != nil {
		writeJSON(w, http.StatusBadGateway, map[string]string{"error": err.Error()})
		return
	}
	if status == http.StatusNotFound || rel == nil {
		writeJSON(w, http.StatusOK, updateCheckResult{
			CurrentVersion:  version.Version,
			LatestVersion:   version.Version,
			TagName:         "v" + normalizeVer(version.Version),
			UpdateAvailable: false,
			Message:         "No published GitHub releases found yet for " + version.Repo,
		})
		return
	}

	binAsset, shaURL := findReleaseAssets(rel, runtime.GOOS, runtime.GOARCH)
	res := updateCheckResult{
		CurrentVersion:  version.Version,
		LatestVersion:   normalizeVer(rel.TagName),
		TagName:         rel.TagName,
		UpdateAvailable: isNewerVersion(rel.TagName, version.Version),
		ReleaseName:     rel.Name,
		ReleaseNotes:    rel.Body,
		PublishedAt:     rel.PublishedAt,
		HTMLURL:         rel.HTMLURL,
		SHA256URL:       shaURL,
	}
	if binAsset != nil {
		res.AssetName = binAsset.Name
		res.AssetURL = binAsset.BrowserDownloadURL
		res.AssetSize = binAsset.Size
	} else {
		res.Message = fmt.Sprintf("Release %s has no binary asset for %s/%s", rel.TagName, runtime.GOOS, runtime.GOARCH)
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleUpdateApply(w http.ResponseWriter, r *http.Request) {
	rel, status, err := fetchLatestGitHubRelease(version.Repo)
	if err != nil {
		s.recordAudit(r, "system.update", version.Repo, "failed", err.Error())
		writeJSON(w, http.StatusBadGateway, map[string]string{"error": err.Error()})
		return
	}
	if status == http.StatusNotFound || rel == nil {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "no published GitHub release available"})
		return
	}

	binAsset, shaURL := findReleaseAssets(rel, runtime.GOOS, runtime.GOARCH)
	if binAsset == nil {
		msg := fmt.Sprintf("release %s does not include gateosd-%s-%s", rel.TagName, runtime.GOOS, runtime.GOARCH)
		s.recordAudit(r, "system.update", rel.TagName, "failed", msg)
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": msg})
		return
	}

	exePath, err := os.Executable()
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	if resolved, err := filepath.EvalSymlinks(exePath); err == nil {
		exePath = resolved
	}

	tmpFile, err := os.CreateTemp(filepath.Dir(exePath), "gateosd-update-*")
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "create temp binary: " + err.Error()})
		return
	}
	tmpPath := tmpFile.Name()
	cleanupTmp := true
	defer func() {
		if cleanupTmp {
			_ = os.Remove(tmpPath)
		}
	}()

	client := &http.Client{Timeout: 2 * time.Minute}
	req, err := http.NewRequest(http.MethodGet, binAsset.BrowserDownloadURL, nil)
	if err != nil {
		_ = tmpFile.Close()
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	req.Header.Set("User-Agent", "GateOS-Updater/"+version.Version)

	resp, err := client.Do(req)
	if err != nil {
		_ = tmpFile.Close()
		s.recordAudit(r, "system.update", rel.TagName, "failed", err.Error())
		writeJSON(w, http.StatusBadGateway, map[string]string{"error": "download binary: " + err.Error()})
		return
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		_ = tmpFile.Close()
		msg := fmt.Sprintf("download returned HTTP %d", resp.StatusCode)
		s.recordAudit(r, "system.update", rel.TagName, "failed", msg)
		writeJSON(w, http.StatusBadGateway, map[string]string{"error": msg})
		return
	}

	hasher := sha256.New()
	written, err := io.Copy(io.MultiWriter(tmpFile, hasher), io.LimitReader(resp.Body, 128<<20))
	_ = tmpFile.Close()
	if err != nil {
		s.recordAudit(r, "system.update", rel.TagName, "failed", err.Error())
		writeJSON(w, http.StatusBadGateway, map[string]string{"error": "write binary: " + err.Error()})
		return
	}
	if written < 1024*1024 {
		msg := fmt.Sprintf("downloaded file too small (%d bytes)", written)
		s.recordAudit(r, "system.update", rel.TagName, "failed", msg)
		writeJSON(w, http.StatusBadGateway, map[string]string{"error": msg})
		return
	}

	if runtime.GOOS == "linux" {
		hdr := make([]byte, 4)
		f, err := os.Open(tmpPath)
		if err == nil {
			_, _ = io.ReadFull(f, hdr)
			_ = f.Close()
		}
		if string(hdr) != "\x7fELF" {
			msg := "downloaded file is not a valid Linux ELF binary"
			s.recordAudit(r, "system.update", rel.TagName, "failed", msg)
			writeJSON(w, http.StatusBadGateway, map[string]string{"error": msg})
			return
		}
	}

	gotSHA := hex.EncodeToString(hasher.Sum(nil))
	if shaURL != "" {
		if err := verifyReleaseSHA256(client, shaURL, binAsset.Name, gotSHA); err != nil {
			s.recordAudit(r, "system.update", rel.TagName, "failed", err.Error())
			writeJSON(w, http.StatusBadGateway, map[string]string{"error": err.Error()})
			return
		}
	}

	if err := os.Chmod(tmpPath, 0o755); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "chmod binary: " + err.Error()})
		return
	}
	bakPath := exePath + ".bak"
	if err := backupExecutable(exePath, bakPath); err != nil {
		s.recordAudit(r, "system.update", rel.TagName, "failed", "backup binary: "+err.Error())
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "backup current binary: " + err.Error()})
		return
	}
	if err := os.Rename(tmpPath, exePath); err != nil {
		s.recordAudit(r, "system.update", rel.TagName, "failed", err.Error())
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "replace binary: " + err.Error()})
		return
	}
	cleanupTmp = false

	s.recordAudit(r, "system.update", rel.TagName, "success", "updated "+exePath+" sha256="+gotSHA)
	writeJSON(w, http.StatusOK, map[string]any{
		"status":     "restarting",
		"version":    rel.TagName,
		"sha256":     gotSHA,
		"executable": exePath,
		"backup":     bakPath,
		"message":    fmt.Sprintf("Updated to %s. Restarting gateosd service...", rel.TagName),
	})

	go func() {
		time.Sleep(500 * time.Millisecond)
		if err := exec.Command("systemctl", "restart", "gateosd").Run(); err != nil {
			os.Exit(0)
		}
	}()
}

func backupExecutable(srcPath, bakPath string) error {
	src, err := os.Open(srcPath)
	if err != nil {
		return err
	}
	defer src.Close()

	tmp, err := os.CreateTemp(filepath.Dir(bakPath), "gateosd-bak-*")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	if _, err := io.Copy(tmp, src); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpPath)
		return err
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpPath)
		return err
	}
	if err := os.Chmod(tmpPath, 0o755); err != nil {
		_ = os.Remove(tmpPath)
		return err
	}
	return os.Rename(tmpPath, bakPath)
}

func verifyReleaseSHA256(client *http.Client, shaURL, assetName, gotSHA string) error {
	req, err := http.NewRequest(http.MethodGet, shaURL, nil)
	if err != nil {
		return err
	}
	req.Header.Set("User-Agent", "GateOS-Updater/"+version.Version)
	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("fetch checksum: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("fetch checksum HTTP %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 64*1024))
	if err != nil {
		return err
	}
	for _, line := range strings.Split(string(body), "\n") {
		fields := strings.Fields(strings.TrimSpace(line))
		if len(fields) == 0 {
			continue
		}
		if len(fields) == 1 || strings.TrimPrefix(fields[1], "*") == assetName {
			if !strings.EqualFold(fields[0], gotSHA) {
				return fmt.Errorf("sha256 mismatch: expected %s got %s", fields[0], gotSHA)
			}
			return nil
		}
	}
	return nil
}

func readLinuxSystemInfo() map[string]any {
	info := map[string]any{}
	if host, err := os.Hostname(); err == nil {
		info["hostname"] = host
	}
	if raw, err := os.ReadFile("/etc/os-release"); err == nil {
		for _, line := range strings.Split(string(raw), "\n") {
			if strings.HasPrefix(line, "PRETTY_NAME=") {
				val := strings.TrimPrefix(line, "PRETTY_NAME=")
				info["distro"] = strings.Trim(val, "\" \r")
				break
			}
		}
	}
	if raw, err := os.ReadFile("/proc/sys/kernel/osrelease"); err == nil {
		info["kernel"] = strings.TrimSpace(string(raw))
	}
	if raw, err := os.ReadFile("/proc/meminfo"); err == nil {
		for _, line := range strings.Split(string(raw), "\n") {
			if strings.HasPrefix(line, "MemTotal:") {
				fields := strings.Fields(line)
				if len(fields) >= 2 {
					if kb, err := strconv.ParseInt(fields[1], 10, 64); err == nil {
						info["mem_total_mb"] = kb / 1024
					}
				}
				break
			}
		}
	}
	if raw, err := os.ReadFile("/proc/uptime"); err == nil {
		fields := strings.Fields(string(raw))
		if len(fields) > 0 {
			if secs, err := strconv.ParseFloat(fields[0], 64); err == nil {
				info["uptime_sec"] = int64(secs)
			}
		}
	}
	return info
}
