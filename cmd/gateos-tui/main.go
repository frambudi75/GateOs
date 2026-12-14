package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"

	"gateos/internal/config"
)

func main() {
	apiBase := flag.String("api", "http://127.0.0.1:8080", "Base URL of gateosd loopback API")
	flag.Parse()

	client := &http.Client{Timeout: 15 * time.Second}
	reader := bufio.NewReader(os.Stdin)

	for {
		cfg, err := fetchConfig(client, *apiBase)
		if err != nil {
			fmt.Printf("\n[!] Cannot reach gateosd at %s: %v\n", *apiBase, err)
			fmt.Print("Press Enter to retry or 'q' to quit: ")
			line, _ := reader.ReadString('\n')
			if strings.TrimSpace(strings.ToLower(line)) == "q" {
				return
			}
			continue
		}

		printBanner(cfg)
		fmt.Println("1) Assign Interface Zone (WAN / LAN / DMZ)")
		fmt.Println("2) Set Interface IP / Mode (DHCP / Static)")
		fmt.Println("3) Update Threat Feeds Now")
		fmt.Println("4) Preview Rendered nftables.conf")
		fmt.Println("5) Apply & Confirm Pending Changes")
		fmt.Println("0) Exit")
		fmt.Print("\nSelect option: ")

		choice, _ := reader.ReadString('\n')
		switch strings.TrimSpace(choice) {
		case "1":
			assignZone(client, *apiBase, reader, cfg)
		case "2":
			setInterfaceIP(client, *apiBase, reader, cfg)
		case "3":
			updateFeeds(client, *apiBase)
		case "4":
			previewNFTables(client, *apiBase)
		case "5":
			applyAndConfirm(client, *apiBase)
		case "0", "q", "exit":
			fmt.Println("Exiting GateOS Console.")
			return
		default:
			fmt.Println("Invalid option.")
		}
	}
}

func printBanner(cfg *config.Config) {
	fmt.Println("\n============================================================")
	fmt.Printf("  GateOS Console (%s)\n", cfg.Hostname)
	fmt.Println("============================================================")
	for _, i := range cfg.Interfaces {
		osName := i.OSName
		if osName == "" {
			osName = "unbound"
		}
		ip := i.IPCIDR
		if ip == "" {
			ip = "-"
		}
		zone := i.Zone
		if zone == "" {
			zone = "none"
		}
		fmt.Printf("  %-8s | os=%-8s | zone=%-4s | mode=%-8s | ip=%s\n",
			i.ID, osName, zone, i.Mode, ip)
	}
	fmt.Println("------------------------------------------------------------")
}

func assignZone(client *http.Client, base string, r *bufio.Reader, cfg *config.Config) {
	fmt.Print("Enter interface ID (e.g. port1): ")
	id := readLine(r)
	if !hasInterface(cfg, id) {
		fmt.Printf("Interface %q not found.\n", id)
		return
	}
	fmt.Print("Enter Zone (WAN / LAN / DMZ): ")
	zone := strings.ToUpper(readLine(r))
	if zone != "WAN" && zone != "LAN" && zone != "DMZ" {
		fmt.Println("Invalid zone.")
		return
	}
	if err := putJSON(client, base+"/api/v1/interfaces/"+id, map[string]string{"zone": zone}); err != nil {
		fmt.Printf("Error: %v\n", err)
		return
	}
	fmt.Printf("Updated %s zone to %s.\n", id, zone)
}

func setInterfaceIP(client *http.Client, base string, r *bufio.Reader, cfg *config.Config) {
	fmt.Print("Enter interface ID (e.g. port2): ")
	id := readLine(r)
	if !hasInterface(cfg, id) {
		fmt.Printf("Interface %q not found.\n", id)
		return
	}
	fmt.Print("Mode (dhcp / static / disabled): ")
	mode := strings.ToLower(readLine(r))
	payload := map[string]string{"mode": mode}

	if mode == "static" {
		fmt.Print("IP/CIDR (e.g. 10.10.1.1/24): ")
		payload["ip_cidr"] = readLine(r)
		fmt.Print("Gateway (optional, press Enter to skip): ")
		if gw := readLine(r); gw != "" {
			payload["gateway"] = gw
		}
	}

	if err := putJSON(client, base+"/api/v1/interfaces/"+id, payload); err != nil {
		fmt.Printf("Error: %v\n", err)
		return
	}
	fmt.Printf("Updated %s configuration.\n", id)
}

func updateFeeds(client *http.Client, base string) {
	fmt.Println("Syncing enabled threat feeds...")
	resp, err := client.Post(base+"/api/v1/security/feeds/update", "application/json", nil)
	if err != nil {
		fmt.Printf("Error: %v\n", err)
		return
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	fmt.Printf("Result (%d): %s\n", resp.StatusCode, string(body))
}

func previewNFTables(client *http.Client, base string) {
	resp, err := client.Post(base+"/api/v1/config/render", "application/json", nil)
	if err != nil {
		fmt.Printf("Error: %v\n", err)
		return
	}
	defer resp.Body.Close()
	var data struct {
		NFTables string `json:"nftables_conf"`
		Error    string `json:"error"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&data)
	if data.Error != "" {
		fmt.Printf("Error: %s\n", data.Error)
		return
	}
	fmt.Println("\n" + data.NFTables)
}

func applyAndConfirm(client *http.Client, base string) {
	resp, err := client.Post(base+"/api/v1/config/apply", "application/json", nil)
	if err != nil {
		fmt.Printf("Apply failed: %v\n", err)
		return
	}
	resp.Body.Close()
	if resp.StatusCode >= 400 {
		fmt.Printf("Apply returned status %d\n", resp.StatusCode)
		return
	}
	resp2, err := client.Post(base+"/api/v1/config/confirm", "application/json", nil)
	if err != nil {
		fmt.Printf("Confirm failed: %v\n", err)
		return
	}
	resp2.Body.Close()
	fmt.Println("Configuration applied and confirmed.")
}

func fetchConfig(client *http.Client, base string) (*config.Config, error) {
	resp, err := client.Get(base + "/api/v1/config")
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	var cfg config.Config
	if err := json.NewDecoder(resp.Body).Decode(&cfg); err != nil {
		return nil, err
	}
	return &cfg, nil
}

func putJSON(client *http.Client, url string, payload any) error {
	b, _ := json.Marshal(payload)
	req, err := http.NewRequest(http.MethodPut, url, bytes.NewReader(b))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 400 {
		msg, _ := io.ReadAll(resp.Body)
		return fmt.Errorf("http %d: %s", resp.StatusCode, string(msg))
	}
	return nil
}

func hasInterface(cfg *config.Config, id string) bool {
	for _, i := range cfg.Interfaces {
		if i.ID == id {
			return true
		}
	}
	return false
}

func readLine(r *bufio.Reader) string {
	s, _ := r.ReadString('\n')
	return strings.TrimSpace(s)
}
