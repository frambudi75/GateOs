export type InterfaceMode = 'dhcp' | 'static' | 'pppoe' | 'disabled'
export type Role = 'admin' | 'viewer'

export interface NetworkInterface {
  id: string
  os_name: string
  mac: string
  driver?: string
  zone: string
  mode: InterfaceMode
  ip_cidr?: string
  gateway?: string
  vlan_id?: number
  parent_id?: string
  mtu?: number
  wan_priority?: number
  wan_weight?: number
}

export interface PhysicalNIC {
  os_name: string
  mac: string
  driver: string
  oper_state: string
  speed_mbps: string
  mtu?: number
  link_detected: boolean
  ips?: string[]
}

export interface Zone {
  id: string
  description?: string
  default_input: 'accept' | 'drop'
}

export interface Policy {
  id: number
  priority: number
  name: string
  enabled: boolean
  src_zone: string
  dst_zone: string
  src_addr: string
  dst_addr: string
  protocol: string
  ports?: number[]
  action: 'accept' | 'drop' | 'reject'
  nat: boolean
  log: boolean
}

export interface NATRule {
  id: number
  name: string
  enabled: boolean
  in_interface: string
  protocol: 'tcp' | 'udp'
  ext_port: number
  int_ip: string
  int_port: number
}

export interface StaticRoute {
  id: number
  name?: string
  enabled: boolean
  destination: string
  gateway: string
  interface_id?: string
  metric?: number
}

export interface StaticHost {
  name: string
  mac: string
  ip: string
}

export interface DHCPPool {
  interface_id: string
  enabled: boolean
  range_start: string
  range_end: string
  lease_time: string
  dns_servers?: string[]
  static_hosts?: StaticHost[]
}

export interface DNSRecord {
  hostname: string
  ip: string
  enabled: boolean
}

export interface DNSConfig {
  local_domain?: string
  upstream_servers?: string[]
  custom_records?: DNSRecord[]
}

export interface ThreatFilter {
  enabled: boolean
  block_malware: boolean
  block_phishing: boolean
  block_ads: boolean
  ip_threat_feed: boolean
  custom_blocked?: string[]
}

export interface SNMPConfig {
  enabled: boolean
  community: string
  location?: string
  contact?: string
  allowed_cidr?: string
}

export interface SSHConfig {
  enabled: boolean
  port?: number
  permit_root: boolean
}

export interface SystemSettings {
  timezone: string
  ntp_servers: string[]
  snmp: SNMPConfig
  ssh?: SSHConfig
}

export interface WireGuardPeer {
  name: string
  public_key: string
  allowed_ips: string
}

export interface WireGuardConfig {
  enabled: boolean
  interface: string
  listen_port: number
  address_cidr: string
  private_key?: string
  peers?: WireGuardPeer[]
}

export interface IDSConfig {
  enabled: boolean
  mode: 'ids' | 'ips'
  interfaces?: string[]
  nfqueue_num?: number
}

export interface SecurityEvent {
  timestamp: string
  source: string
  severity: number
  signature: string
  category?: string
  src_ip?: string
  dst_ip?: string
  protocol?: string
  action?: string
}

export interface GateOSConfig {
  hostname: string
  system: SystemSettings
  interfaces: NetworkInterface[]
  zones: Zone[]
  policies: Policy[]
  nat_rules: NATRule[]
  routes?: StaticRoute[]
  dhcp_pools: DHCPPool[]
  dns?: DNSConfig
  threat_filter: ThreatFilter
  ids?: IDSConfig
  wireguard: WireGuardConfig
}

export interface ApplyStatus {
  pending_confirm: boolean
  remaining_sec: number
  last_applied_at?: string
  dry_run_platform: boolean
  has_staged_changes?: boolean
}

export interface AuthStatus {
  enabled: boolean
  authenticated: boolean
  username: string
  role?: Role
  csrf_token?: string
  mode: string
  needs_setup: boolean
}

export interface InterfaceTraffic {
  name: string
  rx_bytes: number
  tx_bytes: number
}

export interface MonitorOverview {
  os: string
  arch: string
  cpus: number
  uptime_sec: number
  host_uptime_sec?: number
  mem_alloc_mb: number
  cpu_percent?: number
  load_avg?: string
  host_mem_used_mb?: number
  host_mem_total_mb?: number
  disk_used_gb?: number
  disk_total_gb?: number
  disk_percent?: number
  active_conntrack: number
  interfaces: InterfaceTraffic[]
}

export interface TelemetryFrame {
  timestamp: string
  overview: MonitorOverview
  apply_status?: ApplyStatus
}

export interface ConntrackEntry {
  protocol: string
  state?: string
  src_ip: string
  dst_ip: string
  src_port?: number
  dst_port?: number
  packets?: number
  bytes?: number
}

export interface FirewallLogEntry {
  timestamp: string
  prefix: string
  in_iface?: string
  out_iface?: string
  src_ip?: string
  dst_ip?: string
  protocol?: string
  src_port?: number
  dst_port?: number
  raw: string
}

export interface WANMember {
  id: string
  os_name: string
  mode: InterfaceMode
  gateway?: string
  wan_priority: number
  wan_weight: number
  oper_state: string
  link_detected: boolean
}

export interface FeedStatus {
  id: string
  kind: string
  entries: number
  last_updated?: string
  error?: string
}

export interface UserInfo {
  username: string
  role: Role
  created_at: string
}

export interface AuditEntry {
  timestamp: string
  actor: string
  role?: string
  client_ip?: string
  action: string
  resource?: string
  outcome: string
  detail?: string
}

export interface RenderPreview {
  nftables_conf: string
  dnsmasq_conf: string
  networkd: { filename: string; content: string }[]
  timesyncd_conf: string
  snmpd_conf: string
  wireguard_conf: string
}

export interface ListeningPort {
  protocol: string
  local_addr: string
  port: number
}

export interface ServiceStatus {
  name: string
  active: boolean
  state: string
}

export interface SystemStatusResponse {
  version: string
  overview: MonitorOverview
  services: ServiceStatus[]
}

export interface SystemVersionInfo {
  product: string
  version: string
  commit?: string
  build_date?: string
  github_repo?: string
  go_version: string
  os: string
  arch: string
  cpus?: number
  hostname?: string
  distro?: string
  kernel?: string
  mem_total_mb?: number
  uptime_sec?: number
  config_sha256: string
}

export interface UpdateCheckResult {
  current_version: string
  latest_version: string
  tag_name: string
  update_available: boolean
  release_name?: string
  release_notes?: string
  published_at?: string
  html_url?: string
  asset_name?: string
  asset_url?: string
  asset_size?: number
  sha256_url?: string
  message?: string
}

export interface UpdateApplyResult {
  status: string
  version: string
  sha256: string
  executable: string
  message: string
}

export interface DHCPLease {
  expires_at: string
  expires_in_sec: number
  mac: string
  ip: string
  hostname: string
  client_id?: string
}
