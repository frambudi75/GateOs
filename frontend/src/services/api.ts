import type {
  ApplyStatus,
  AuditEntry,
  AuthStatus,
  ConntrackEntry,
  DHCPLease,
  DHCPPool,
  DNSConfig,
  FeedStatus,
  FirewallLogEntry,
  GateOSConfig,
  IDSConfig,
  ListeningPort,
  MonitorOverview,
  NetworkInterface,
  PhysicalNIC,
  Policy,
  NATRule,
  RenderPreview,
  Role,
  SecurityEvent,
  StaticRoute,
  SystemSettings,
  SystemStatusResponse,
  SystemVersionInfo,
  TelemetryFrame,
  ThreatFilter,
  UpdateApplyResult,
  UpdateCheckResult,
  UserInfo,
  WANMember,
  WireGuardConfig
} from '../types/gateos'

let csrfToken = ''

export function setCSRFToken(tok: string): void {
  csrfToken = tok
}

function getCookie(name: string): string {
  const match = document.cookie.match(new RegExp('(?:^|; )' + name + '=([^;]*)'))
  return match ? decodeURIComponent(match[1]) : ''
}

async function request<T>(path: string, init: RequestInit = {}): Promise<T> {
  const method = (init.method || 'GET').toUpperCase()
  const headers = new Headers(init.headers || {})

  if (init.body && !headers.has('Content-Type')) {
    headers.set('Content-Type', 'application/json')
  }
  if (['POST', 'PUT', 'PATCH', 'DELETE'].includes(method)) {
    const tok = csrfToken || getCookie('gateos_csrf')
    if (tok && !headers.has('X-CSRF-Token')) {
      headers.set('X-CSRF-Token', tok)
    }
  }

  const res = await fetch(path, { ...init, headers, credentials: 'same-origin' })
  const text = await res.text()
  const data = text ? JSON.parse(text) : {}
  if (!res.ok) {
    throw new Error(data.error || `Request failed (${res.status})`)
  }
  return data as T
}

export const api = {
  authStatus: () => request<AuthStatus>('/api/v1/auth/status'),
  setupAdmin: (username: string, password: string) =>
    request<AuthStatus>('/api/v1/auth/setup', {
      method: 'POST',
      body: JSON.stringify({ username, password })
    }),
  login: (username: string, password: string) =>
    request<AuthStatus>('/api/v1/auth/login', {
      method: 'POST',
      body: JSON.stringify({ username, password })
    }),
  logout: () => request<{ authenticated: boolean }>('/api/v1/auth/logout', { method: 'POST' }),

  getConfig: () => request<GateOSConfig>('/api/v1/config'),
  importConfig: (cfg: GateOSConfig) =>
    request<{ imported: boolean }>('/api/v1/config/import', {
      method: 'POST',
      body: JSON.stringify(cfg)
    }),
  renderPreview: () => request<RenderPreview>('/api/v1/config/render', { method: 'POST' }),
  applyConfig: () => request<ApplyStatus>('/api/v1/config/apply', { method: 'POST' }),
  confirmConfig: () => request<ApplyStatus>('/api/v1/config/confirm', { method: 'POST' }),
  rollbackConfig: () => request<ApplyStatus>('/api/v1/config/rollback', { method: 'POST' }),
  applyStatus: () => request<ApplyStatus>('/api/v1/config/status'),

  listNICs: () => request<{ nics: PhysicalNIC[] }>('/api/v1/nics'),
  multiWAN: () => request<{ wan_members: WANMember[] }>('/api/v1/network/multiwan'),
  updateInterface: (id: string, patch: Partial<NetworkInterface>) =>
    request<NetworkInterface>(`/api/v1/interfaces/${encodeURIComponent(id)}`, {
      method: 'PUT',
      body: JSON.stringify(patch)
    }),
  createVLAN: (payload: {
    parent_id: string
    vlan_id: number
    zone: string
    mode: string
    ip_cidr: string
  }) =>
    request<NetworkInterface>('/api/v1/interfaces/vlan', {
      method: 'POST',
      body: JSON.stringify(payload)
    }),
  deleteInterface: (id: string) =>
    request<{ deleted: string }>(`/api/v1/interfaces/${encodeURIComponent(id)}`, { method: 'DELETE' }),

  addRoute: (route: Omit<StaticRoute, 'id'>) =>
    request<StaticRoute>('/api/v1/routes', { method: 'POST', body: JSON.stringify(route) }),
  deleteRoute: (id: number) =>
    request<{ deleted: number }>(`/api/v1/routes/${id}`, { method: 'DELETE' }),

  addPolicy: (policy: Omit<Policy, 'id' | 'priority'> & { priority?: number }) =>
    request<Policy>('/api/v1/policies', { method: 'POST', body: JSON.stringify(policy) }),
  togglePolicy: (id: number) =>
    request<Policy>(`/api/v1/policies/${id}/toggle`, { method: 'PUT' }),
  deletePolicy: (id: number) =>
    request<{ deleted: number }>(`/api/v1/policies/${id}`, { method: 'DELETE' }),

  addNAT: (nat: Omit<NATRule, 'id'>) =>
    request<NATRule>('/api/v1/nat', { method: 'POST', body: JSON.stringify(nat) }),
  toggleNAT: (id: number) =>
    request<NATRule>(`/api/v1/nat/${id}/toggle`, { method: 'PUT' }),
  deleteNAT: (id: number) =>
    request<{ deleted: number }>(`/api/v1/nat/${id}`, { method: 'DELETE' }),

  updateThreatFilter: (tf: ThreatFilter) =>
    request<ThreatFilter>('/api/v1/security/filter', { method: 'PUT', body: JSON.stringify(tf) }),
  getFeeds: () => request<{ feeds: FeedStatus[] }>('/api/v1/security/feeds'),
  updateFeeds: () => request<{ feeds: FeedStatus[] }>('/api/v1/security/feeds/update', { method: 'POST' }),
  updateIDS: (ids: IDSConfig) =>
    request<IDSConfig>('/api/v1/security/ids', { method: 'PUT', body: JSON.stringify(ids) }),
  updateIDSRules: () =>
    request<{ rules: number; bytes: number; source: string; message: string }>('/api/v1/security/ids/update', {
      method: 'POST'
    }),
  securityEvents: (limit = 100) => request<{ events: SecurityEvent[] }>(`/api/v1/security/events?limit=${limit}`),

  listDHCPLeases: () => request<{ leases: DHCPLease[] }>('/api/v1/services/dhcp/leases'),
  upsertDHCPPool: (ifaceId: string, pool: DHCPPool) =>
    request<DHCPPool>(`/api/v1/services/dhcp/${encodeURIComponent(ifaceId)}`, {
      method: 'PUT',
      body: JSON.stringify(pool)
    }),
  deleteDHCPPool: (ifaceId: string) =>
    request<{ deleted: string }>(`/api/v1/services/dhcp/${encodeURIComponent(ifaceId)}`, {
      method: 'DELETE'
    }),
  updateDNS: (dns: DNSConfig) =>
    request<DNSConfig>('/api/v1/services/dns', { method: 'PUT', body: JSON.stringify(dns) }),

  updateWireGuard: (wg: WireGuardConfig) =>
    request<WireGuardConfig>('/api/v1/vpn/wireguard', { method: 'PUT', body: JSON.stringify(wg) }),
  keygenWG: () =>
    request<{ private_key: string; public_key: string }>('/api/v1/vpn/wireguard/keygen', {
      method: 'POST'
    }),
  provisionWGClient: (payload: {
    name: string
    endpoint: string
    client_ip: string
    tunnel_mode: 'split' | 'full'
  }) =>
    request<{ name: string; public_key: string; client_conf: string }>('/api/v1/vpn/wireguard/client', {
      method: 'POST',
      body: JSON.stringify(payload)
    }),
  deleteWGPeer: (name: string) =>
    request<{ deleted: string }>(`/api/v1/vpn/wireguard/peers/${encodeURIComponent(name)}`, {
      method: 'DELETE'
    }),

  updateSystemSettings: (hostname: string, system: SystemSettings) =>
    request<{ hostname: string; system: SystemSettings }>('/api/v1/system/settings', {
      method: 'PUT',
      body: JSON.stringify({ hostname, system })
    }),

  listUsers: () => request<{ users: UserInfo[] }>('/api/v1/users'),
  upsertUser: (username: string, password: string, role: Role) =>
    request<UserInfo>('/api/v1/users', {
      method: 'POST',
      body: JSON.stringify({ username, password, role })
    }),
  deleteUser: (username: string) =>
    request<{ deleted: string }>(`/api/v1/users/${encodeURIComponent(username)}`, {
      method: 'DELETE'
    }),

  listAudit: (limit = 100) => request<{ entries: AuditEntry[] }>(`/api/v1/audit?limit=${limit}`),

  monitorOverview: () => request<MonitorOverview>('/api/v1/monitor/overview'),
  monitorConntrack: (limit = 100) =>
    request<{ connections: ConntrackEntry[] }>(`/api/v1/monitor/conntrack?limit=${limit}`),
  monitorFirewallLogs: (limit = 100) =>
    request<{ logs: FirewallLogEntry[] }>(`/api/v1/monitor/firewall-logs?limit=${limit}`),
  listeningPorts: () => request<{ ports: ListeningPort[] }>('/api/v1/monitor/listening-ports'),
  systemStatus: () => request<SystemStatusResponse>('/api/v1/system/status'),
  systemVersion: () => request<SystemVersionInfo>('/api/v1/system/version'),
  backupConfig: () => request<Record<string, unknown>>('/api/v1/system/backup'),
  restoreConfig: (bundle: unknown) =>
    request<{ restored: boolean }>('/api/v1/system/restore', {
      method: 'POST',
      body: JSON.stringify(bundle)
    }),
  checkUpdate: () => request<UpdateCheckResult>('/api/v1/system/update/check'),
  applyUpdate: () => request<UpdateApplyResult>('/api/v1/system/update/apply', { method: 'POST' }),
  systemPower: (action: 'reboot' | 'shutdown') =>
    request<{ status: string; message: string }>('/api/v1/system/power', {
      method: 'POST',
      body: JSON.stringify({ action })
    }),
  runDiagnostics: (type: 'ping' | 'dns', target: string) =>
    request<{ output: string }>('/api/v1/diagnostics', {
      method: 'POST',
      body: JSON.stringify({ type, target })
    })
}

export function connectTelemetryWS(
  onFrame: (frame: TelemetryFrame) => void,
  onStateChange?: (connected: boolean) => void
): () => void {
  const proto = window.location.protocol === 'https:' ? 'wss:' : 'ws:'
  const url = `${proto}//${window.location.host}/api/v1/monitor/ws`
  let ws: WebSocket | null = null
  let closedByCaller = false
  let reconnectTimer: number | null = null

  const open = () => {
    if (closedByCaller) return
    ws = new WebSocket(url)
    ws.onopen = () => onStateChange?.(true)
    ws.onmessage = (ev) => {
      try {
        const frame = JSON.parse(ev.data) as TelemetryFrame
        onFrame(frame)
      } catch {
        // ignore malformed frames
      }
    }
    ws.onclose = () => {
      onStateChange?.(false)
      if (!closedByCaller) {
        reconnectTimer = window.setTimeout(open, 3000)
      }
    }
    ws.onerror = () => ws?.close()
  }

  open()

  return () => {
    closedByCaller = true
    if (reconnectTimer !== null) window.clearTimeout(reconnectTimer)
    ws?.close()
  }
}
