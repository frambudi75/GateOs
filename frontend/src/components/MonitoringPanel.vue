<script setup lang="ts">
import { computed, onMounted, ref, watch } from 'vue'
import { api } from '../services/api'
import type {
  ConntrackEntry,
  FeedStatus,
  FirewallLogEntry,
  GateOSConfig,
  MonitorOverview,
  PhysicalNIC,
  ServiceStatus
} from '../types/gateos'
import Pagination from './Pagination.vue'

const props = defineProps<{
  cfg?: GateOSConfig
  nics?: PhysicalNIC[]
  overview: MonitorOverview | null
  prevTraffic: Record<string, { rx: number; tx: number; ts: number }>
  currTrafficTs: number
  trafficHistory: { rxBps: number; txBps: number }[]
  wsConnected: boolean
}>()

const subTab = ref<'traffic' | 'conntrack' | 'logs'>('traffic')
const conntrack = ref<ConntrackEntry[]>([])
const fwLogs = ref<FirewallLogEntry[]>([])
const services = ref<ServiceStatus[]>([])
const feeds = ref<FeedStatus[]>([])
const filterText = ref('')
const ctPage = ref(1)
const ctPageSize = ref(10)
const logPage = ref(1)
const logPageSize = ref(10)
watch(filterText, () => {
  ctPage.value = 1
  logPage.value = 1
})
const loading = ref(false)
const errMsg = ref('')

function formatBytes(b: number): string {
  if (b < 1024) return `${Math.round(b)} B`
  if (b < 1024 * 1024) return `${(b / 1024).toFixed(1)} KB`
  if (b < 1024 * 1024 * 1024) return `${(b / (1024 * 1024)).toFixed(2)} MB`
  return `${(b / (1024 * 1024 * 1024)).toFixed(2)} GB`
}

const maxChartBps = computed(() => {
  let max = 1024
  for (const pt of props.trafficHistory) {
    if (pt.rxBps > max) max = pt.rxBps
    if (pt.txBps > max) max = pt.txBps
  }
  return max
})

function buildPolyline(key: 'rxBps' | 'txBps'): string {
  const pts = props.trafficHistory
  if (!pts.length) return ''
  const w = 600
  const h = 110
  const max = maxChartBps.value
  return pts
    .map((p, idx) => {
      const x = pts.length === 1 ? w : (idx / (pts.length - 1)) * w
      const y = h - Math.min(1, p[key] / max) * (h - 10) - 5
      return `${x.toFixed(1)},${y.toFixed(1)}`
    })
    .join(' ')
}

const rxPoints = computed(() => buildPolyline('rxBps'))
const txPoints = computed(() => buildPolyline('txBps'))

function calcRate(name: string, val: number, key: 'rx' | 'tx'): string {
  const prev = props.prevTraffic[name]
  if (!prev || props.currTrafficTs <= prev.ts) return '—'
  const dt = (props.currTrafficTs - prev.ts) / 1000
  if (dt <= 0) return '—'
  const delta = Math.max(0, val - prev[key])
  return `${formatBytes(delta / dt)}/s`
}

const filteredConntrack = computed(() => {
  const q = filterText.value.trim().toLowerCase()
  if (!q) return conntrack.value
  return conntrack.value.filter(
    (c) =>
      c.src_ip.toLowerCase().includes(q) ||
      c.dst_ip.toLowerCase().includes(q) ||
      c.protocol.toLowerCase().includes(q) ||
      String(c.dst_port || '').includes(q)
  )
})

const filteredLogs = computed(() => {
  const q = filterText.value.trim().toLowerCase()
  if (!q) return fwLogs.value
  return fwLogs.value.filter(
    (l) =>
      l.prefix.toLowerCase().includes(q) ||
      (l.src_ip || '').toLowerCase().includes(q) ||
      (l.dst_ip || '').toLowerCase().includes(q) ||
      l.raw.toLowerCase().includes(q)
  )
})

const pagedConntrack = computed(() => {
  const start = (ctPage.value - 1) * ctPageSize.value
  return filteredConntrack.value.slice(start, start + ctPageSize.value)
})

const pagedLogs = computed(() => {
  const start = (logPage.value - 1) * logPageSize.value
  return filteredLogs.value.slice(start, start + logPageSize.value)
})

async function loadConntrack() {
  loading.value = true
  errMsg.value = ''
  try {
    const res = await api.monitorConntrack(200)
    conntrack.value = res.connections || []
  } catch (e: any) {
    errMsg.value = e.message
  } finally {
    loading.value = false
  }
}

async function loadFirewallLogs() {
  loading.value = true
  errMsg.value = ''
  try {
    const res = await api.monitorFirewallLogs(200)
    fwLogs.value = res.logs || []
  } catch (e: any) {
    errMsg.value = e.message
  } finally {
    loading.value = false
  }
}

function exportLogsCSV() {
  const esc = (v: string) => `"${String(v || '').replace(/"/g, '""')}"`
  const header = ['Timestamp', 'Event', 'InIface', 'OutIface', 'SrcIP', 'SrcPort', 'DstIP', 'DstPort', 'Protocol'].join(',')
  const rows = filteredLogs.value.map((l) =>
    [
      l.timestamp,
      l.prefix,
      l.in_iface || '',
      l.out_iface || '',
      l.src_ip || '',
      String(l.src_port || ''),
      l.dst_ip || '',
      String(l.dst_port || ''),
      l.protocol || ''
    ]
      .map(esc)
      .join(',')
  )
  const blob = new Blob([[header, ...rows].join('\n')], { type: 'text/csv;charset=utf-8' })
  const url = URL.createObjectURL(blob)
  const link = document.createElement('a')
  link.href = url
  link.download = `gateos-firewall-logs-${new Date().toISOString().slice(0, 10)}.csv`
  link.click()
  URL.revokeObjectURL(url)
}

function switchSub(tab: 'traffic' | 'conntrack' | 'logs') {
  subTab.value = tab
  if (tab === 'conntrack') void loadConntrack()
  if (tab === 'logs') void loadFirewallLogs()
}

onMounted(() => {
  void loadConntrack()
  void loadFirewallLogs()
  void api
    .systemStatus()
    .then((st) => {
      services.value = st.services || []
    })
    .catch(() => {})
  void api
    .getFeeds()
    .then((res) => {
      feeds.value = res.feeds || []
    })
    .catch(() => {})
})

const cpuPct = computed(() => Math.min(100, Math.max(0, props.overview?.cpu_percent ?? 0)))
const memPct = computed(() => {
  const tot = props.overview?.host_mem_total_mb || 0
  const used = props.overview?.host_mem_used_mb || 0
  if (!tot) return 0
  return Math.min(100, Math.round((used / tot) * 1000) / 10)
})
const diskPct = computed(() => Math.min(100, Math.max(0, props.overview?.disk_percent ?? 0)))

function meterClass(pct: number): string {
  if (pct >= 85) return 'danger'
  if (pct >= 65) return 'warn'
  return ''
}

function formatUptime(sec?: number): string {
  if (!sec) return '-'
  const d = Math.floor(sec / 86400)
  const h = Math.floor((sec % 86400) / 3600)
  const m = Math.floor((sec % 3600) / 60)
  if (d > 0) return `${d}d ${h}h ${m}m`
  if (h > 0) return `${h}h ${m}m`
  return `${m}m ${sec % 60}s`
}

const portCards = computed(() => {
  const ifaces = props.cfg?.interfaces || []
  const nicList = props.nics || []
  return ifaces.map((iface) => {
    const nic = nicList.find((n) => n.os_name === iface.os_name || (iface.mac && n.mac === iface.mac))
    const up = nic ? nic.oper_state === 'up' || nic.link_detected : false
    const ipDisplay = iface.mode === 'dhcp' ? nic?.ips?.[0] || 'dhcp' : iface.ip_cidr || '-'
    const rxRate = iface.os_name ? calcRate(iface.os_name, props.overview?.interfaces?.find((i) => i.name === iface.os_name)?.rx_bytes || 0, 'rx') : '—'
    const txRate = iface.os_name ? calcRate(iface.os_name, props.overview?.interfaces?.find((i) => i.name === iface.os_name)?.tx_bytes || 0, 'tx') : '—'
    return {
      id: iface.id,
      osName: iface.os_name || 'unbound',
      zone: iface.zone,
      mode: iface.mode,
      ipDisplay,
      up,
      rxRate,
      txRate
    }
  })
})

const protocolBreakdown = computed(() => {
  const total = conntrack.value.length || 1
  const counts: Record<string, number> = { TCP: 0, UDP: 0, ICMP: 0, OTHER: 0 }
  for (const c of conntrack.value) {
    const p = (c.protocol || '').toUpperCase()
    if (p === 'TCP' || p === 'UDP' || p === 'ICMP') counts[p]++
    else counts.OTHER++
  }
  return Object.entries(counts)
    .filter(([, n]) => n > 0 || conntrack.value.length === 0)
    .slice(0, 3)
    .map(([proto, count]) => ({
      proto,
      count,
      pct: conntrack.value.length ? Math.round((count / total) * 100) : 0
    }))
})

const topTalkers = computed(() => {
  const byIP = new Map<string, { ip: string; conns: number; bytes: number }>()
  for (const c of conntrack.value) {
    const cur = byIP.get(c.src_ip) || { ip: c.src_ip, conns: 0, bytes: 0 }
    cur.conns++
    cur.bytes += c.bytes || 0
    byIP.set(c.src_ip, cur)
  }
  return [...byIP.values()].sort((a, b) => b.conns - a.conns || b.bytes - a.bytes).slice(0, 5)
})

const recentDrops = computed(() => fwLogs.value.slice(0, 5))
const totalFeedEntries = computed(() => feeds.value.reduce((acc, f) => acc + (f.entries || 0), 0))
</script>

<template>
  <div class="dash-grid-2">
    <div class="panel">
      <div class="panel-head">
        <h2>Host System Resources</h2>
        <span class="mono" style="font-size: 11px; color: var(--text-secondary);">
          Uptime {{ formatUptime(overview?.host_uptime_sec || overview?.uptime_sec) }}
        </span>
      </div>
      <div class="panel-body" style="display: grid; gap: 12px;">
        <div>
          <div style="display: flex; justify-content: space-between; font-size: 12px;">
            <span>CPU Utilization <span class="mono" style="color: var(--text-muted);">({{ overview?.cpus ?? 1 }} cores · load {{ overview?.load_avg || '-' }})</span></span>
            <span class="mono">{{ cpuPct }}%</span>
          </div>
          <div class="meter-track"><div :class="['meter-fill', meterClass(cpuPct)]" :style="{ width: `${cpuPct}%` }" /></div>
        </div>
        <div>
          <div style="display: flex; justify-content: space-between; font-size: 12px;">
            <span>Host Memory <span class="mono" style="color: var(--text-muted);">({{ overview?.host_mem_used_mb ?? 0 }} / {{ overview?.host_mem_total_mb ?? 0 }} MB)</span></span>
            <span class="mono">{{ memPct }}%</span>
          </div>
          <div class="meter-track"><div :class="['meter-fill', meterClass(memPct)]" :style="{ width: `${memPct}%` }" /></div>
        </div>
        <div>
          <div style="display: flex; justify-content: space-between; font-size: 12px;">
            <span>Root Disk (/) <span class="mono" style="color: var(--text-muted);">({{ overview?.disk_used_gb ?? 0 }} / {{ overview?.disk_total_gb ?? 0 }} GB)</span></span>
            <span class="mono">{{ diskPct }}%</span>
          </div>
          <div class="meter-track"><div :class="['meter-fill', meterClass(diskPct)]" :style="{ width: `${diskPct}%` }" /></div>
        </div>
      </div>
    </div>

    <div class="panel">
      <div class="panel-head">
        <h2>System Services Health</h2>
        <span class="panel-sub">Kernel &amp; control-plane daemons</span>
      </div>
      <div class="panel-body" style="display: flex; gap: 8px; flex-wrap: wrap; align-content: flex-start;">
        <span v-for="s in services" :key="s.name" :class="['badge', s.active ? 'badge-ok' : 'badge-muted']">
          <span :class="['pulse-dot', { off: !s.active }]" />
          {{ s.name }}: {{ s.state }}
        </span>
        <span v-if="!services.length" style="color: var(--text-muted); font-size: 12px;">Loading service states...</span>
      </div>
    </div>
  </div>

  <div class="panel" v-if="portCards.length">
    <div class="panel-head">
      <h2>Interfaces &amp; Zone Status</h2>
      <span class="panel-sub">Live link state &amp; throughput per port</span>
    </div>
    <div class="panel-body port-grid">
      <div v-for="p in portCards" :key="p.id" class="port-card">
        <div style="display: flex; justify-content: space-between; align-items: center; margin-bottom: 4px;">
          <span class="mono" style="font-weight: 700; display: inline-flex; align-items: center; gap: 6px;">
            <span :class="['pulse-dot', { off: !p.up }]" />
            {{ p.id }}
            <span style="color: var(--text-muted); font-weight: 400;">({{ p.osName }})</span>
          </span>
          <span :class="['badge', p.zone === 'WAN' ? 'badge-warn' : 'badge-info']">{{ p.zone }}</span>
        </div>
        <div class="mono" style="font-size: 11.5px; color: var(--text-secondary); margin-bottom: 4px;">
          {{ p.ipDisplay }} · {{ p.mode }}
        </div>
        <div class="mono" style="font-size: 11px; color: var(--text-muted);">
          RX {{ p.rxRate }} · TX {{ p.txRate }}
        </div>
      </div>
    </div>
  </div>

  <div class="panel">
    <div class="panel-head">
      <div>
        <h2>Live Telemetry &amp; Throughput Graph</h2>
        <p class="panel-sub">
          Stream:
          <span :class="['badge', wsConnected ? 'badge-ok' : 'badge-warn']">
            <span :class="['pulse-dot', { off: !wsConnected }]" />
            {{ wsConnected ? 'WebSocket Live' : 'Reconnecting' }}
          </span>
        </p>
      </div>
      <div style="display: flex; gap: 6px; flex-wrap: wrap;">
        <button :class="{ cyan: subTab === 'traffic' }" @click="switchSub('traffic')">Interface Traffic</button>
        <button :class="{ cyan: subTab === 'conntrack' }" @click="switchSub('conntrack')">Connection Tracking</button>
        <button :class="{ cyan: subTab === 'logs' }" @click="switchSub('logs')">Firewall Event Logs</button>
      </div>
    </div>

    <div class="panel-body" v-if="subTab === 'traffic'" style="border-bottom: 1px solid var(--border);">
      <div style="display: flex; justify-content: space-between; font-size: 11px; color: var(--text-secondary); margin-bottom: 6px;">
        <span>
          <span style="color: #06b6d4; font-weight: 700;">● RX</span>
          &nbsp;&nbsp;
          <span style="color: #3b82f6; font-weight: 700;">● TX</span>
        </span>
        <span class="mono">Peak scale: {{ formatBytes(maxChartBps) }}/s</span>
      </div>
      <svg viewBox="0 0 600 110" style="width: 100%; height: 110px; background: var(--bg-canvas); border: 1px solid var(--border); border-radius: 6px; display: block;">
        <line x1="0" y1="28" x2="600" y2="28" stroke="#1e293b" stroke-dasharray="4 4" />
        <line x1="0" y1="55" x2="600" y2="55" stroke="#1e293b" stroke-dasharray="4 4" />
        <line x1="0" y1="82" x2="600" y2="82" stroke="#1e293b" stroke-dasharray="4 4" />
        <polyline v-if="rxPoints" fill="none" stroke="#06b6d4" stroke-width="2" :points="rxPoints" />
        <polyline v-if="txPoints" fill="none" stroke="#3b82f6" stroke-width="2" :points="txPoints" />
      </svg>
    </div>

    <div v-if="errMsg" class="panel-body">
      <div class="banner banner-err">{{ errMsg }}</div>
    </div>

    <div v-if="subTab === 'traffic'" class="table-wrap">
      <table>
        <thead>
          <tr>
            <th>Interface</th>
            <th>RX Total</th>
            <th>RX Rate</th>
            <th>TX Total</th>
            <th>TX Rate</th>
          </tr>
        </thead>
        <tbody>
          <tr v-for="iface in overview?.interfaces || []" :key="iface.name">
            <td class="mono">{{ iface.name }}</td>
            <td class="mono">{{ formatBytes(iface.rx_bytes) }}</td>
            <td class="mono">{{ calcRate(iface.name, iface.rx_bytes, 'rx') }}</td>
            <td class="mono">{{ formatBytes(iface.tx_bytes) }}</td>
            <td class="mono">{{ calcRate(iface.name, iface.tx_bytes, 'tx') }}</td>
          </tr>
          <tr v-if="!overview?.interfaces?.length">
            <td colspan="5" style="color: var(--text-muted);">No interface counters reported on this host OS ({{ overview?.os || 'unknown' }}).</td>
          </tr>
        </tbody>
      </table>
    </div>

    <div v-else-if="subTab === 'conntrack'">
      <div class="panel-body" style="display: flex; gap: 8px; justify-content: space-between; align-items: center;">
        <input v-model="filterText" placeholder="Filter IP, protocol, or port..." style="max-width: 280px;" />
        <button @click="loadConntrack" :disabled="loading">{{ loading ? 'Refreshing...' : 'Refresh Conntrack' }}</button>
      </div>
      <div class="table-wrap">
        <table>
          <thead>
            <tr>
              <th>Proto</th>
              <th>State</th>
              <th>Source</th>
              <th>Destination</th>
              <th>Packets</th>
              <th>Bytes</th>
            </tr>
          </thead>
          <tbody>
            <tr v-for="(c, idx) in pagedConntrack" :key="idx">
              <td class="mono">{{ c.protocol.toUpperCase() }}</td>
              <td><span class="badge badge-info">{{ c.state || 'ACTIVE' }}</span></td>
              <td class="mono">{{ c.src_ip }}<span v-if="c.src_port">:{{ c.src_port }}</span></td>
              <td class="mono">{{ c.dst_ip }}<span v-if="c.dst_port">:{{ c.dst_port }}</span></td>
              <td class="mono">{{ c.packets ?? 0 }}</td>
              <td class="mono">{{ formatBytes(c.bytes ?? 0) }}</td>
            </tr>
            <tr v-if="!filteredConntrack.length">
              <td colspan="6" style="color: var(--text-muted);">No active conntrack entries.</td>
            </tr>
          </tbody>
        </table>
      </div>
      <Pagination
        :total="filteredConntrack.length"
        v-model:page="ctPage"
        v-model:page-size="ctPageSize"
      />
    </div>

    <div v-else>
      <div class="panel-body" style="display: flex; gap: 8px; justify-content: space-between; align-items: center;">
        <input v-model="filterText" placeholder="Filter GATEOS-DROP, IP, port..." style="max-width: 280px;" />
        <div style="display: flex; gap: 8px;">
          <button @click="exportLogsCSV" :disabled="!filteredLogs.length">Export CSV</button>
          <button @click="loadFirewallLogs" :disabled="loading">{{ loading ? 'Loading...' : 'Refresh Logs' }}</button>
        </div>
      </div>
      <div class="table-wrap">
        <table>
          <thead>
            <tr>
              <th>Timestamp</th>
              <th>Event</th>
              <th>In / Out</th>
              <th>Source</th>
              <th>Destination</th>
              <th>Proto</th>
            </tr>
          </thead>
          <tbody>
            <tr v-for="(l, idx) in pagedLogs" :key="idx">
              <td class="mono">{{ l.timestamp }}</td>
              <td>
                <span :class="['badge', l.prefix.includes('DROP') ? 'badge-err' : 'badge-ok']">{{ l.prefix }}</span>
              </td>
              <td class="mono">{{ l.in_iface || '-' }} → {{ l.out_iface || '-' }}</td>
              <td class="mono">{{ l.src_ip || '-' }}<span v-if="l.src_port">:{{ l.src_port }}</span></td>
              <td class="mono">{{ l.dst_ip || '-' }}<span v-if="l.dst_port">:{{ l.dst_port }}</span></td>
              <td class="mono">{{ l.protocol || '-' }}</td>
            </tr>
            <tr v-if="!filteredLogs.length">
              <td colspan="6" style="color: var(--text-muted);">No kernel firewall log events found.</td>
            </tr>
          </tbody>
        </table>
      </div>
      <Pagination
        :total="filteredLogs.length"
        v-model:page="logPage"
        v-model:page-size="logPageSize"
      />
    </div>
  </div>

  <div class="dash-grid-2">
    <div class="panel">
      <div class="panel-head">
        <div>
          <h2>Top Talkers &amp; Protocols</h2>
          <p class="panel-sub">Active session distribution from netfilter conntrack</p>
        </div>
        <button @click="loadConntrack">Refresh</button>
      </div>
      <div class="panel-body" style="display: grid; gap: 12px;">
        <div style="display: grid; grid-template-columns: repeat(3, 1fr); gap: 8px;">
          <div v-for="pb in protocolBreakdown" :key="pb.proto" class="port-card" style="padding: 8px 10px;">
            <div style="display: flex; justify-content: space-between; font-size: 11.5px;">
              <span class="mono">{{ pb.proto }}</span>
              <span class="mono">{{ pb.pct }}%</span>
            </div>
            <div class="meter-track"><div class="meter-fill" :style="{ width: `${pb.pct}%` }" /></div>
          </div>
        </div>
        <div class="table-wrap">
          <table>
            <thead><tr><th>Source IP</th><th>Sessions</th><th>Bytes</th></tr></thead>
            <tbody>
              <tr v-for="t in topTalkers" :key="t.ip">
                <td class="mono">{{ t.ip }}</td>
                <td class="mono">{{ t.conns }}</td>
                <td class="mono">{{ formatBytes(t.bytes) }}</td>
              </tr>
              <tr v-if="!topTalkers.length">
                <td colspan="3" style="color: var(--text-muted);">No active sessions yet.</td>
              </tr>
            </tbody>
          </table>
        </div>
      </div>
    </div>

    <div class="panel">
      <div class="panel-head">
        <div>
          <h2>Security &amp; Recent Drops</h2>
          <p class="panel-sub">
            Threat Filter:
            <span :class="['badge', cfg?.threat_filter?.enabled ? 'badge-ok' : 'badge-muted']">
              {{ cfg?.threat_filter?.enabled ? 'Enabled' : 'Disabled' }}
            </span>
            <span class="mono" style="margin-left: 8px; font-size: 11px;">
              {{ (cfg?.threat_filter?.custom_blocked || []).length }} custom domains · {{ totalFeedEntries }} feed entries
            </span>
          </p>
        </div>
        <button @click="loadFirewallLogs">Refresh</button>
      </div>
      <div class="table-wrap">
        <table>
          <thead><tr><th>Event</th><th>Source</th><th>Destination</th><th>Proto</th></tr></thead>
          <tbody>
            <tr v-for="(l, idx) in recentDrops" :key="idx">
              <td><span :class="['badge', l.prefix.includes('DROP') ? 'badge-err' : 'badge-ok']">{{ l.prefix }}</span></td>
              <td class="mono">{{ l.src_ip || '-' }}<span v-if="l.src_port">:{{ l.src_port }}</span></td>
              <td class="mono">{{ l.dst_ip || '-' }}<span v-if="l.dst_port">:{{ l.dst_port }}</span></td>
              <td class="mono">{{ l.protocol || '-' }}</td>
            </tr>
            <tr v-if="!recentDrops.length">
              <td colspan="4" style="color: var(--text-muted);">No recent firewall drop events.</td>
            </tr>
          </tbody>
        </table>
      </div>
    </div>
  </div>
</template>
