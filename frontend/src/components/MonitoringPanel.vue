<script setup lang="ts">
import { computed, onMounted, ref, watch } from 'vue'
import { api } from '../services/api'
import type { ConntrackEntry, FirewallLogEntry, MonitorOverview, ServiceStatus } from '../types/gateos'
import Pagination from './Pagination.vue'

const props = defineProps<{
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

function switchSub(tab: 'traffic' | 'conntrack' | 'logs') {
  subTab.value = tab
  if (tab === 'conntrack') void loadConntrack()
  if (tab === 'logs') void loadFirewallLogs()
}

onMounted(() => {
  void loadConntrack()
  void api
    .systemStatus()
    .then((st) => {
      services.value = st.services || []
    })
    .catch(() => {})
})
</script>

<template>
  <div class="panel" v-if="services.length">
    <div class="panel-head">
      <h2>System Services Health</h2>
      <span class="panel-sub">Kernel &amp; control-plane daemons</span>
    </div>
    <div class="panel-body" style="display: flex; gap: 8px; flex-wrap: wrap;">
      <span v-for="s in services" :key="s.name" :class="['badge', s.active ? 'badge-ok' : 'badge-muted']">
        {{ s.name }}: {{ s.state }}
      </span>
    </div>
  </div>

  <div class="panel">
    <div class="panel-head">
      <div>
        <h2>Live Telemetry &amp; Throughput Graph</h2>
        <p class="panel-sub">
          Stream:
          <span :class="['badge', wsConnected ? 'badge-ok' : 'badge-warn']">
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
        <button @click="loadFirewallLogs" :disabled="loading">{{ loading ? 'Loading...' : 'Refresh Logs' }}</button>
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
</template>
