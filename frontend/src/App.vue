<script setup lang="ts">
import { computed, onBeforeUnmount, onMounted, reactive, ref } from 'vue'
import { api, connectTelemetryWS, setCSRFToken } from './services/api'
import type { ApplyStatus, AuthStatus, GateOSConfig, MonitorOverview, PhysicalNIC, WANMember } from './types/gateos'
import MonitoringPanel from './components/MonitoringPanel.vue'
import NetworkPanel from './components/NetworkPanel.vue'
import FirewallPanel from './components/FirewallPanel.vue'
import ServicesSecurityPanel from './components/ServicesSecurityPanel.vue'
import SystemPanel from './components/SystemPanel.vue'
import AboutPanel from './components/AboutPanel.vue'

type NavTab = 'overview' | 'network' | 'firewall' | 'security' | 'vpn' | 'services' | 'system' | 'about'

const activeTab = ref<NavTab>('overview')
const sidebarOpen = ref(false)
const auth = ref<AuthStatus | null>(null)
const cfg = ref<GateOSConfig | null>(null)
const nics = ref<PhysicalNIC[]>([])
const wanMembers = ref<WANMember[]>([])
const applyStatus = ref<ApplyStatus | null>(null)
const overview = ref<MonitorOverview | null>(null)
const wsConnected = ref(false)
const prevTraffic = ref<Record<string, { rx: number; tx: number; ts: number }>>({})
const currTrafficTs = ref(Date.now())
const trafficHistory = ref<{ rxBps: number; txBps: number }[]>([])
const notice = ref<{ kind: 'ok' | 'err'; msg: string } | null>(null)

const loginForm = reactive({ username: '', password: '', error: '' })
let stopWS: (() => void) | null = null
let statusTimer: number | null = null

const isAdmin = computed(() => !auth.value?.enabled || auth.value?.role === 'admin')

const navGroups: { label: string; items: { id: NavTab; title: string }[] }[] = [
  { label: 'Telemetry', items: [{ id: 'overview', title: 'Overview & Live Monitor' }] },
  {
    label: 'Routing & Policies',
    items: [
      { id: 'network', title: 'Network & Multi-WAN' },
      { id: 'firewall', title: 'Firewall & NAT' },
      { id: 'security', title: 'Threat Intelligence' },
      { id: 'vpn', title: 'WireGuard VPN' }
    ]
  },
  {
    label: 'Appliance',
    items: [
      { id: 'services', title: 'DHCP & DNS Services' },
      { id: 'system', title: 'System, Users & Audit' },
      { id: 'about', title: 'About & Updates' }
    ]
  }
]

function notify(kind: 'ok' | 'err', msg: string) {
  notice.value = { kind, msg }
}

async function loadAll() {
  try {
    const [c, st] = await Promise.all([api.getConfig(), api.applyStatus()])
    cfg.value = c
    applyStatus.value = st
    const [nicRes, mwRes, ov] = await Promise.all([
      api.listNICs().catch(() => ({ nics: [] })),
      api.multiWAN().catch(() => ({ wan_members: [] })),
      api.monitorOverview().catch(() => null)
    ])
    nics.value = nicRes.nics || []
    wanMembers.value = mwRes.wan_members || []
    if (ov) overview.value = ov
  } catch (e: any) {
    notify('err', e.message)
  }
}

function startTelemetry() {
  stopWS?.()
  stopWS = connectTelemetryWS(
    (frame) => {
      const now = Date.now()
      if (overview.value?.interfaces?.length) {
        const snap: Record<string, { rx: number; tx: number; ts: number }> = {}
        const dt = (now - currTrafficTs.value) / 1000
        let totalRxBps = 0
        let totalTxBps = 0
        for (const i of overview.value.interfaces) {
          snap[i.name] = { rx: i.rx_bytes, tx: i.tx_bytes, ts: currTrafficTs.value }
          const nextI = frame.overview?.interfaces?.find((x) => x.name === i.name)
          if (nextI && dt > 0) {
            totalRxBps += Math.max(0, nextI.rx_bytes - i.rx_bytes) / dt
            totalTxBps += Math.max(0, nextI.tx_bytes - i.tx_bytes) / dt
          }
        }
        prevTraffic.value = snap
        trafficHistory.value = [...trafficHistory.value.slice(-29), { rxBps: totalRxBps, txBps: totalTxBps }]
      }
      currTrafficTs.value = now
      overview.value = frame.overview
      if (frame.apply_status) {
        applyStatus.value = frame.apply_status
      }
    },
    (connected) => {
      wsConnected.value = connected
    }
  )
}

async function checkAuthAndBoot() {
  const st = await api.authStatus()
  auth.value = st
  if (st.csrf_token) setCSRFToken(st.csrf_token)
  if (!st.enabled || st.authenticated) {
    await loadAll()
    startTelemetry()
  }
}

async function submitAuth() {
  loginForm.error = ''
  try {
    const res = auth.value?.needs_setup
      ? await api.setupAdmin(loginForm.username.trim(), loginForm.password)
      : await api.login(loginForm.username.trim(), loginForm.password)
    if (res.csrf_token) setCSRFToken(res.csrf_token)
    loginForm.password = ''
    await checkAuthAndBoot()
  } catch (e: any) {
    loginForm.error = e.message
  }
}

async function logout() {
  await api.logout()
  setCSRFToken('')
  stopWS?.()
  await checkAuthAndBoot()
}

async function applyChanges() {
  try {
    applyStatus.value = await api.applyConfig()
    notify('ok', 'Configuration applied. Confirm within timeout or auto-rollback will trigger.')
  } catch (e: any) {
    notify('err', e.message)
  }
}

async function confirmChanges() {
  try {
    applyStatus.value = await api.confirmConfig()
    notify('ok', 'Configuration committed to disk.')
  } catch (e: any) {
    notify('err', e.message)
  }
}

async function rollbackChanges() {
  try {
    applyStatus.value = await api.rollbackConfig()
    notify('ok', 'Configuration rolled back to last confirmed snapshot.')
    await loadAll()
  } catch (e: any) {
    notify('err', e.message)
  }
}

onMounted(() => {
  void checkAuthAndBoot()
  statusTimer = window.setInterval(async () => {
    if (applyStatus.value?.pending_confirm) {
      try {
        applyStatus.value = await api.applyStatus()
      } catch {
        // ignore
      }
    }
  }, 1000)
})

onBeforeUnmount(() => {
  stopWS?.()
  if (statusTimer !== null) window.clearInterval(statusTimer)
})
</script>

<template>
  <div v-if="auth?.enabled && !auth.authenticated" class="modal-backdrop">
    <form class="modal-card" @submit.prevent="submitAuth">
      <h2 style="margin: 0 0 6px;">
        {{ auth.needs_setup ? 'Initial Administrator Setup' : 'GateOS Sign In' }}
      </h2>
      <p style="margin: 0 0 14px; color: var(--text-secondary); font-size: 12px;">
        {{
          auth.needs_setup
            ? 'Create the first GateOS administrator account (min 8-character password).'
            : 'Authenticate to access the GateOS control plane.'
        }}
      </p>
      <div class="field" style="margin-bottom: 10px;">
        <label>Username</label>
        <input v-model="loginForm.username" autocomplete="username" required />
      </div>
      <div class="field" style="margin-bottom: 14px;">
        <label>Password</label>
        <input v-model="loginForm.password" type="password" autocomplete="current-password" required />
      </div>
      <button type="submit" class="primary" style="width: 100%;">
        {{ auth.needs_setup ? 'Create Admin Account' : 'Sign In' }}
      </button>
      <div v-if="loginForm.error" class="banner banner-err" style="margin-top: 10px;">{{ loginForm.error }}</div>
    </form>
  </div>

  <div class="shell">
    <aside :class="['sidebar', { open: sidebarOpen }]">
      <div class="brand-bar">
        <span class="brand-title">
          <svg width="18" height="18" viewBox="0 0 24 24" fill="none">
            <path d="M12 2L4 5.5V11.5C4 16.5 7.4 20.9 12 22C16.6 20.9 20 16.5 20 11.5V5.5L12 2Z" stroke="#06b6d4" stroke-width="2" />
            <path d="M9 12H15M12 9V15" stroke="#3b82f6" stroke-width="2" stroke-linecap="round" />
          </svg>
          GateOS
        </span>
        <span class="badge badge-info">{{ cfg?.hostname || 'gateos' }}</span>
      </div>

      <nav class="nav-scroll">
        <div v-for="g in navGroups" :key="g.label" class="nav-group">
          <div class="nav-group-label">{{ g.label }}</div>
          <button
            v-for="item in g.items"
            :key="item.id"
            :class="['nav-btn', { active: activeTab === item.id }]"
            @click="activeTab = item.id; sidebarOpen = false"
          >
            <span>{{ item.title }}</span>
          </button>
        </div>
      </nav>

      <div class="sidebar-footer">
        <div style="font-size: 11px; color: var(--text-secondary);">
          {{ auth?.username || 'admin' }} · <span class="mono">{{ auth?.role || 'admin' }}</span>
        </div>
        <button v-if="auth?.enabled" @click="logout">Sign Out</button>
      </div>
    </aside>

    <div class="main-area">
      <header class="topbar">
        <div class="topbar-left">
          <button class="mobile-menu-btn" @click="sidebarOpen = !sidebarOpen">Menu</button>
          <h1 class="topbar-title">{{ navGroups.flatMap((g) => g.items).find((i) => i.id === activeTab)?.title }}</h1>
        </div>
        <div class="topbar-actions" v-if="isAdmin">
          <template v-if="applyStatus?.pending_confirm">
            <span class="badge badge-warn">Confirm within {{ applyStatus.remaining_sec }}s</span>
            <button class="primary" @click="confirmChanges">Confirm</button>
            <button class="danger" @click="rollbackChanges">Rollback</button>
          </template>
          <template v-else>
            <span v-if="applyStatus?.has_staged_changes" class="badge badge-warn">
              <span class="pulse-dot" style="background: #fbbf24;" />
              Staged changes
            </span>
            <button :class="applyStatus?.has_staged_changes ? 'primary' : 'cyan'" @click="applyChanges">Apply Changes</button>
          </template>
        </div>
      </header>

      <main class="workspace" v-if="cfg">
        <Transition name="fade-slide">
          <div v-if="notice" :class="['banner', notice.kind === 'err' ? 'banner-err' : 'banner-ok']">
            <span>{{ notice.msg }}</span>
            <button @click="notice = null">Dismiss</button>
          </div>
        </Transition>

        <Transition name="fade-slide" mode="out-in">
        <div :key="activeTab" class="tab-stack">
        <template v-if="activeTab === 'overview'">
          <div class="kpi-grid">
            <div class="kpi-card">
              <div class="kpi-label">Interfaces</div>
              <div class="kpi-value">{{ (cfg.interfaces || []).length }}</div>
              <div class="kpi-sub">{{ (wanMembers || []).length }} active WAN</div>
            </div>
            <div class="kpi-card">
              <div class="kpi-label">Firewall Policies</div>
              <div class="kpi-value">{{ (cfg.policies || []).length }}</div>
              <div class="kpi-sub">{{ (cfg.nat_rules || []).length }} NAT rules</div>
            </div>
            <div class="kpi-card">
              <div class="kpi-label">Active Conntrack</div>
              <div class="kpi-value">{{ overview && overview.active_conntrack >= 0 ? overview.active_conntrack : 'N/A' }}</div>
              <div class="kpi-sub">{{ overview?.os || 'linux' }} / {{ overview?.arch || 'amd64' }}</div>
            </div>
            <div class="kpi-card">
              <div class="kpi-label">Host CPU &amp; RAM</div>
              <div class="kpi-value">{{ overview?.cpu_percent ?? 0 }}% CPU</div>
              <div class="kpi-sub">
                {{ overview?.host_mem_used_mb ?? 0 }} / {{ overview?.host_mem_total_mb ?? 0 }} MB · App {{ overview?.mem_alloc_mb ?? 0 }} MB
              </div>
            </div>
          </div>

          <MonitoringPanel
            :cfg="cfg"
            :nics="nics"
            :overview="overview"
            :prev-traffic="prevTraffic"
            :curr-traffic-ts="currTrafficTs"
            :traffic-history="trafficHistory"
            :ws-connected="wsConnected"
          />
        </template>

        <NetworkPanel
          v-else-if="activeTab === 'network'"
          :cfg="cfg"
          :nics="nics"
          :wan-members="wanMembers"
          :is-admin="isAdmin"
          @refresh="loadAll"
          @notify="notify"
        />

        <FirewallPanel
          v-else-if="activeTab === 'firewall'"
          :cfg="cfg"
          :is-admin="isAdmin"
          @refresh="loadAll"
          @notify="notify"
        />

        <ServicesSecurityPanel
          v-else-if="activeTab === 'security' || activeTab === 'services' || activeTab === 'vpn'"
          :cfg="cfg"
          :mode="activeTab"
          :is-admin="isAdmin"
          @refresh="loadAll"
          @notify="notify"
        />

        <SystemPanel
          v-else-if="activeTab === 'system'"
          :cfg="cfg"
          :is-admin="isAdmin"
          @refresh="loadAll"
          @notify="notify"
        />

        <AboutPanel
          v-else-if="activeTab === 'about'"
          :is-admin="isAdmin"
          @notify="notify"
        />
        </div>
        </Transition>
      </main>
    </div>
  </div>
</template>
