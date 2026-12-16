<script setup lang="ts">
import { onMounted, ref } from 'vue'
import { api } from '../services/api'
import type { SystemVersionInfo, UpdateCheckResult } from '../types/gateos'

defineProps<{
  isAdmin: boolean
}>()

const emit = defineEmits<{
  notify: [kind: 'ok' | 'err', msg: string]
}>()

const info = ref<SystemVersionInfo | null>(null)
const updateInfo = ref<UpdateCheckResult | null>(null)
const loadingInfo = ref(false)
const checking = ref(false)
const checkError = ref('')
const updating = ref(false)
const updateStatusMsg = ref('')

function formatUptime(sec?: number): string {
  if (sec === undefined || sec === null) return '-'
  const d = Math.floor(sec / 86400)
  const h = Math.floor((sec % 86400) / 3600)
  const m = Math.floor((sec % 3600) / 60)
  const s = sec % 60
  if (d > 0) return `${d}d ${h}h ${m}m`
  if (h > 0) return `${h}h ${m}m`
  return `${m}m ${s}s`
}

function formatBytes(b?: number): string {
  if (!b) return '-'
  return `${(b / (1024 * 1024)).toFixed(2)} MB`
}

async function loadInfo() {
  loadingInfo.value = true
  try {
    info.value = await api.systemVersion()
  } catch (e: any) {
    emit('notify', 'err', e.message)
  } finally {
    loadingInfo.value = false
  }
}

async function checkUpdates() {
  checking.value = true
  checkError.value = ''
  try {
    updateInfo.value = await api.checkUpdate()
  } catch (e: any) {
    checkError.value = e.message
    emit('notify', 'err', `Update check failed: ${e.message}`)
  } finally {
    checking.value = false
  }
}

async function applyUpdateNow() {
  if (!updateInfo.value?.tag_name) return
  updating.value = true
  updateStatusMsg.value = `Downloading ${updateInfo.value.tag_name} from GitHub Releases and verifying binary...`
  try {
    const res = await api.applyUpdate()
    updateStatusMsg.value = res.message || `Updated to ${res.version}. Waiting for gateosd to restart...`
    emit('notify', 'ok', updateStatusMsg.value)

    // Poll /api/v1/health until the restarted daemon comes back online, then reload UI.
    let attempts = 0
    const poll = window.setInterval(async () => {
      attempts++
      try {
        const r = await fetch('/api/v1/health', { cache: 'no-store' })
        if (r.ok) {
          window.clearInterval(poll)
          window.location.reload()
        }
      } catch {
        // daemon is restarting
      }
      if (attempts >= 30) {
        window.clearInterval(poll)
        updating.value = false
        updateStatusMsg.value = 'Update applied. Please refresh the page manually if it did not reload.'
      }
    }, 2000)
  } catch (e: any) {
    updating.value = false
    updateStatusMsg.value = ''
    emit('notify', 'err', `Update failed: ${e.message}`)
  }
}

onMounted(async () => {
  await loadInfo()
  await checkUpdates()
})
</script>

<template>
  <div class="panel">
    <div class="panel-head">
      <div>
        <h2>About GateOS</h2>
        <p class="panel-sub">Platform version, host operating system details, and hardware summary.</p>
      </div>
      <button @click="loadInfo" :disabled="loadingInfo">{{ loadingInfo ? 'Refreshing...' : 'Refresh Info' }}</button>
    </div>
    <div class="panel-body" v-if="info">
      <div class="kpi-grid" style="margin-bottom: 14px;">
        <div class="kpi-card">
          <div class="kpi-label">GateOS Version</div>
          <div class="kpi-value">{{ info.version }}</div>
          <div class="kpi-sub mono">commit {{ info.commit || 'dev' }}</div>
        </div>
        <div class="kpi-card">
          <div class="kpi-label">Host OS / Kernel</div>
          <div class="kpi-value" style="font-size: 16px;">{{ info.distro || info.os }}</div>
          <div class="kpi-sub mono">{{ info.kernel || '-' }} ({{ info.arch }})</div>
        </div>
        <div class="kpi-card">
          <div class="kpi-label">Compute &amp; Memory</div>
          <div class="kpi-value" style="font-size: 18px;">{{ info.cpus ?? '-' }} vCPU · {{ info.mem_total_mb ? `${info.mem_total_mb} MB` : '-' }}</div>
          <div class="kpi-sub">Hostname: {{ info.hostname || '-' }}</div>
        </div>
        <div class="kpi-card">
          <div class="kpi-label">System Uptime</div>
          <div class="kpi-value" style="font-size: 18px;">{{ formatUptime(info.uptime_sec) }}</div>
          <div class="kpi-sub mono">Go {{ info.go_version }}</div>
        </div>
      </div>

      <div class="table-wrap">
        <table>
          <tbody>
            <tr><td style="width: 220px; color: var(--text-secondary);">Product</td><td class="mono">{{ info.product }}</td></tr>
            <tr><td style="color: var(--text-secondary);">Build Date</td><td class="mono">{{ info.build_date || 'unknown' }}</td></tr>
            <tr><td style="color: var(--text-secondary);">GitHub Repository</td><td class="mono">{{ info.github_repo || 'frambudi75/GateOs' }}</td></tr>
            <tr><td style="color: var(--text-secondary);">Active Config SHA-256</td><td class="mono">{{ info.config_sha256 }}</td></tr>
          </tbody>
        </table>
      </div>
    </div>
  </div>

  <div class="panel">
    <div class="panel-head">
      <div>
        <h2>System Updates (GitHub Releases)</h2>
        <p class="panel-sub">Check for new GateOS releases and apply updates directly from GitHub.</p>
      </div>
      <button @click="checkUpdates" :disabled="checking || updating">
        {{ checking ? 'Checking...' : 'Check for Updates' }}
      </button>
    </div>
    <div class="panel-body">
      <div v-if="checking && !updateInfo" style="color: var(--text-muted);">Checking GitHub Releases...</div>
      <div v-else-if="checkError && !updateInfo" style="color: #f87171;">{{ checkError }}</div>
      <div v-else-if="!updateInfo" style="color: var(--text-muted);">Click "Check for Updates" to query GitHub Releases.</div>
      <template v-else>
        <div style="display: flex; flex-wrap: wrap; gap: 12px; align-items: center; justify-content: space-between; margin-bottom: 12px;">
          <div style="display: flex; gap: 10px; align-items: center; flex-wrap: wrap;">
            <span class="mono">Installed: <strong>{{ updateInfo.current_version }}</strong></span>
            <span class="mono">Latest: <strong>{{ updateInfo.tag_name || updateInfo.latest_version }}</strong></span>
            <span v-if="updateInfo.update_available" class="badge badge-warn">Update Available</span>
            <span v-else class="badge badge-ok">Up to Date</span>
          </div>

          <button
            v-if="isAdmin && updateInfo.update_available && updateInfo.asset_url"
            class="primary"
            :disabled="updating"
            @click="applyUpdateNow"
          >
            {{ updating ? 'Updating...' : `Update to ${updateInfo.tag_name} & Restart` }}
          </button>
        </div>

        <div v-if="updateStatusMsg" class="banner banner-ok" style="margin-bottom: 10px;">
          <span>{{ updateStatusMsg }}</span>
        </div>

        <p v-if="updateInfo.message" class="panel-sub" style="margin-bottom: 8px;">{{ updateInfo.message }}</p>

        <div v-if="updateInfo.asset_name" class="mono" style="font-size: 12px; color: var(--text-secondary); margin-bottom: 10px;">
          Package: {{ updateInfo.asset_name }} ({{ formatBytes(updateInfo.asset_size) }})
          <span v-if="updateInfo.published_at"> · Published: {{ updateInfo.published_at }}</span>
          <span v-if="updateInfo.html_url"> · <a :href="updateInfo.html_url" target="_blank" rel="noreferrer" style="color: var(--accent-cyan);">View Release</a></span>
        </div>

        <pre v-if="updateInfo.release_notes" class="code-block" style="max-height: 220px; overflow: auto;">{{ updateInfo.release_notes }}</pre>
      </template>
    </div>
  </div>
</template>
