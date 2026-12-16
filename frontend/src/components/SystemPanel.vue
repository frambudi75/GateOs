<script setup lang="ts">
import { computed, onMounted, reactive, ref, watch } from 'vue'
import { api } from '../services/api'
import type { AuditEntry, GateOSConfig, RenderPreview, Role, SystemStatusResponse, UserInfo } from '../types/gateos'
import Pagination from './Pagination.vue'

const props = defineProps<{
  cfg: GateOSConfig
  isAdmin: boolean
}>()

const emit = defineEmits<{
  (e: 'refresh'): void
  (e: 'notify', kind: 'ok' | 'err', msg: string): void
}>()

const sysForm = reactive({
  hostname: props.cfg.hostname,
  timezone: props.cfg.system.timezone,
  ntpRaw: (props.cfg.system.ntp_servers || []).join(', '),
  snmpEnabled: props.cfg.system.snmp.enabled,
  snmpComm: props.cfg.system.snmp.community,
  snmpCIDR: props.cfg.system.snmp.allowed_cidr || '10.10.1.0/24',
  sshEnabled: props.cfg.system.ssh?.enabled ?? true,
  sshPort: props.cfg.system.ssh?.port || 22,
  sshPermitRoot: props.cfg.system.ssh?.permit_root ?? false
})

const sysStatus = ref<SystemStatusResponse | null>(null)
const users = ref<UserInfo[]>([])
const newUser = reactive({ username: '', password: '', role: 'viewer' as Role })
const auditEntries = ref<AuditEntry[]>([])
const auditPage = ref(1)
const auditPageSize = ref(10)
const auditFilter = ref('')
watch(auditFilter, () => {
  auditPage.value = 1
})
const filteredAuditEntries = computed(() => {
  const q = auditFilter.value.trim().toLowerCase()
  if (!q) return auditEntries.value
  return auditEntries.value.filter(
    (a) =>
      a.actor.toLowerCase().includes(q) ||
      a.action.toLowerCase().includes(q) ||
      (a.resource || '').toLowerCase().includes(q) ||
      a.outcome.toLowerCase().includes(q)
  )
})
const pagedAuditEntries = computed(() => {
  const start = (auditPage.value - 1) * auditPageSize.value
  return filteredAuditEntries.value.slice(start, start + auditPageSize.value)
})
const preview = ref<RenderPreview | null>(null)
const diag = reactive({ type: 'ping' as 'ping' | 'dns', target: '1.1.1.1', output: '' })

async function saveSystem() {
  try {
    await api.updateSystemSettings(sysForm.hostname, {
      timezone: sysForm.timezone,
      ntp_servers: sysForm.ntpRaw.split(',').map((s) => s.trim()).filter(Boolean),
      snmp: {
        ...props.cfg.system.snmp,
        enabled: sysForm.snmpEnabled,
        community: sysForm.snmpComm,
        allowed_cidr: sysForm.snmpCIDR
      },
      ssh: {
        enabled: sysForm.sshEnabled,
        port: Number(sysForm.sshPort) || 22,
        permit_root: sysForm.sshPermitRoot
      }
    })
    emit('notify', 'ok', 'System settings saved (staged).')
    emit('refresh')
  } catch (e: any) {
    emit('notify', 'err', e.message)
  }
}

async function loadUsers() {
  if (!props.isAdmin) return
  try {
    const res = await api.listUsers()
    users.value = res.users || []
  } catch {
    // PAM-only mode or unauthorized
  }
}

async function addUser() {
  try {
    await api.upsertUser(newUser.username, newUser.password, newUser.role)
    newUser.username = ''
    newUser.password = ''
    emit('notify', 'ok', 'User saved.')
    await loadUsers()
  } catch (e: any) {
    emit('notify', 'err', e.message)
  }
}

async function removeUser(username: string) {
  try {
    await api.deleteUser(username)
    emit('notify', 'ok', `Deleted user ${username}.`)
    await loadUsers()
  } catch (e: any) {
    emit('notify', 'err', e.message)
  }
}

async function loadAudit() {
  try {
    const res = await api.listAudit(50)
    auditEntries.value = res.entries || []
  } catch {
    // ignore
  }
}

async function loadPreview() {
  try {
    preview.value = await api.renderPreview()
  } catch (e: any) {
    emit('notify', 'err', e.message)
  }
}

async function runDiag() {
  try {
    const res = await api.runDiagnostics(diag.type, diag.target)
    diag.output = res.output
  } catch (e: any) {
    emit('notify', 'err', e.message)
  }
}

function exportAuditCSV() {
  const esc = (v: string) => `"${String(v || '').replace(/"/g, '""')}"`
  const header = ['Timestamp', 'Actor', 'Action', 'Resource', 'Outcome'].join(',')
  const rows = filteredAuditEntries.value.map((a) =>
    [a.timestamp, a.actor, a.action, a.resource || '', a.outcome].map(esc).join(',')
  )
  const blob = new Blob([[header, ...rows].join('\n')], { type: 'text/csv;charset=utf-8' })
  const url = URL.createObjectURL(blob)
  const link = document.createElement('a')
  link.href = url
  link.download = `gateos-audit-${new Date().toISOString().slice(0, 10)}.csv`
  link.click()
  URL.revokeObjectURL(url)
}

async function triggerPower(action: 'reboot' | 'shutdown') {
  const label = action === 'reboot' ? 'Reboot' : 'Shut down'
  if (!window.confirm(`${label} this GateOS appliance now? Active network sessions will be interrupted.`)) {
    return
  }
  try {
    const res = await api.systemPower(action)
    emit('notify', 'ok', res.message)
  } catch (e: any) {
    emit('notify', 'err', e.message)
  }
}

async function downloadBackup() {
  try {
    const bundle = await api.backupConfig()
    const blob = new Blob([JSON.stringify(bundle, null, 2)], { type: 'application/json' })
    const url = URL.createObjectURL(blob)
    const a = document.createElement('a')
    a.href = url
    a.download = `gateos-backup-${props.cfg.hostname || 'appliance'}-${new Date().toISOString().slice(0, 10)}.json`
    a.click()
    URL.revokeObjectURL(url)
    emit('notify', 'ok', 'Configuration backup downloaded.')
  } catch (e: any) {
    emit('notify', 'err', e.message)
  }
}

async function onImportFile(ev: Event) {
  const input = ev.target as HTMLInputElement
  const file = input.files?.[0]
  if (!file) return
  try {
    const parsed = JSON.parse(await file.text())
    if (parsed && typeof parsed === 'object' && 'sha256' in parsed && 'config' in parsed) {
      await api.restoreConfig(parsed)
      emit('notify', 'ok', 'Signed backup bundle restored (staged). Click Apply Changes to activate.')
    } else {
      await api.importConfig(parsed as GateOSConfig)
      emit('notify', 'ok', 'Configuration imported (staged). Click Apply Changes to activate.')
    }
    emit('refresh')
  } catch (e: any) {
    emit('notify', 'err', e.message)
  } finally {
    input.value = ''
  }
}

async function loadSystemStatus() {
  try {
    sysStatus.value = await api.systemStatus()
  } catch {
    // ignore
  }
}

onMounted(() => {
  void loadSystemStatus()
  void loadUsers()
  void loadAudit()
})
</script>

<template>
  <div class="panel" v-if="sysStatus">
    <div class="panel-head">
      <div>
        <h2>System &amp; Service Status</h2>
        <p class="panel-sub">
          GateOS v{{ sysStatus.version }} · {{ sysStatus.overview.os }}/{{ sysStatus.overview.arch }} ·
          {{ sysStatus.overview.cpus }} CPU(s) · Uptime {{ sysStatus.overview.uptime_sec }}s
        </p>
      </div>
      <button @click="loadSystemStatus">Refresh Status</button>
    </div>
    <div class="panel-body" style="display: flex; gap: 8px; flex-wrap: wrap;">
      <span v-for="s in sysStatus.services" :key="s.name" :class="['badge', s.active ? 'badge-ok' : 'badge-muted']">
        {{ s.name }}: {{ s.state }}
      </span>
    </div>
  </div>

  <div class="panel">
    <div class="panel-head">
      <h2>System Settings &amp; Backup</h2>
      <div style="display: flex; gap: 8px;">
        <a href="/api/v1/config/export" download="gateos-config.json"><button>Export JSON</button></a>
        <label v-if="isAdmin" style="cursor: pointer;">
          <span style="display: inline-block; padding: 6px 12px; border-radius: 6px; border: 1px solid var(--border-strong); background: var(--bg-elevated); font-weight: 600;">Import JSON</span>
          <input type="file" accept="application/json" style="display: none;" @change="onImportFile" />
        </label>
      </div>
    </div>
    <div class="panel-body form-grid">
      <div class="field"><label>Hostname</label><input v-model="sysForm.hostname" :disabled="!isAdmin" /></div>
      <div class="field"><label>Timezone</label><input v-model="sysForm.timezone" :disabled="!isAdmin" /></div>
      <div class="field"><label>NTP Servers</label><input v-model="sysForm.ntpRaw" :disabled="!isAdmin" /></div>
      <div class="field"><label>SSH Port</label><input v-model.number="sysForm.sshPort" type="number" :disabled="!isAdmin" /></div>
      <div class="field"><label>SNMP Community</label><input v-model="sysForm.snmpComm" :disabled="!isAdmin" /></div>
      <div class="field"><label>SNMP Allowed CIDR</label><input v-model="sysForm.snmpCIDR" :disabled="!isAdmin" /></div>
      <label><input type="checkbox" v-model="sysForm.sshEnabled" :disabled="!isAdmin" /> SSH Enabled</label>
      <label><input type="checkbox" v-model="sysForm.sshPermitRoot" :disabled="!isAdmin" /> SSH Allow Root</label>
      <label><input type="checkbox" v-model="sysForm.snmpEnabled" :disabled="!isAdmin" /> Enable SNMP</label>
      <button v-if="isAdmin" class="primary" @click="saveSystem">Save System</button>
    </div>
  </div>

  <div class="panel" v-if="isAdmin">
    <div class="panel-head"><h2>Users &amp; RBAC</h2></div>
    <div class="table-wrap">
      <table>
        <thead><tr><th>Username</th><th>Role</th><th>Created</th><th>Action</th></tr></thead>
        <tbody>
          <tr v-for="u in users" :key="u.username">
            <td class="mono">{{ u.username }}</td>
            <td><span :class="['badge', u.role === 'admin' ? 'badge-info' : 'badge-muted']">{{ u.role }}</span></td>
            <td class="mono">{{ u.created_at }}</td>
            <td><button class="danger" @click="removeUser(u.username)">Delete</button></td>
          </tr>
          <tr v-if="!users.length"><td colspan="4" style="color: var(--text-muted);">No local users (or PAM mode active).</td></tr>
        </tbody>
      </table>
    </div>
    <div class="panel-body form-grid" style="border-top: 1px solid var(--border);">
      <div class="field"><label>Username</label><input v-model="newUser.username" /></div>
      <div class="field"><label>Password (min 8 chars)</label><input v-model="newUser.password" type="password" /></div>
      <div class="field">
        <label>Role</label>
        <select v-model="newUser.role"><option value="viewer">viewer</option><option value="admin">admin</option></select>
      </div>
      <button class="primary" @click="addUser">Add / Update User</button>
    </div>
  </div>

  <div class="panel">
    <div class="panel-head">
      <div>
        <h2>Configuration Backup &amp; Restore</h2>
        <p class="panel-sub">Download a SHA-256 verified JSON backup bundle or restore an existing configuration.</p>
      </div>
      <div style="display: flex; gap: 8px; flex-wrap: wrap; align-items: center;">
        <button class="cyan" @click="downloadBackup">Download Backup (.json)</button>
        <label v-if="isAdmin" style="display: inline-flex; align-items: center;">
          <span class="badge badge-info" style="cursor: pointer; padding: 7px 12px; border-radius: 6px;">Restore from File</span>
          <input type="file" accept="application/json,.json" style="display: none;" @change="onImportFile" />
        </label>
        <button v-if="isAdmin" @click="triggerPower('reboot')">Reboot</button>
        <button v-if="isAdmin" class="danger" @click="triggerPower('shutdown')">Shutdown</button>
      </div>
    </div>
  </div>

  <div class="panel">
    <div class="panel-head">
      <h2>Diagnostics &amp; Rendered Config Preview</h2>
      <button class="cyan" @click="loadPreview">Render nftables.conf</button>
    </div>
    <div class="panel-body form-grid">
      <div class="field">
        <label>Tool</label>
        <select v-model="diag.type"><option value="ping">ping</option><option value="dns">dns</option></select>
      </div>
      <div class="field"><label>Target</label><input v-model="diag.target" /></div>
      <button class="primary" @click="runDiag">Run Diagnostic</button>
    </div>
    <div v-if="diag.output" class="panel-body"><pre class="code-block">{{ diag.output }}</pre></div>
    <div v-if="preview" class="panel-body"><pre class="code-block">{{ preview.nftables_conf }}</pre></div>
  </div>

  <div class="panel">
    <div class="panel-head">
      <h2>Administrator Audit Trail</h2>
      <div style="display: flex; gap: 8px; align-items: center;">
        <input v-model="auditFilter" placeholder="Filter actor, action, outcome..." style="max-width: 220px;" />
        <button @click="exportAuditCSV" :disabled="!filteredAuditEntries.length">Export CSV</button>
        <button @click="loadAudit">Refresh</button>
      </div>
    </div>
    <div class="table-wrap">
      <table>
        <thead><tr><th>Timestamp</th><th>Actor</th><th>Action</th><th>Resource</th><th>Outcome</th></tr></thead>
        <tbody>
          <tr v-for="(a, idx) in pagedAuditEntries" :key="idx">
            <td class="mono">{{ a.timestamp }}</td>
            <td class="mono">{{ a.actor }}</td>
            <td class="mono">{{ a.action }}</td>
            <td class="mono">{{ a.resource || '-' }}</td>
            <td><span :class="['badge', a.outcome === 'success' ? 'badge-ok' : 'badge-warn']">{{ a.outcome }}</span></td>
          </tr>
          <tr v-if="!filteredAuditEntries.length">
            <td colspan="5" style="color: var(--text-muted);">No matching audit entries.</td>
          </tr>
        </tbody>
      </table>
    </div>
    <Pagination
      :total="filteredAuditEntries.length"
      v-model:page="auditPage"
      v-model:page-size="auditPageSize"
    />
  </div>
</template>
