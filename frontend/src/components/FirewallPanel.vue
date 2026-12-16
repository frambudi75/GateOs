<script setup lang="ts">
import { computed, onMounted, reactive, ref, watch } from 'vue'
import { api } from '../services/api'
import type { GateOSConfig, ListeningPort } from '../types/gateos'
import Pagination from './Pagination.vue'

const props = defineProps<{
  cfg: GateOSConfig
  isAdmin: boolean
}>()

const emit = defineEmits<{
  (e: 'refresh'): void
  (e: 'notify', kind: 'ok' | 'err', msg: string): void
}>()

const blockForm = reactive({
  ip: '',
  label: ''
})

const blockedClients = computed(() =>
  (props.cfg.policies || []).filter(
    (p) => p.action === 'drop' && p.src_addr && p.src_addr !== 'any' && p.dst_zone === 'WAN'
  )
)

async function quickBlockInternet() {
  const ip = blockForm.ip.trim()
  if (!ip) {
    emit('notify', 'err', 'Enter a client IP or CIDR to block (e.g. 10.10.1.50).')
    return
  }
  const hasLAN = (props.cfg.zones || []).some((z) => z.id === 'LAN')
  const hasWAN = (props.cfg.zones || []).some((z) => z.id === 'WAN')
  const srcZone = hasLAN ? 'LAN' : props.cfg.zones?.[0]?.id || 'LAN'
  const dstZone = hasWAN ? 'WAN' : props.cfg.zones?.[1]?.id || 'WAN'
  const label = blockForm.label.trim()
  try {
    await api.addPolicy({
      priority: 20,
      name: label ? `Block Internet: ${label}` : `Block Internet: ${ip}`,
      enabled: true,
      src_zone: srcZone,
      dst_zone: dstZone,
      src_addr: ip,
      dst_addr: 'any',
      protocol: 'any',
      action: 'drop',
      nat: false,
      log: true
    })
    blockForm.ip = ''
    blockForm.label = ''
    emit('notify', 'ok', `Internet access blocked for ${ip} (staged). Click Apply Changes to enforce.`)
    emit('refresh')
  } catch (e: any) {
    emit('notify', 'err', e.message)
  }
}

const pol = reactive({
  priority: 50,
  name: '',
  src_zone: 'LAN',
  dst_zone: 'WAN',
  src_addr: 'any',
  dst_addr: 'any',
  protocol: 'tcp',
  portsRaw: '443',
  action: 'accept' as 'accept' | 'drop' | 'reject',
  nat: true,
  log: false
})

const nat = reactive({
  name: '',
  in_interface: 'port1',
  protocol: 'tcp' as 'tcp' | 'udp',
  ext_port: 443,
  int_ip: '10.10.1.50',
  int_port: 8443
})

async function addPolicy() {
  try {
    const ports = pol.portsRaw
      .split(',')
      .map((s) => parseInt(s.trim(), 10))
      .filter((n) => !Number.isNaN(n) && n > 0)

    await api.addPolicy({
      priority: Number(pol.priority) || 0,
      name: pol.name || `${pol.src_zone} to ${pol.dst_zone}`,
      enabled: true,
      src_zone: pol.src_zone,
      dst_zone: pol.dst_zone,
      src_addr: pol.src_addr || 'any',
      dst_addr: pol.dst_addr || 'any',
      protocol: pol.protocol,
      ports: pol.protocol === 'tcp' || pol.protocol === 'udp' ? ports : undefined,
      action: pol.action,
      nat: pol.nat,
      log: pol.log
    })
    pol.name = ''
    emit('notify', 'ok', 'Firewall policy added (staged).')
    emit('refresh')
  } catch (e: any) {
    emit('notify', 'err', e.message)
  }
}

async function removePolicy(id: number) {
  try {
    await api.deletePolicy(id)
    emit('notify', 'ok', `Policy #${id} removed (staged).`)
    emit('refresh')
  } catch (e: any) {
    emit('notify', 'err', e.message)
  }
}

async function addNAT() {
  try {
    await api.addNAT({
      name: nat.name || `DNAT ${nat.ext_port}`,
      enabled: true,
      in_interface: nat.in_interface,
      protocol: nat.protocol,
      ext_port: Number(nat.ext_port),
      int_ip: nat.int_ip,
      int_port: Number(nat.int_port)
    })
    nat.name = ''
    emit('notify', 'ok', 'NAT rule added (staged).')
    emit('refresh')
  } catch (e: any) {
    emit('notify', 'err', e.message)
  }
}

const listeningPorts = ref<ListeningPort[]>([])

async function loadListeningPorts() {
  try {
    const res = await api.listeningPorts()
    listeningPorts.value = res.ports || []
  } catch {
    // ignore
  }
}

function usePortInDNAT(lp: ListeningPort) {
  if (lp.protocol === 'tcp' || lp.protocol === 'udp') {
    nat.protocol = lp.protocol
  }
  nat.ext_port = lp.port
  nat.int_port = lp.port
  if (!nat.name) {
    nat.name = `Forward ${lp.protocol.toUpperCase()} ${lp.port}`
  }
}

const polPage = ref(1)
const polPageSize = ref(10)
const policyFilter = ref('')
watch(policyFilter, () => {
  polPage.value = 1
})
const sortedPolicies = computed(() => {
  const q = policyFilter.value.trim().toLowerCase()
  const list = [...(props.cfg.policies || [])].sort((a, b) => a.priority - b.priority)
  if (!q) return list
  return list.filter(
    (p) =>
      p.name.toLowerCase().includes(q) ||
      p.src_zone.toLowerCase().includes(q) ||
      p.dst_zone.toLowerCase().includes(q) ||
      (p.src_addr || '').toLowerCase().includes(q) ||
      (p.dst_addr || '').toLowerCase().includes(q) ||
      p.action.toLowerCase().includes(q)
  )
})
const pagedPolicies = computed(() => {
  const start = (polPage.value - 1) * polPageSize.value
  return sortedPolicies.value.slice(start, start + polPageSize.value)
})

const lpPage = ref(1)
const lpPageSize = ref(10)

onMounted(() => {
  void loadListeningPorts()
})

async function togglePolicy(id: number) {
  try {
    const updated = await api.togglePolicy(id)
    emit('notify', 'ok', `Policy #${id} ${updated.enabled ? 'enabled' : 'disabled'} (staged).`)
    emit('refresh')
  } catch (e: any) {
    emit('notify', 'err', e.message)
  }
}

async function toggleNAT(id: number) {
  try {
    const updated = await api.toggleNAT(id)
    emit('notify', 'ok', `DNAT #${id} ${updated.enabled ? 'enabled' : 'disabled'} (staged).`)
    emit('refresh')
  } catch (e: any) {
    emit('notify', 'err', e.message)
  }
}

async function removeNAT(id: number) {
  try {
    await api.deleteNAT(id)
    emit('notify', 'ok', `NAT #${id} removed (staged).`)
    emit('refresh')
  } catch (e: any) {
    emit('notify', 'err', e.message)
  }
}
</script>

<template>
  <div class="panel" v-if="isAdmin">
    <div class="panel-head">
      <div>
        <h2>Quick Block Client Internet (IP / PC)</h2>
        <p class="panel-sub">Cut internet access (<code>LAN → WAN</code>, Priority 20 <code>drop</code>) for a specific PC or subnet. Click <strong>Apply Changes</strong> after blocking.</p>
      </div>
    </div>
    <div class="panel-body form-grid">
      <div class="field"><label>Client IP / CIDR</label><input v-model="blockForm.ip" placeholder="10.10.1.50" /></div>
      <div class="field"><label>PC / Note (optional)</label><input v-model="blockForm.label" placeholder="PC-Kasir" /></div>
      <button class="danger" @click="quickBlockInternet">Block Internet</button>
    </div>
    <div v-if="blockedClients.length" class="panel-body" style="border-top: 1px solid var(--border); display: flex; gap: 8px; flex-wrap: wrap; align-items: center;">
      <span style="font-size: 12px; color: var(--text-secondary);">Blocked Clients:</span>
      <span v-for="b in blockedClients" :key="b.id" class="badge badge-err" style="gap: 8px; padding: 4px 10px;">
        <span class="mono">{{ b.src_addr }}</span>
        <span v-if="b.name">({{ b.name.replace(/^Block Internet:\s*/i, '') }})</span>
        <button style="padding: 1px 6px; font-size: 11px;" @click="removePolicy(b.id)">Unblock</button>
      </span>
    </div>
  </div>

  <div class="panel">
    <div class="panel-head">
      <div>
        <h2>Firewall Policies (Zone-Based, IPv4/IPv6)</h2>
        <p class="panel-sub">Default policy is deny-by-default; explicit rules are evaluated by priority.</p>
      </div>
      <input v-model="policyFilter" placeholder="Filter name, zone, IP, action..." style="max-width: 240px;" />
    </div>
    <div class="table-wrap">
      <table>
        <thead>
          <tr>
            <th>Priority</th>
            <th>ID</th>
            <th>Status</th>
            <th>Name</th>
            <th>Zones</th>
            <th>Source / Dest</th>
            <th>Proto / Ports</th>
            <th>Action</th>
            <th>NAT</th>
            <th v-if="isAdmin">Actions</th>
          </tr>
        </thead>
        <tbody>
          <tr v-for="p in pagedPolicies" :key="p.id" :style="{ opacity: p.enabled ? 1 : 0.55 }">
            <td class="mono">{{ p.priority }}</td>
            <td class="mono">#{{ p.id }}</td>
            <td><span :class="['badge', p.enabled ? 'badge-ok' : 'badge-muted']">{{ p.enabled ? 'active' : 'off' }}</span></td>
            <td>{{ p.name }}</td>
            <td class="mono">{{ p.src_zone }} → {{ p.dst_zone }}</td>
            <td class="mono">{{ p.src_addr || 'any' }} → {{ p.dst_addr || 'any' }}</td>
            <td class="mono">
              {{ p.protocol }}
              <span v-if="p.ports?.length">({{ p.ports.join(',') }})</span>
            </td>
            <td>
              <span :class="['badge', p.action === 'accept' ? 'badge-ok' : 'badge-err']">{{ p.action }}</span>
            </td>
            <td>{{ p.nat ? 'Masquerade' : '-' }}</td>
            <td v-if="isAdmin" style="display: flex; gap: 6px;">
              <button @click="togglePolicy(p.id)">{{ p.enabled ? 'Disable' : 'Enable' }}</button>
              <button class="danger" @click="removePolicy(p.id)">Delete</button>
            </td>
          </tr>
        </tbody>
      </table>
    </div>
    <Pagination
      :total="sortedPolicies.length"
      v-model:page="polPage"
      v-model:page-size="polPageSize"
    />
    <div v-if="isAdmin" class="panel-body" style="border-top: 1px solid var(--border);">
      <div class="form-grid">
      <div class="field"><label>Priority (lower = first)</label><input v-model.number="pol.priority" type="number" min="1" /></div>
      <div class="field"><label>Name</label><input v-model="pol.name" placeholder="Block Bad IP / Allow HTTPS" /></div>
      <div class="field">
        <label>Src Zone</label>
        <select v-model="pol.src_zone"><option v-for="z in cfg.zones" :key="z.id" :value="z.id">{{ z.id }}</option></select>
      </div>
      <div class="field">
        <label>Dst Zone</label>
        <select v-model="pol.dst_zone"><option v-for="z in cfg.zones" :key="z.id" :value="z.id">{{ z.id }}</option></select>
      </div>
      <div class="field"><label>Src IP/CIDR</label><input v-model="pol.src_addr" /></div>
      <div class="field"><label>Dst IP/CIDR</label><input v-model="pol.dst_addr" /></div>
      <div class="field">
        <label>Protocol</label>
        <select v-model="pol.protocol">
          <option value="any">any</option>
          <option value="tcp">tcp</option>
          <option value="udp">udp</option>
          <option value="icmp">icmp</option>
          <option value="icmpv6">icmpv6</option>
        </select>
      </div>
      <div class="field" v-if="pol.protocol === 'tcp' || pol.protocol === 'udp'">
        <label>Ports (comma-sep)</label>
        <input v-model="pol.portsRaw" placeholder="80,443" />
      </div>
      <div class="field">
        <label>Action</label>
        <select v-model="pol.action">
          <option value="accept">accept</option>
          <option value="drop">drop</option>
          <option value="reject">reject</option>
        </select>
      </div>
      <button class="primary" @click="addPolicy">Add Policy</button>
      </div>
      <p class="panel-sub" style="margin-top: 8px;">
        Tip: To block a specific IP or site subnet, set <strong>Priority &lt; 100</strong> (e.g. <code>10</code>) with <strong>Action = drop</strong> so it runs before <em>Allow LAN to WAN (100)</em>.
      </p>
    </div>
  </div>

  <div class="panel">
    <div class="panel-head">
      <div>
        <h2>Port Forwarding (DNAT)</h2>
        <p class="panel-sub">After adding a DNAT rule from WAN, add an <strong>accept</strong> policy (WAN → LAN) for the internal IP &amp; port.</p>
      </div>
    </div>
    <div class="table-wrap">
      <table>
        <thead>
          <tr><th>ID</th><th>Status</th><th>Name</th><th>In</th><th>Proto</th><th>Ext Port</th><th>Internal Target</th><th v-if="isAdmin">Actions</th></tr>
        </thead>
        <tbody>
          <tr v-for="n in cfg.nat_rules || []" :key="n.id" :style="{ opacity: n.enabled ? 1 : 0.55 }">
            <td class="mono">#{{ n.id }}</td>
            <td><span :class="['badge', n.enabled ? 'badge-ok' : 'badge-muted']">{{ n.enabled ? 'active' : 'off' }}</span></td>
            <td>{{ n.name }}</td>
            <td class="mono">{{ n.in_interface }}</td>
            <td class="mono">{{ n.protocol }}</td>
            <td class="mono">{{ n.ext_port }}</td>
            <td class="mono">{{ n.int_ip }}:{{ n.int_port }}</td>
            <td v-if="isAdmin" style="display: flex; gap: 6px;">
              <button @click="toggleNAT(n.id)">{{ n.enabled ? 'Disable' : 'Enable' }}</button>
              <button class="danger" @click="removeNAT(n.id)">Delete</button>
            </td>
          </tr>
          <tr v-if="!(cfg.nat_rules || []).length">
            <td :colspan="isAdmin ? 8 : 7" style="color: var(--text-muted);">No DNAT rules configured.</td>
          </tr>
        </tbody>
      </table>
    </div>
    <div v-if="isAdmin" class="panel-body form-grid" style="border-top: 1px solid var(--border);">
      <div class="field"><label>Name</label><input v-model="nat.name" placeholder="Web Ingress" /></div>
      <div class="field">
        <label>In Interface</label>
        <select v-model="nat.in_interface"><option v-for="i in cfg.interfaces" :key="i.id" :value="i.id">{{ i.id }}</option></select>
      </div>
      <div class="field">
        <label>Protocol</label>
        <select v-model="nat.protocol"><option value="tcp">tcp</option><option value="udp">udp</option></select>
      </div>
      <div class="field"><label>Ext Port</label><input v-model.number="nat.ext_port" type="number" /></div>
      <div class="field"><label>Internal IP</label><input v-model="nat.int_ip" /></div>
      <div class="field"><label>Internal Port</label><input v-model.number="nat.int_port" type="number" /></div>
      <button class="primary" @click="addNAT">Add DNAT</button>
    </div>
  </div>

  <div class="panel">
    <div class="panel-head">
      <div>
        <h2>System Listening Ports (Linux Host)</h2>
        <p class="panel-sub">Active TCP/UDP sockets detected on this GateOS system.</p>
      </div>
      <button @click="loadListeningPorts">Refresh Ports</button>
    </div>
    <div class="table-wrap">
      <table>
        <thead><tr><th>Protocol</th><th>Local Address</th><th>Port</th><th v-if="isAdmin">Action</th></tr></thead>
        <tbody>
          <tr v-for="(lp, idx) in listeningPorts.slice((lpPage - 1) * lpPageSize, lpPage * lpPageSize)" :key="idx">
            <td class="mono">{{ lp.protocol.toUpperCase() }}</td>
            <td class="mono">{{ lp.local_addr }}</td>
            <td class="mono">{{ lp.port }}</td>
            <td v-if="isAdmin"><button class="cyan" @click="usePortInDNAT(lp)">Use in DNAT</button></td>
          </tr>
          <tr v-if="!listeningPorts.length">
            <td :colspan="isAdmin ? 4 : 3" style="color: var(--text-muted);">No listening ports reported.</td>
          </tr>
        </tbody>
      </table>
    </div>
    <Pagination
      :total="listeningPorts.length"
      v-model:page="lpPage"
      v-model:page-size="lpPageSize"
    />
  </div>
</template>
