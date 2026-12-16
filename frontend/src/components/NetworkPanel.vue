<script setup lang="ts">
import { reactive, ref } from 'vue'
import { api } from '../services/api'
import type { GateOSConfig, InterfaceMode, NetworkInterface, PhysicalNIC, WANMember } from '../types/gateos'

const props = defineProps<{
  cfg: GateOSConfig
  nics: PhysicalNIC[]
  wanMembers: WANMember[]
  isAdmin: boolean
}>()

const emit = defineEmits<{
  (e: 'refresh'): void
  (e: 'notify', kind: 'ok' | 'err', msg: string): void
}>()

const editing = ref<NetworkInterface | null>(null)
const editForm = reactive<{
  zone: string
  mode: InterfaceMode
  ip_cidr: string
  gateway: string
  mac: string
  mtu: number
  wan_priority: number
}>({
  zone: 'LAN',
  mode: 'static',
  ip_cidr: '',
  gateway: '',
  mac: '',
  mtu: 1500,
  wan_priority: 0
})

const vlanForm = reactive({
  parent_id: 'port2',
  vlan_id: 20,
  zone: 'DMZ',
  mode: 'static' as InterfaceMode,
  ip_cidr: '10.10.20.1/24'
})

const routeForm = reactive({
  name: '',
  destination: '',
  gateway: '',
  interface_id: '',
  metric: 100
})

function liveIP(iface: NetworkInterface): string {
  if (iface.ip_cidr) return iface.ip_cidr
  const nic = props.nics.find(
    (n) => (iface.mac && n.mac.toLowerCase() === iface.mac.toLowerCase()) || (iface.os_name && n.os_name === iface.os_name)
  )
  if (nic?.ips?.length) return `${nic.ips[0]} (${iface.mode})`
  return '-'
}

function openEdit(iface: NetworkInterface) {
  editing.value = iface
  editForm.zone = iface.zone || ''
  editForm.mode = iface.mode
  editForm.ip_cidr = iface.ip_cidr || ''
  editForm.gateway = iface.gateway || ''
  editForm.mac = iface.mac || ''
  editForm.mtu = iface.mtu || 1500
  editForm.wan_priority = iface.wan_priority || 0
}

async function saveInterface() {
  if (!editing.value) return
  try {
    await api.updateInterface(editing.value.id, {
      zone: editForm.zone,
      mode: editForm.mode,
      ip_cidr: editForm.mode === 'static' ? editForm.ip_cidr : '',
      gateway: editForm.mode === 'static' ? editForm.gateway : '',
      mac: editing.value.vlan_id ? undefined : editForm.mac,
      mtu: Number(editForm.mtu) || 1500,
      wan_priority: Number(editForm.wan_priority) || 0
    })
    editing.value = null
    emit('notify', 'ok', 'Interface staged. Click Apply Changes to activate.')
    emit('refresh')
  } catch (e: any) {
    emit('notify', 'err', e.message)
  }
}

async function addVLAN() {
  try {
    await api.createVLAN({ ...vlanForm, vlan_id: Number(vlanForm.vlan_id) })
    emit('notify', 'ok', 'VLAN created (staged).')
    emit('refresh')
  } catch (e: any) {
    emit('notify', 'err', e.message)
  }
}

async function removeInterface(id: string) {
  try {
    await api.deleteInterface(id)
    emit('notify', 'ok', `Removed ${id} (staged).`)
    emit('refresh')
  } catch (e: any) {
    emit('notify', 'err', e.message)
  }
}

async function addRoute() {
  try {
    await api.addRoute({
      name: routeForm.name,
      enabled: true,
      destination: routeForm.destination,
      gateway: routeForm.gateway,
      interface_id: routeForm.interface_id,
      metric: Number(routeForm.metric) || 0
    })
    routeForm.name = ''
    routeForm.destination = ''
    routeForm.gateway = ''
    emit('notify', 'ok', 'Static route added (staged).')
    emit('refresh')
  } catch (e: any) {
    emit('notify', 'err', e.message)
  }
}

async function removeRoute(id: number) {
  try {
    await api.deleteRoute(id)
    emit('notify', 'ok', `Route #${id} removed (staged).`)
    emit('refresh')
  } catch (e: any) {
    emit('notify', 'err', e.message)
  }
}
</script>

<template>
  <div class="panel">
    <div class="panel-head">
      <div>
        <h2>Logical Interfaces &amp; Hardware Mapping</h2>
        <p class="panel-sub">Ports remain bound to physical NICs by MAC address across reboots and hardware swaps.</p>
      </div>
    </div>
    <div class="table-wrap">
      <table>
        <thead>
          <tr>
            <th>Port</th>
            <th>OS NIC</th>
            <th>MAC</th>
            <th>Zone</th>
            <th>Mode</th>
            <th>IP / CIDR</th>
            <th>MTU</th>
            <th v-if="isAdmin">Actions</th>
          </tr>
        </thead>
        <tbody>
          <tr v-for="iface in cfg.interfaces" :key="iface.id">
            <td class="mono">{{ iface.id }}</td>
            <td class="mono">{{ iface.os_name || 'unbound' }}</td>
            <td class="mono">{{ iface.mac || '-' }}</td>
            <td><span class="badge badge-info">{{ iface.zone || 'none' }}</span></td>
            <td>{{ iface.mode }}</td>
            <td class="mono">{{ liveIP(iface) }}</td>
            <td class="mono">{{ iface.mtu || 1500 }}</td>
            <td v-if="isAdmin" style="display: flex; gap: 6px;">
              <button @click="openEdit(iface)">Edit</button>
              <button v-if="iface.vlan_id" class="danger" @click="removeInterface(iface.id)">Delete</button>
            </td>
          </tr>
        </tbody>
      </table>
    </div>

    <div v-if="editing && isAdmin" class="panel-body" style="border-top: 1px solid var(--border); background: var(--bg-elevated);">
      <h3 style="margin: 0 0 10px; font-size: 13px;">Edit {{ editing.id }}</h3>
      <div class="form-grid">
        <div class="field">
          <label>Zone</label>
          <select v-model="editForm.zone">
            <option value="">Unassigned</option>
            <option v-for="z in cfg.zones" :key="z.id" :value="z.id">{{ z.id }}</option>
          </select>
        </div>
        <div class="field">
          <label>Mode</label>
          <select v-model="editForm.mode">
            <option value="dhcp">dhcp</option>
            <option value="static">static</option>
            <option value="pppoe">pppoe</option>
            <option value="disabled">disabled</option>
          </select>
        </div>
        <div class="field" v-if="editForm.mode === 'static'">
          <label>IP / CIDR</label>
          <input v-model="editForm.ip_cidr" placeholder="10.10.1.1/24" />
        </div>
        <div class="field" v-if="editForm.mode === 'static'">
          <label>Gateway</label>
          <input v-model="editForm.gateway" placeholder="Optional" />
        </div>
        <div class="field" v-if="!editing.vlan_id">
          <label>Bound MAC</label>
          <input v-model="editForm.mac" placeholder="aa:bb:cc:dd:ee:01" />
        </div>
        <div class="field">
          <label>MTU</label>
          <input v-model.number="editForm.mtu" type="number" min="576" max="9216" />
        </div>
        <div class="field" v-if="editForm.zone === 'WAN'">
          <label>WAN Priority (1 = primary)</label>
          <input v-model.number="editForm.wan_priority" type="number" min="0" />
        </div>
        <div style="display: flex; gap: 6px;">
          <button class="primary" @click="saveInterface">Save</button>
          <button @click="editing = null">Cancel</button>
        </div>
      </div>
    </div>
  </div>

  <div class="panel" v-if="isAdmin">
    <div class="panel-head">
      <h2>Create 802.1Q VLAN</h2>
    </div>
    <div class="panel-body form-grid">
      <div class="field">
        <label>Parent Port</label>
        <select v-model="vlanForm.parent_id">
          <option v-for="p in cfg.interfaces.filter((i) => !i.vlan_id)" :key="p.id" :value="p.id">{{ p.id }}</option>
        </select>
      </div>
      <div class="field">
        <label>VLAN ID (1-4094)</label>
        <input v-model.number="vlanForm.vlan_id" type="number" min="1" max="4094" />
      </div>
      <div class="field">
        <label>Zone</label>
        <select v-model="vlanForm.zone">
          <option v-for="z in cfg.zones" :key="z.id" :value="z.id">{{ z.id }}</option>
        </select>
      </div>
      <div class="field">
        <label>IP / CIDR</label>
        <input v-model="vlanForm.ip_cidr" placeholder="10.10.20.1/24" />
      </div>
      <button class="primary" @click="addVLAN">Add VLAN</button>
    </div>
  </div>

  <div class="panel">
    <div class="panel-head">
      <div>
        <h2>Static Routing &amp; Multi-WAN</h2>
        <p class="panel-sub">Active WAN gateways ordered by route metric priority.</p>
      </div>
    </div>
    <div class="table-wrap" v-if="wanMembers.length">
      <table>
        <thead>
          <tr>
            <th>WAN Port</th>
            <th>OS NIC</th>
            <th>Priority</th>
            <th>Mode</th>
            <th>Link</th>
          </tr>
        </thead>
        <tbody>
          <tr v-for="w in wanMembers" :key="w.id">
            <td class="mono">{{ w.id }}</td>
            <td class="mono">{{ w.os_name || '-' }}</td>
            <td><span class="badge badge-info">P{{ w.wan_priority }}</span></td>
            <td>{{ w.mode }}</td>
            <td>
              <span :class="['badge', w.link_detected ? 'badge-ok' : 'badge-warn']">
                {{ w.oper_state }}
              </span>
            </td>
          </tr>
        </tbody>
      </table>
    </div>
    <div class="table-wrap">
      <table>
        <thead>
          <tr>
            <th>ID</th>
            <th>Name</th>
            <th>Destination</th>
            <th>Gateway</th>
            <th>Interface</th>
            <th>Metric</th>
            <th v-if="isAdmin">Action</th>
          </tr>
        </thead>
        <tbody>
          <tr v-for="r in cfg.routes || []" :key="r.id">
            <td class="mono">#{{ r.id }}</td>
            <td>{{ r.name || '-' }}</td>
            <td class="mono">{{ r.destination }}</td>
            <td class="mono">{{ r.gateway }}</td>
            <td class="mono">{{ r.interface_id || 'auto' }}</td>
            <td class="mono">{{ r.metric || 0 }}</td>
            <td v-if="isAdmin"><button class="danger" @click="removeRoute(r.id)">Delete</button></td>
          </tr>
          <tr v-if="!(cfg.routes || []).length">
            <td :colspan="isAdmin ? 7 : 6" style="color: var(--text-muted);">No static routes configured.</td>
          </tr>
        </tbody>
      </table>
    </div>
    <div v-if="isAdmin" class="panel-body form-grid" style="border-top: 1px solid var(--border);">
      <div class="field"><label>Name</label><input v-model="routeForm.name" placeholder="Branch VPN" /></div>
      <div class="field"><label>Destination CIDR</label><input v-model="routeForm.destination" placeholder="192.168.50.0/24" /></div>
      <div class="field"><label>Gateway IP</label><input v-model="routeForm.gateway" placeholder="10.10.1.254" /></div>
      <div class="field">
        <label>Interface</label>
        <select v-model="routeForm.interface_id">
          <option value="">Auto</option>
          <option v-for="i in cfg.interfaces" :key="i.id" :value="i.id">{{ i.id }}</option>
        </select>
      </div>
      <div class="field"><label>Metric</label><input v-model.number="routeForm.metric" type="number" min="0" /></div>
      <button class="primary" @click="addRoute">Add Route</button>
    </div>
  </div>

  <div class="panel">
    <div class="panel-head"><h2>Discovered Physical NICs (sysfs)</h2></div>
    <div class="table-wrap">
      <table>
        <thead>
          <tr><th>OS Name</th><th>MAC</th><th>Live IP</th><th>Driver</th><th>State</th><th>Speed</th></tr>
        </thead>
        <tbody>
          <tr v-for="n in nics" :key="n.os_name">
            <td class="mono">{{ n.os_name }}</td>
            <td class="mono">{{ n.mac }}</td>
            <td class="mono">{{ (n.ips || []).join(', ') || '-' }}</td>
            <td class="mono">{{ n.driver }}</td>
            <td><span :class="['badge', n.link_detected ? 'badge-ok' : 'badge-muted']">{{ n.oper_state }}</span></td>
            <td class="mono">{{ n.speed_mbps }}</td>
          </tr>
          <tr v-if="!nics.length"><td colspan="6" style="color: var(--text-muted);">No physical NICs reported.</td></tr>
        </tbody>
      </table>
    </div>
  </div>
</template>
