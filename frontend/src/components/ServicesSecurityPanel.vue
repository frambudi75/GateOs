<script setup lang="ts">
import { computed, onMounted, reactive, ref, watch } from 'vue'
import { api } from '../services/api'
import type { DHCPLease, FeedStatus, GateOSConfig, SecurityEvent } from '../types/gateos'
import Pagination from './Pagination.vue'

const props = defineProps<{
  cfg: GateOSConfig
  mode: 'security' | 'services' | 'vpn'
  isAdmin: boolean
}>()

const emit = defineEmits<{
  (e: 'refresh'): void
  (e: 'notify', kind: 'ok' | 'err', msg: string): void
}>()

const feeds = ref<FeedStatus[]>([])
const syncing = ref(false)
const syncingRules = ref(false)
const secEvents = ref<SecurityEvent[]>([])
const evPage = ref(1)
const evPageSize = ref(10)
const evFilter = ref('')
watch(evFilter, () => {
  evPage.value = 1
})
const filteredSecEvents = computed(() => {
  const q = evFilter.value.trim().toLowerCase()
  if (!q) return secEvents.value
  return secEvents.value.filter(
    (e) =>
      e.signature.toLowerCase().includes(q) ||
      (e.src_ip || '').toLowerCase().includes(q) ||
      (e.dst_ip || '').toLowerCase().includes(q) ||
      e.source.toLowerCase().includes(q)
  )
})
const pagedSecEvents = computed(() => {
  const start = (evPage.value - 1) * evPageSize.value
  return filteredSecEvents.value.slice(start, start + evPageSize.value)
})

const idsForm = reactive({
  enabled: props.cfg.ids?.enabled ?? false,
  mode: (props.cfg.ids?.mode || 'ids') as 'ids' | 'ips',
  nfqueue_num: props.cfg.ids?.nfqueue_num ?? 3
})
const leases = ref<DHCPLease[]>([])
const leasePage = ref(1)
const leasePageSize = ref(10)
const leaseFilter = ref('')
watch(leaseFilter, () => {
  leasePage.value = 1
})
const filteredLeases = computed(() => {
  const q = leaseFilter.value.trim().toLowerCase()
  if (!q) return leases.value
  return leases.value.filter(
    (l) =>
      l.hostname.toLowerCase().includes(q) ||
      l.ip.toLowerCase().includes(q) ||
      l.mac.toLowerCase().includes(q)
  )
})
const pagedLeases = computed(() => {
  const start = (leasePage.value - 1) * leasePageSize.value
  return filteredLeases.value.slice(start, start + leasePageSize.value)
})
const newRecord = reactive({ hostname: '', ip: '' })

const tf = reactive({
  enabled: props.cfg.threat_filter.enabled,
  block_malware: props.cfg.threat_filter.block_malware,
  block_phishing: props.cfg.threat_filter.block_phishing,
  block_ads: props.cfg.threat_filter.block_ads,
  ip_threat_feed: props.cfg.threat_filter.ip_threat_feed,
  customRaw: (props.cfg.threat_filter.custom_blocked || []).join('\n')
})

const dhcp = reactive({
  interface_id: 'port2',
  enabled: true,
  range_start: '10.10.1.100',
  range_end: '10.10.1.200',
  lease_time: '12h',
  dnsRaw: '10.10.1.1, 1.1.1.1'
})

const dns = reactive({
  local_domain: props.cfg.dns?.local_domain || 'gateos.lan',
  upstreamRaw: (props.cfg.dns?.upstream_servers || ['1.1.1.1', '9.9.9.9']).join(', ')
})

const wg = reactive({
  enabled: props.cfg.wireguard.enabled,
  interface: props.cfg.wireguard.interface || 'wg0',
  listen_port: props.cfg.wireguard.listen_port || 51820,
  address_cidr: props.cfg.wireguard.address_cidr || '10.20.0.1/24'
})

const wgPeer = reactive({
  name: '',
  endpoint: '',
  client_ip: '10.20.0.2',
  tunnel_mode: 'split' as 'split' | 'full'
})
const clientConf = ref('')

watch(
  () => props.cfg,
  (c) => {
    tf.enabled = c.threat_filter.enabled
    tf.block_malware = c.threat_filter.block_malware
    tf.block_phishing = c.threat_filter.block_phishing
    tf.block_ads = c.threat_filter.block_ads
    tf.ip_threat_feed = c.threat_filter.ip_threat_feed
    tf.customRaw = (c.threat_filter.custom_blocked || []).join('\n')
    dns.local_domain = c.dns?.local_domain || 'gateos.lan'
    dns.upstreamRaw = (c.dns?.upstream_servers || []).join(', ')
    wg.enabled = c.wireguard.enabled
    wg.listen_port = c.wireguard.listen_port
    wg.address_cidr = c.wireguard.address_cidr
  },
  { deep: true }
)

async function loadFeeds() {
  try {
    const res = await api.getFeeds()
    feeds.value = res.feeds || []
  } catch {
    // ignore
  }
}

async function saveThreatFilter() {
  try {
    await api.updateThreatFilter({
      enabled: tf.enabled,
      block_malware: tf.block_malware,
      block_phishing: tf.block_phishing,
      block_ads: tf.block_ads,
      ip_threat_feed: tf.ip_threat_feed,
      custom_blocked: tf.customRaw
        .split(/\r?\n/)
        .map((s) => s.trim())
        .filter(Boolean)
    })
    emit('notify', 'ok', 'Threat filter saved (staged).')
    emit('refresh')
  } catch (e: any) {
    emit('notify', 'err', e.message)
  }
}

async function syncFeedsNow() {
  syncing.value = true
  try {
    const res = await api.updateFeeds()
    feeds.value = res.feeds || []
    emit('notify', 'ok', 'Threat intelligence feeds synchronized.')
  } catch (e: any) {
    emit('notify', 'err', e.message)
  } finally {
    syncing.value = false
  }
}

async function saveDHCP() {
  try {
    await api.upsertDHCPPool(dhcp.interface_id, {
      interface_id: dhcp.interface_id,
      enabled: dhcp.enabled,
      range_start: dhcp.range_start,
      range_end: dhcp.range_end,
      lease_time: dhcp.lease_time,
      dns_servers: dhcp.dnsRaw
        .split(',')
        .map((s) => s.trim())
        .filter(Boolean)
    })
    emit('notify', 'ok', `DHCP pool for ${dhcp.interface_id} saved (staged).`)
    emit('refresh')
  } catch (e: any) {
    emit('notify', 'err', e.message)
  }
}

async function saveDNS() {
  try {
    await api.updateDNS({
      local_domain: dns.local_domain,
      upstream_servers: dns.upstreamRaw
        .split(',')
        .map((s) => s.trim())
        .filter(Boolean),
      custom_records: props.cfg.dns?.custom_records || []
    })
    emit('notify', 'ok', 'DNS settings saved (staged).')
    emit('refresh')
  } catch (e: any) {
    emit('notify', 'err', e.message)
  }
}

async function saveWG() {
  try {
    await api.updateWireGuard({
      ...props.cfg.wireguard,
      enabled: wg.enabled,
      interface: wg.interface,
      listen_port: Number(wg.listen_port),
      address_cidr: wg.address_cidr
    })
    emit('notify', 'ok', 'WireGuard settings saved (staged).')
    emit('refresh')
  } catch (e: any) {
    emit('notify', 'err', e.message)
  }
}

async function provisionPeer() {
  try {
    const res = await api.provisionWGClient(wgPeer)
    clientConf.value = res.client_conf
    wgPeer.name = ''
    emit('notify', 'ok', `Peer ${res.name} provisioned (staged).`)
    emit('refresh')
  } catch (e: any) {
    emit('notify', 'err', e.message)
  }
}

async function deletePeer(name: string) {
  try {
    await api.deleteWGPeer(name)
    emit('notify', 'ok', `Peer ${name} removed (staged).`)
    emit('refresh')
  } catch (e: any) {
    emit('notify', 'err', e.message)
  }
}

async function loadDHCPLeases() {
  try {
    const res = await api.listDHCPLeases()
    leases.value = res.leases || []
  } catch {
    leases.value = []
  }
}

function formatLeaseRemaining(sec: number): string {
  if (sec < 0) return 'static'
  if (sec === 0) return 'expired'
  const h = Math.floor(sec / 3600)
  const m = Math.floor((sec % 3600) / 60)
  return h > 0 ? `${h}h ${m}m` : `${m}m`
}

async function addDNSRecord() {
  const host = newRecord.hostname.trim().toLowerCase()
  const ip = newRecord.ip.trim()
  if (!host || !ip) return
  try {
    const next = [...(props.cfg.dns?.custom_records || []), { hostname: host, ip, enabled: true }]
    await api.updateDNS({
      local_domain: dns.local_domain,
      upstream_servers: dns.upstreamRaw.split(',').map((s) => s.trim()).filter(Boolean),
      custom_records: next
    })
    newRecord.hostname = ''
    newRecord.ip = ''
    emit('notify', 'ok', `Local DNS override ${host} → ${ip} added (staged).`)
    emit('refresh')
  } catch (e: any) {
    emit('notify', 'err', e.message)
  }
}

async function removeDNSRecord(idx: number) {
  try {
    const next = (props.cfg.dns?.custom_records || []).filter((_, i) => i !== idx)
    await api.updateDNS({
      local_domain: dns.local_domain,
      upstream_servers: dns.upstreamRaw.split(',').map((s) => s.trim()).filter(Boolean),
      custom_records: next
    })
    emit('notify', 'ok', 'Local DNS override removed (staged).')
    emit('refresh')
  } catch (e: any) {
    emit('notify', 'err', e.message)
  }
}

function findBlockedPolicy(ip: string) {
  return (props.cfg.policies || []).find(
    (p) => p.action === 'drop' && p.dst_zone === 'WAN' && (p.src_addr === ip || p.src_addr === `${ip}/32`)
  )
}

async function blockLeaseInternet(ip: string, hostname: string) {
  try {
    const label = hostname && hostname !== '-' ? `${hostname} (${ip})` : ip
    await api.addPolicy({
      priority: 20,
      name: `Block Internet: ${label}`,
      enabled: true,
      src_zone: 'LAN',
      dst_zone: 'WAN',
      src_addr: ip,
      dst_addr: 'any',
      protocol: 'any',
      action: 'drop',
      nat: false,
      log: true
    })
    emit('notify', 'ok', `Internet blocked for ${ip} (staged). Click Apply Changes to enforce.`)
    emit('refresh')
  } catch (e: any) {
    emit('notify', 'err', e.message)
  }
}

async function unblockLeaseInternet(id: number, ip: string) {
  try {
    await api.deletePolicy(id)
    emit('notify', 'ok', `Internet unblocked for ${ip} (staged). Click Apply Changes to enforce.`)
    emit('refresh')
  } catch (e: any) {
    emit('notify', 'err', e.message)
  }
}

async function loadSecurityEvents() {
  try {
    const res = await api.securityEvents(200)
    secEvents.value = res.events || []
  } catch {
    secEvents.value = []
  }
}

async function saveIDS() {
  try {
    await api.updateIDS({
      enabled: idsForm.enabled,
      mode: idsForm.mode,
      nfqueue_num: Number(idsForm.nfqueue_num) || 0
    })
    emit('notify', 'ok', 'Suricata IDS/IPS settings saved (staged). Click Apply Changes to activate.')
    emit('refresh')
  } catch (e: any) {
    emit('notify', 'err', e.message)
  }
}

async function syncIDSRulesNow() {
  syncingRules.value = true
  try {
    const res = await api.updateIDSRules()
    emit('notify', 'ok', res.message)
  } catch (e: any) {
    emit('notify', 'err', e.message)
  } finally {
    syncingRules.value = false
  }
}

onMounted(() => {
  if (props.mode === 'security') {
    void loadFeeds()
    void loadSecurityEvents()
  }
  if (props.mode === 'services') void loadDHCPLeases()
})
</script>

<template>
  <template v-if="mode === 'security'">
    <div class="panel">
      <div class="panel-head">
        <div>
          <h2>Threat Intelligence &amp; DNS Filtering</h2>
          <p class="panel-sub">Spamhaus IP blocklists and dnsmasq sinkholing for malware/phishing/ads.</p>
        </div>
        <button v-if="isAdmin" class="cyan" :disabled="syncing" @click="syncFeedsNow">
          {{ syncing ? 'Syncing...' : 'Sync Threat Feeds' }}
        </button>
      </div>
      <div class="panel-body">
        <div class="form-grid" style="margin-bottom: 12px;">
          <label><input type="checkbox" v-model="tf.enabled" :disabled="!isAdmin" /> Filtering Enabled</label>
          <label><input type="checkbox" v-model="tf.block_malware" :disabled="!isAdmin" /> Block Malware</label>
          <label><input type="checkbox" v-model="tf.block_phishing" :disabled="!isAdmin" /> Block Phishing</label>
          <label><input type="checkbox" v-model="tf.block_ads" :disabled="!isAdmin" /> Block Ads</label>
          <label><input type="checkbox" v-model="tf.ip_threat_feed" :disabled="!isAdmin" /> IP Threat Set</label>
        </div>
        <div class="field" style="margin-bottom: 10px;">
          <label>Custom Blocked Domains (one per line)</label>
          <textarea v-model="tf.customRaw" rows="3" placeholder="example.com&#10;ads.example.net" :disabled="!isAdmin"></textarea>
          <span class="panel-sub">Domains entered here are blocked (sinkholed to <code>0.0.0.0</code>) for LAN clients using GateOS as DNS. Save Filter, then click Apply Changes.</span>
        </div>
        <button v-if="isAdmin" class="primary" @click="saveThreatFilter">Save Filter</button>
      </div>
      <div class="table-wrap">
        <table>
          <thead><tr><th>Feed</th><th>Kind</th><th>Entries</th><th>Last Updated</th><th>Status</th></tr></thead>
          <tbody>
            <tr v-for="f in feeds" :key="f.id">
              <td class="mono">{{ f.id }}</td>
              <td>{{ f.kind }}</td>
              <td class="mono">{{ f.entries }}</td>
              <td class="mono">{{ f.last_updated || '-' }}</td>
              <td><span :class="['badge', f.error ? 'badge-err' : 'badge-ok']">{{ f.error || 'ok' }}</span></td>
            </tr>
            <tr v-if="!feeds.length"><td colspan="5" style="color: var(--text-muted);">No feed sync history yet.</td></tr>
          </tbody>
        </table>
      </div>
    </div>

    <div class="panel">
      <div class="panel-head">
        <div>
          <h2>Suricata IDS/IPS (Malware &amp; Ransomware Detection)</h2>
          <p class="panel-sub">Inspects gateway traffic for C2 beacons, SMBv1/EternalBlue lateral probes, port scans, and Emerging Threats signatures. Requires <code>suricata</code> installed on the appliance.</p>
        </div>
        <button v-if="isAdmin" class="cyan" :disabled="syncingRules" @click="syncIDSRulesNow">
          {{ syncingRules ? 'Updating Rules...' : 'Update ET Ruleset' }}
        </button>
      </div>
      <div class="panel-body form-grid">
        <label style="display: flex; align-items: center; gap: 6px;">
          <input type="checkbox" v-model="idsForm.enabled" :disabled="!isAdmin" />
          Enable Suricata IDS/IPS
        </label>
        <div class="field">
          <label>Engine Mode</label>
          <select v-model="idsForm.mode" :disabled="!isAdmin">
            <option value="ids">IDS (Alert Only)</option>
            <option value="ips">IPS (Inline Drop via NFQueue)</option>
          </select>
        </div>
        <div class="field" v-if="idsForm.mode === 'ips'">
          <label>NFQueue Number</label>
          <input v-model.number="idsForm.nfqueue_num" type="number" min="0" :disabled="!isAdmin" />
        </div>
        <button v-if="isAdmin" class="primary" @click="saveIDS">Save IDS/IPS</button>
      </div>
    </div>

    <div class="panel">
      <div class="panel-head">
        <div>
          <h2>Security Alerts (IDS/IPS &amp; Threat Blocks)</h2>
          <p class="panel-sub">Real-time alerts from Suricata (<code>eve.json</code>) and <code>GATEOS-THREAT-DROP</code> events.</p>
        </div>
        <div style="display: flex; gap: 8px; align-items: center;">
          <input v-model="evFilter" placeholder="Filter signature, IP..." style="max-width: 220px;" />
          <button @click="loadSecurityEvents">Refresh Alerts</button>
        </div>
      </div>
      <div class="table-wrap">
        <table>
          <thead><tr><th>Timestamp</th><th>Source</th><th>Severity</th><th>Signature</th><th>Flow</th><th>Action</th></tr></thead>
          <tbody>
            <tr v-for="(ev, idx) in pagedSecEvents" :key="idx">
              <td class="mono">{{ ev.timestamp }}</td>
              <td class="mono">{{ ev.source }}</td>
              <td>
                <span :class="['badge', ev.severity <= 1 ? 'badge-err' : ev.severity === 2 ? 'badge-warn' : 'badge-info']">
                  {{ ev.severity <= 1 ? 'High' : ev.severity === 2 ? 'Medium' : 'Info' }}
                </span>
              </td>
              <td>{{ ev.signature }}</td>
              <td class="mono">{{ ev.src_ip || '-' }} → {{ ev.dst_ip || '-' }}</td>
              <td><span class="badge badge-warn">{{ ev.action || 'alert' }}</span></td>
            </tr>
            <tr v-if="!filteredSecEvents.length">
              <td colspan="6" style="color: var(--text-muted);">No security alerts recorded yet.</td>
            </tr>
          </tbody>
        </table>
      </div>
      <Pagination :total="filteredSecEvents.length" v-model:page="evPage" v-model:page-size="evPageSize" />
    </div>
  </template>

  <template v-else-if="mode === 'services'">
    <div class="panel">
      <div class="panel-head"><h2>DHCP Server Pools</h2></div>
      <div class="table-wrap">
        <table>
          <thead><tr><th>Interface</th><th>Enabled</th><th>Range</th><th>Lease</th><th>DNS</th></tr></thead>
          <tbody>
            <tr v-for="p in cfg.dhcp_pools" :key="p.interface_id">
              <td class="mono">{{ p.interface_id }}</td>
              <td><span :class="['badge', p.enabled ? 'badge-ok' : 'badge-muted']">{{ p.enabled ? 'active' : 'off' }}</span></td>
              <td class="mono">{{ p.range_start }} – {{ p.range_end }}</td>
              <td class="mono">{{ p.lease_time }}</td>
              <td class="mono">{{ (p.dns_servers || []).join(', ') }}</td>
            </tr>
          </tbody>
        </table>
      </div>
      <div v-if="isAdmin" class="panel-body form-grid" style="border-top: 1px solid var(--border);">
        <div class="field">
          <label>Interface</label>
          <select v-model="dhcp.interface_id"><option v-for="i in cfg.interfaces" :key="i.id" :value="i.id">{{ i.id }}</option></select>
        </div>
        <div class="field"><label>Range Start</label><input v-model="dhcp.range_start" /></div>
        <div class="field"><label>Range End</label><input v-model="dhcp.range_end" /></div>
        <div class="field"><label>Lease Time</label><input v-model="dhcp.lease_time" /></div>
        <div class="field"><label>DNS Servers</label><input v-model="dhcp.dnsRaw" /></div>
        <button class="primary" @click="saveDHCP">Save DHCP Pool</button>
      </div>
    </div>

    <div class="panel">
      <div class="panel-head">
        <div>
          <h2>Active DHCP Leases</h2>
          <p class="panel-sub">Connected LAN clients assigned an IP address by GateOS dnsmasq.</p>
        </div>
        <div style="display: flex; gap: 8px; align-items: center;">
          <input v-model="leaseFilter" placeholder="Filter hostname, IP, MAC..." style="max-width: 220px;" />
          <button @click="loadDHCPLeases">Refresh Leases</button>
        </div>
      </div>
      <div class="table-wrap">
        <table>
          <thead><tr><th>Hostname</th><th>IP Address</th><th>MAC Address</th><th>Remaining</th><th v-if="isAdmin">Internet</th></tr></thead>
          <tbody>
            <tr v-for="(l, idx) in pagedLeases" :key="idx">
              <td>{{ l.hostname }}</td>
              <td class="mono">{{ l.ip }}</td>
              <td class="mono">{{ l.mac }}</td>
              <td class="mono">{{ formatLeaseRemaining(l.expires_in_sec) }}</td>
              <td v-if="isAdmin">
                <button
                  v-if="findBlockedPolicy(l.ip)"
                  class="cyan"
                  @click="unblockLeaseInternet(findBlockedPolicy(l.ip)!.id, l.ip)"
                >
                  Unblock
                </button>
                <button v-else class="danger" @click="blockLeaseInternet(l.ip, l.hostname)">Block Inet</button>
              </td>
            </tr>
            <tr v-if="!filteredLeases.length">
              <td :colspan="isAdmin ? 5 : 4" style="color: var(--text-muted);">No active DHCP leases found.</td>
            </tr>
          </tbody>
        </table>
      </div>
      <Pagination :total="filteredLeases.length" v-model:page="leasePage" v-model:page-size="leasePageSize" />
    </div>

    <div class="panel">
      <div class="panel-head">
        <div>
          <h2>DNS Resolver &amp; Forwarders</h2>
          <p class="panel-sub">GateOS bypasses ISP DNS (<code>no-resolv</code>) and uses these upstream servers (default <code>1.1.1.1, 9.9.9.9</code>) to avoid ISP DNS filtering. Point client DNS to GateOS LAN IP, or use a local encrypted DoH/DoT proxy (e.g. <code>127.0.0.1#5353</code>).</p>
        </div>
      </div>
      <div class="panel-body form-grid">
        <div class="field"><label>Local Domain</label><input v-model="dns.local_domain" :disabled="!isAdmin" /></div>
        <div class="field"><label>Upstream Servers (comma-sep)</label><input v-model="dns.upstreamRaw" :disabled="!isAdmin" /></div>
        <button v-if="isAdmin" class="primary" @click="saveDNS">Save DNS</button>
      </div>
    </div>

    <div class="panel">
      <div class="panel-head">
        <div>
          <h2>Local DNS Host Overrides (Domain Lokal)</h2>
          <p class="panel-sub">Map internal hostnames (e.g. <code>proxmox.lan</code>) directly to LAN IP addresses so you can open local servers by name instead of typing IPs.</p>
        </div>
      </div>
      <div class="table-wrap">
        <table>
          <thead><tr><th>Hostname</th><th>Target IP</th><th v-if="isAdmin">Action</th></tr></thead>
          <tbody>
            <tr v-for="(rec, idx) in cfg.dns?.custom_records || []" :key="idx">
              <td class="mono">{{ rec.hostname }}</td>
              <td class="mono">{{ rec.ip }}</td>
              <td v-if="isAdmin"><button class="danger" @click="removeDNSRecord(idx)">Delete</button></td>
            </tr>
            <tr v-if="!(cfg.dns?.custom_records || []).length">
              <td :colspan="isAdmin ? 3 : 2" style="color: var(--text-muted);">No local DNS overrides configured.</td>
            </tr>
          </tbody>
        </table>
      </div>
      <div v-if="isAdmin" class="panel-body form-grid" style="border-top: 1px solid var(--border);">
        <div class="field"><label>Hostname</label><input v-model="newRecord.hostname" placeholder="proxmox.lan" /></div>
        <div class="field"><label>Target IP</label><input v-model="newRecord.ip" placeholder="192.168.5.2" /></div>
        <button class="cyan" @click="addDNSRecord">Add Override</button>
      </div>
    </div>

    <div class="panel">
      <div class="panel-head">
        <div>
          <h2>Suricata IDS/IPS (Malware &amp; Ransomware Detection)</h2>
          <p class="panel-sub">Inspects gateway traffic for C2 beacons, SMBv1/EternalBlue lateral probes, port scans, and Emerging Threats signatures. Requires <code>suricata</code> installed on the appliance.</p>
        </div>
        <button v-if="isAdmin" class="cyan" :disabled="syncingRules" @click="syncIDSRulesNow">
          {{ syncingRules ? 'Updating Rules...' : 'Update ET Ruleset' }}
        </button>
      </div>
      <div class="panel-body form-grid">
        <label style="display: flex; align-items: center; gap: 6px;">
          <input type="checkbox" v-model="idsForm.enabled" :disabled="!isAdmin" />
          Enable Suricata IDS/IPS
        </label>
        <div class="field">
          <label>Engine Mode</label>
          <select v-model="idsForm.mode" :disabled="!isAdmin">
            <option value="ids">IDS (Alert Only)</option>
            <option value="ips">IPS (Inline Drop via NFQueue)</option>
          </select>
        </div>
        <div class="field" v-if="idsForm.mode === 'ips'">
          <label>NFQueue Number</label>
          <input v-model.number="idsForm.nfqueue_num" type="number" min="0" :disabled="!isAdmin" />
        </div>
        <button v-if="isAdmin" class="primary" @click="saveIDS">Save IDS/IPS</button>
      </div>
    </div>

    <div class="panel">
      <div class="panel-head">
        <div>
          <h2>Security Alerts (IDS/IPS &amp; Threat Blocks)</h2>
          <p class="panel-sub">Real-time alerts from Suricata (<code>eve.json</code>) and <code>GATEOS-THREAT-DROP</code> events.</p>
        </div>
        <div style="display: flex; gap: 8px; align-items: center;">
          <input v-model="evFilter" placeholder="Filter signature, IP..." style="max-width: 220px;" />
          <button @click="loadSecurityEvents">Refresh Alerts</button>
        </div>
      </div>
      <div class="table-wrap">
        <table>
          <thead><tr><th>Timestamp</th><th>Source</th><th>Severity</th><th>Signature</th><th>Flow</th><th>Action</th></tr></thead>
          <tbody>
            <tr v-for="(ev, idx) in pagedSecEvents" :key="idx">
              <td class="mono">{{ ev.timestamp }}</td>
              <td class="mono">{{ ev.source }}</td>
              <td>
                <span :class="['badge', ev.severity <= 1 ? 'badge-err' : ev.severity === 2 ? 'badge-warn' : 'badge-info']">
                  {{ ev.severity <= 1 ? 'High' : ev.severity === 2 ? 'Medium' : 'Info' }}
                </span>
              </td>
              <td>{{ ev.signature }}</td>
              <td class="mono">{{ ev.src_ip || '-' }} → {{ ev.dst_ip || '-' }}</td>
              <td><span class="badge badge-warn">{{ ev.action || 'alert' }}</span></td>
            </tr>
            <tr v-if="!filteredSecEvents.length">
              <td colspan="6" style="color: var(--text-muted);">No security alerts recorded yet.</td>
            </tr>
          </tbody>
        </table>
      </div>
      <Pagination :total="filteredSecEvents.length" v-model:page="evPage" v-model:page-size="evPageSize" />
    </div>
  </template>

  <template v-else>
    <div class="panel">
      <div class="panel-head"><h2>WireGuard VPN</h2></div>
      <div class="panel-body form-grid">
        <label><input type="checkbox" v-model="wg.enabled" :disabled="!isAdmin" /> Enable WireGuard</label>
        <div class="field"><label>Listen Port</label><input v-model.number="wg.listen_port" type="number" :disabled="!isAdmin" /></div>
        <div class="field"><label>Tunnel CIDR</label><input v-model="wg.address_cidr" :disabled="!isAdmin" /></div>
        <button v-if="isAdmin" class="primary" @click="saveWG">Save WireGuard</button>
      </div>
      <div class="table-wrap">
        <table>
          <thead><tr><th>Peer</th><th>Public Key</th><th>Allowed IPs</th><th v-if="isAdmin">Action</th></tr></thead>
          <tbody>
            <tr v-for="p in cfg.wireguard.peers || []" :key="p.name">
              <td>{{ p.name }}</td>
              <td class="mono">{{ p.public_key }}</td>
              <td class="mono">{{ p.allowed_ips }}</td>
              <td v-if="isAdmin"><button class="danger" @click="deletePeer(p.name)">Delete</button></td>
            </tr>
            <tr v-if="!(cfg.wireguard.peers || []).length">
              <td :colspan="isAdmin ? 4 : 3" style="color: var(--text-muted);">No WireGuard peers configured.</td>
            </tr>
          </tbody>
        </table>
      </div>
      <div v-if="isAdmin" class="panel-body form-grid" style="border-top: 1px solid var(--border);">
        <div class="field"><label>Client Name</label><input v-model="wgPeer.name" placeholder="laptop" /></div>
        <div class="field"><label>Endpoint</label><input v-model="wgPeer.endpoint" placeholder="vpn.example.com" /></div>
        <div class="field"><label>Client IP</label><input v-model="wgPeer.client_ip" /></div>
        <div class="field">
          <label>Tunnel</label>
          <select v-model="wgPeer.tunnel_mode"><option value="split">split</option><option value="full">full</option></select>
        </div>
        <button class="cyan" @click="provisionPeer">Provision Peer</button>
      </div>
      <div v-if="clientConf" class="panel-body">
        <pre class="code-block">{{ clientConf }}</pre>
      </div>
    </div>

    <div class="panel">
      <div class="panel-head">
        <div>
          <h2>Suricata IDS/IPS (Malware &amp; Ransomware Detection)</h2>
          <p class="panel-sub">Inspects gateway traffic for C2 beacons, SMBv1/EternalBlue lateral probes, port scans, and Emerging Threats signatures. Requires <code>suricata</code> installed on the appliance.</p>
        </div>
        <button v-if="isAdmin" class="cyan" :disabled="syncingRules" @click="syncIDSRulesNow">
          {{ syncingRules ? 'Updating Rules...' : 'Update ET Ruleset' }}
        </button>
      </div>
      <div class="panel-body form-grid">
        <label style="display: flex; align-items: center; gap: 6px;">
          <input type="checkbox" v-model="idsForm.enabled" :disabled="!isAdmin" />
          Enable Suricata IDS/IPS
        </label>
        <div class="field">
          <label>Engine Mode</label>
          <select v-model="idsForm.mode" :disabled="!isAdmin">
            <option value="ids">IDS (Alert Only)</option>
            <option value="ips">IPS (Inline Drop via NFQueue)</option>
          </select>
        </div>
        <div class="field" v-if="idsForm.mode === 'ips'">
          <label>NFQueue Number</label>
          <input v-model.number="idsForm.nfqueue_num" type="number" min="0" :disabled="!isAdmin" />
        </div>
        <button v-if="isAdmin" class="primary" @click="saveIDS">Save IDS/IPS</button>
      </div>
    </div>

    <div class="panel">
      <div class="panel-head">
        <div>
          <h2>Security Alerts (IDS/IPS &amp; Threat Blocks)</h2>
          <p class="panel-sub">Real-time alerts from Suricata (<code>eve.json</code>) and <code>GATEOS-THREAT-DROP</code> events.</p>
        </div>
        <div style="display: flex; gap: 8px; align-items: center;">
          <input v-model="evFilter" placeholder="Filter signature, IP..." style="max-width: 220px;" />
          <button @click="loadSecurityEvents">Refresh Alerts</button>
        </div>
      </div>
      <div class="table-wrap">
        <table>
          <thead><tr><th>Timestamp</th><th>Source</th><th>Severity</th><th>Signature</th><th>Flow</th><th>Action</th></tr></thead>
          <tbody>
            <tr v-for="(ev, idx) in pagedSecEvents" :key="idx">
              <td class="mono">{{ ev.timestamp }}</td>
              <td class="mono">{{ ev.source }}</td>
              <td>
                <span :class="['badge', ev.severity <= 1 ? 'badge-err' : ev.severity === 2 ? 'badge-warn' : 'badge-info']">
                  {{ ev.severity <= 1 ? 'High' : ev.severity === 2 ? 'Medium' : 'Info' }}
                </span>
              </td>
              <td>{{ ev.signature }}</td>
              <td class="mono">{{ ev.src_ip || '-' }} → {{ ev.dst_ip || '-' }}</td>
              <td><span class="badge badge-warn">{{ ev.action || 'alert' }}</span></td>
            </tr>
            <tr v-if="!filteredSecEvents.length">
              <td colspan="6" style="color: var(--text-muted);">No security alerts recorded yet.</td>
            </tr>
          </tbody>
        </table>
      </div>
      <Pagination :total="filteredSecEvents.length" v-model:page="evPage" v-model:page-size="evPageSize" />
    </div>
  </template>
</template>
