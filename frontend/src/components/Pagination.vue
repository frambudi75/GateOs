<script setup lang="ts">
import { computed } from 'vue'

const props = withDefaults(
  defineProps<{
    total: number
    page: number
    pageSize: number
    pageSizes?: number[]
  }>(),
  {
    pageSizes: () => [10, 25, 50]
  }
)

const emit = defineEmits<{
  'update:page': [value: number]
  'update:pageSize': [value: number]
}>()

const totalPages = computed(() => Math.max(1, Math.ceil(props.total / props.pageSize)))
const startItem = computed(() => (props.total === 0 ? 0 : (props.page - 1) * props.pageSize + 1))
const endItem = computed(() => Math.min(props.total, props.page * props.pageSize))

function go(next: number) {
  const clamped = Math.min(Math.max(1, next), totalPages.value)
  if (clamped !== props.page) {
    emit('update:page', clamped)
  }
}

function onSizeChange(e: Event) {
  const val = Number((e.target as HTMLSelectElement).value) || 10
  emit('update:pageSize', val)
  emit('update:page', 1)
}
</script>

<template>
  <div
    v-if="total > 0"
    class="panel-body"
    style="display: flex; flex-wrap: wrap; gap: 10px; justify-content: space-between; align-items: center; border-top: 1px solid var(--border); padding-top: 10px; padding-bottom: 10px;"
  >
    <span class="mono" style="font-size: 12px; color: var(--text-secondary);">
      Showing {{ startItem }}–{{ endItem }} of {{ total }}
    </span>
    <div style="display: flex; gap: 8px; align-items: center;">
      <label style="font-size: 12px; color: var(--text-secondary); display: flex; align-items: center; gap: 6px;">
        Rows:
        <select :value="pageSize" @change="onSizeChange" style="width: auto; padding: 4px 8px;">
          <option v-for="s in pageSizes" :key="s" :value="s">{{ s }}</option>
        </select>
      </label>
      <button :disabled="page <= 1" @click="go(page - 1)">Prev</button>
      <span class="mono" style="font-size: 12px; min-width: 72px; text-align: center;">
        {{ page }} / {{ totalPages }}
      </span>
      <button :disabled="page >= totalPages" @click="go(page + 1)">Next</button>
    </div>
  </div>
</template>
