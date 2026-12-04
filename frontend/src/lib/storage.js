// One view of an espvault's storage, used by the sidebar and the Storage card
// so both always show the same numbers.
export const kb = (n) => (n < 1024 ? `${n} B` : `${(n / 1024).toFixed(n < 100 * 1024 ? 1 : 0)} KB`)

export function storageRows(s) {
  if (!s) return []
  const rows = []
  if (s.maxContainerBytes) rows.push({ label: 'Vault data', used: s.containerBytes ?? 0, max: s.maxContainerBytes })
  const entry = s.entryBytes || 32
  const used = (s.usedEntries ?? 0) * entry
  const max = used + (s.freeEntries ?? 0) * entry
  if (max) rows.push({ label: 'Flash', used, max })
  return rows.map((r) => ({ ...r, pct: Math.min(1, r.used / r.max) }))
}

// Whichever storage has the least room left: that is what limits new data.
export const fullest = (rows) => (rows.length ? rows.reduce((a, b) => (b.max - b.used < a.max - a.used ? b : a)) : null)
