// The storage of an espvault: one encrypted flash that keys, keyfiles,
// passwords and passkeys share.
export const kb = (n) => (n < 1024 ? `${n} B` : `${(n / 1024).toFixed(n < 100 * 1024 ? 1 : 0)} KB`)

export function storage(s) {
  if (!s) return null
  const entry = s.entryBytes || 32
  let used = (s.usedEntries ?? 0) * entry
  let max = used + (s.freeEntries ?? 0) * entry
  if (!max) {
    if (!s.maxContainerBytes) return null
    used = s.containerBytes ?? 0
    max = s.maxContainerBytes
  }
  return { used, max, pct: Math.min(1, used / max) }
}
