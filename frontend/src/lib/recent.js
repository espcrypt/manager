const KEY = 'espcrypt.recent'

export function recentIds() {
  try { return JSON.parse(localStorage.getItem(KEY)) ?? [] } catch { return [] }
}

export function used(id) {
  const ids = [id, ...recentIds().filter((x) => x !== id)].slice(0, 5)
  localStorage.setItem(KEY, JSON.stringify(ids))
  return ids
}
