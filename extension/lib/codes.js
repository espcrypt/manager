// The 2FA codes on the screen. They are asked for all at once, and again when
// the time of one that is shown is over.
export function liveCodes(askAll) {
  const known = new Map()
  let asking = null

  function load() {
    return (asking ??= (async () => {
      const start = Date.now()
      const list = await askAll()
      known.clear()
      for (const { id, code, period } of list) {
        const span = (period || 30) * 1000
        // Asked at the very end of its time: it can be the one before.
        const until = code && Math.floor(start / span) === Math.floor(Date.now() / span) ? (Math.floor(start / span) + 1) * span : 0
        known.set(id, { code, period: span / 1000, until: code ? until : Date.now() + 5000 })
      }
    })().finally(() => { asking = null }))
  }

  const fresh = (id) => Date.now() < (known.get(id)?.until ?? 0)

  async function get(id) {
    for (let i = 0; i < 2 && !fresh(id); i++) { await load(); if (!known.has(id)) break }
    const hit = known.get(id)
    if (!hit?.code) throw new Error('This secret gives no code')
    return { code: hit.code, period: hit.period, remaining: Math.max(0, Math.ceil((hit.until - Date.now()) / 1000)) }
  }

  // show paints every [data-code] in root each second, until stop is called.
  function show(root, paint) {
    let on = true
    let timer = 0
    const tick = async () => {
      const nodes = [...root.querySelectorAll('[data-code]')]
      if (nodes.some((node) => !fresh(Number(node.dataset.code)))) await load().catch(() => {})
      if (!on) return
      for (const node of nodes) {
        const c = await get(Number(node.dataset.code)).catch(() => null)
        if (on) paint(node, c ? spaced(c.code) : '—', c)
      }
      if (on && nodes.length) timer = setTimeout(tick, 1000 - (Date.now() % 1000) + 10)
    }
    tick()
    return () => { on = false; clearTimeout(timer) }
  }

  return { get, show, clear: () => known.clear() }
}

export const spaced = (code) => (code.length === 6 ? `${code.slice(0, 3)} ${code.slice(3)}` : code.length === 8 ? `${code.slice(0, 4)} ${code.slice(4)}` : code)
