// The 2FA codes on the screen. A code is asked for once and then shown until
// its time is over.
export function liveCodes(ask) {
  const known = new Map()

  async function get(id) {
    const now = Date.now()
    let hit = known.get(id)
    if (!hit || now >= hit.until) {
      const { code, period } = await ask(id)
      const span = (period || 30) * 1000
      hit = { code, period: span / 1000, until: (Math.floor(now / span) + 1) * span }
      known.set(id, hit)
    }
    return { code: hit.code, period: hit.period, remaining: Math.max(0, Math.ceil((hit.until - Date.now()) / 1000)) }
  }

  // show paints every [data-code] in root each second, until stop is called.
  function show(root, paint) {
    let on = true
    const tick = async () => {
      const nodes = [...root.querySelectorAll('[data-code]')]
      await Promise.all(nodes.map(async (node) => {
        const id = Number(node.dataset.code)
        try {
          const c = await get(id)
          if (on) paint(node, c.code.length === 6 ? `${c.code.slice(0, 3)} ${c.code.slice(3)}` : c.code, c, id)
        } catch { if (on) node.textContent = '—' }
      }))
      if (on && nodes.length) setTimeout(tick, 1000 - (Date.now() % 1000) + 10)
    }
    tick()
    return () => { on = false }
  }

  return { get, show, clear: () => known.clear() }
}
