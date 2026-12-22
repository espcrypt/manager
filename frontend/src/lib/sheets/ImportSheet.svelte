<script>
  import { onMount } from 'svelte'
  import { app, Go, run, changed, go, toast } from '../store.svelte.js'
  import Sheet from '../ui/Sheet.svelte'
  import Spinner from '../ui/Spinner.svelte'
  import Busy from '../ui/Busy.svelte'

  const MAX = 8
  let slots = $state([])
  let items = $state(null)
  let busy = $state(false)
  const close = () => { if (!busy) app.sheet = null }
  let free = $derived(MAX - slots.length)
  let chosen = $derived(items ? items.filter((i) => i.on).length : 0)

  onMount(async () => {
    slots = (await run(() => Go.ListTOTPSlots())) || []
    const incoming = await run(() => Go.SelectTOTPImportFile())
    if (!Array.isArray(incoming) || !incoming.length) return close()
    const have = new Set(slots.map((s) => s.label.trim().toLowerCase()))
    let room = MAX - slots.length
    items = incoming.map((item) => {
      const duplicate = have.has(item.label.trim().toLowerCase())
      const on = !duplicate && room > 0
      if (on) room--
      return { ...item, duplicate, on }
    })
  })

  function freeTrigger(list) {
    const used = new Set(list.map((s) => `${s.bootPresses}:${s.bootHoldMs}`))
    for (const hold of [0, 1000, 2000]) for (let n = 1; n <= MAX; n++) if (!used.has(`${n}:${hold}`)) return { presses: n, hold }
    return null
  }

  async function add() {
    if (!chosen || busy) return
    busy = true
    const list = [...slots]
    let done = 0
    for (const item of $state.snapshot(items).filter((i) => i.on)) {
      const trigger = freeTrigger(list)
      if (!trigger || !(await run(() => Go.AddTOTPSlot(item.label, item.secret, item.algorithm, item.digits, item.period, trigger.presses, trigger.hold)))) break
      done++
      list.push({ label: item.label, bootPresses: trigger.presses, bootHoldMs: trigger.hold })
    }
    busy = false
    app.sheet = null
    go('slots')
    changed()
    if (done) toast(`Imported ${done} account${done === 1 ? '' : 's'}`)
  }
</script>

<Sheet title="Import codes" onclose={close} onsubmit={add}>
  {#if !items}
    <Busy text="Choose the export file…" />
  {:else}
    <p class="hint">{items.length} found, {free} place{free === 1 ? '' : 's'} free.</p>
    <div class="-mx-5 divide-y divide-line border-y border-line">
      {#each items as item, i}
        <label class="item !px-5 {item.on || chosen < free ? '' : 'opacity-45'}">
          <input type="checkbox" class="accent-accent" bind:checked={items[i].on} disabled={!item.on && chosen >= free} />
          <span class="title min-w-0 flex-1">{item.label}</span>
          {#if item.duplicate}<span class="hint">already added</span>{/if}
        </label>
      {/each}
    </div>
  {/if}
  {#snippet footer()}
    <button type="button" class="btn" disabled={busy} onclick={close}>Cancel</button>
    <button type="submit" class="btn btn-primary" disabled={!chosen || busy}>{#if busy}<Spinner class="h-3.5 w-3.5" />{/if}Import {chosen}</button>
  {/snippet}
</Sheet>
