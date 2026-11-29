<script>
  import { onMount } from 'svelte'
  import { app, Go, run, ask, isLocked, refreshStatus } from '../lib/store.svelte.js'

  let slots = $state([])
  let loading = $state(true)
  let busy = $state(false)
  let label = $state('')
  let secret = $state('')
  let algorithm = $state('SHA1')
  let digits = $state(6)
  let period = $state(30)
  let bootPresses = $state(1)
  let bootHoldMS = $state(1000)
  let message = $state('')

  async function refresh() {
    if (!app.status.pin?.verified) { slots = []; loading = false; return }
    message = ''
    slots = (await Go.ListTOTPSlots().catch((e) => {
      if (isLocked(e)) refreshStatus()
      else message = String(e?.message ?? e)
      return []
    })) ?? []
    loading = false
  }

  async function add(e) {
    e.preventDefault()
    busy = true
    const ok = await run(() => Go.AddTOTPSlot(label, secret, algorithm, Number(digits), Number(period), Number(bootPresses), Number(bootHoldMS)), 'TOTP slot programmed')
    busy = false
    if (ok) {
      label = ''
      secret = ''
      await refresh()
    }
  }

  async function remove(slot) {
    busy = true
    const ok = await run(() => Go.DeleteTOTPSlot(slot.id), 'TOTP slot erased')
    busy = false
    if (ok) await refresh()
  }

  async function importFile() {
    const incoming = await run(() => Go.SelectTOTPImportFile())
    if (!incoming?.length) return
    const present = new Set(slots.map((slot) => slot.label.trim().toLowerCase()))
    let imported = 0
    busy = true
    for (const item of incoming) {
      const duplicate = present.has(item.label.trim().toLowerCase())
      if (duplicate && !(await ask({ title: 'Duplicate TOTP account', message: `${item.label} already has a slot. Add this as another slot?`, confirmText: 'Add another slot' }))) continue
      const used = new Set(slots.map((slot) => `${slot.bootPresses}:${slot.bootHoldMs}`))
      let press = 0
      for (let n = 1; n <= 8; n++) {
        if (!used.has(`${n}:0`)) { press = n; break }
      }
      if (!press) {
        message = 'No free BOOT trigger is available for another slot.'
        break
      }
      const ok = await run(() => Go.AddTOTPSlot(item.label, item.secret, item.algorithm, item.digits, item.period, press, 0), `Imported ${item.label}`)
      if (ok) {
        imported++
        present.add(item.label.trim().toLowerCase())
        slots = [...slots, { id: -imported, label: item.label, code: '', remaining: 0, algorithm: item.algorithm, digits: item.digits, period: item.period, bootPresses: press, bootHoldMs: 0 }]
      }
    }
    busy = false
    await refresh()
    message = imported ? `Imported ${imported} TOTP slot${imported === 1 ? '' : 's'}.` : message
  }

  onMount(() => {
    refresh()
    const timer = setInterval(() => {
      let expired = false
      slots = slots.map((slot) => {
        if (slot.remaining <= 1) { expired = true; return slot }
        return { ...slot, remaining: slot.remaining - 1 }
      })
      if (expired) refresh()
    }, 1000)
    return () => clearInterval(timer)
  })
</script>

{#if !app.status.connected}
  <div class="card text-sm text-neutral-400">Connect an ESP Crypt to manage TOTP slots.</div>
{:else if !app.status.pin?.verified}
  <div class="card text-sm text-neutral-300">Unlock your ESP Crypt to see and program TOTP slots.</div>
{:else}
  <section class="card mb-5">
    <div class="mb-4 flex items-center justify-between gap-3"><div class="card-title mb-0">TOTP slots</div><button class="btn btn-sm" disabled={busy || loading} onclick={importFile}>Import from file</button></div>
    <p class="mb-4 text-sm text-neutral-400">Up to 8 time-based one-time-password secrets are stored inside the encrypted Vault on the ESP32.</p>
    {#if loading}
      <p class="text-sm text-neutral-400">Reading slots…</p>
    {:else if slots.length === 0}
      <p class="text-sm text-neutral-400">No TOTP slots programmed.</p>
    {:else}
      <div class="divide-y divide-neutral-700/50">
        {#each slots as slot (slot.id)}
          <div class="flex items-center gap-3 py-3">
            <div class="min-w-0 flex-1"><div class="font-medium">{slot.label}</div><div class="text-xs text-neutral-500">{slot.algorithm} · {slot.digits} digits · {slot.period}s · BOOT {slot.bootPresses}× / hold {slot.bootHoldMs}ms</div></div>
            <div class="font-mono text-2xl tracking-widest text-violet-200">{slot.code}</div>
            <div class="w-8 text-right text-xs text-neutral-500">{slot.remaining}s</div>
            <button class="btn btn-sm btn-ghost text-rose-300" disabled={busy} onclick={() => remove(slot)}>Erase</button>
          </div>
        {/each}
      </div>
    {/if}
    {#if message}<p class="mt-3 text-sm text-amber-300">{message}</p>{/if}
  </section>

  <section class="card">
    <div class="card-title">Program a TOTP slot</div>
    <form class="grid gap-3 sm:grid-cols-2" onsubmit={add}>
      <label class="label">Slot name<input class="input mt-1" bind:value={label} maxlength="64" placeholder="Example: GitHub" disabled={busy} /></label>
      <label class="label">Base32 secret<input class="input mt-1 font-mono" bind:value={secret} autocomplete="off" spellcheck="false" placeholder="JBSWY3DPEHPK3PXP" disabled={busy} /></label>
      <label class="label">Algorithm<select class="input mt-1" bind:value={algorithm} disabled={busy}><option>SHA1</option><option>SHA256</option><option>SHA512</option></select></label>
      <div class="grid grid-cols-2 gap-3">
        <label class="label">Digits<select class="input mt-1" bind:value={digits} disabled={busy}><option value={6}>6</option><option value={7}>7</option><option value={8}>8</option></select></label>
        <label class="label">Period (seconds)<input class="input mt-1" type="number" min="15" max="120" step="1" bind:value={period} disabled={busy} /></label>
      </div>
      <div class="grid grid-cols-2 gap-3">
        <label class="label">BOOT presses<input class="input mt-1" type="number" min="1" max="8" step="1" bind:value={bootPresses} disabled={busy} /></label>
        <label class="label">Hold (ms)<input class="input mt-1" type="number" min="0" max="5000" step="100" bind:value={bootHoldMS} disabled={busy} /></label>
      </div>
      <div class="sm:col-span-2"><button class="btn btn-primary" disabled={busy || !label || !secret}>{busy ? 'Programming…' : 'Program slot'}</button></div>
    </form>
  </section>
{/if}
