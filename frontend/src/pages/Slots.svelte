<script>
  import { onMount } from 'svelte'
  import { app, Go, run, ask, isLocked, refreshStatus } from '../lib/store.svelte.js'
  import Icon from '../lib/Icon.svelte'

  const MAX = 8
  let slots = $state([])
  let loading = $state(true)
  let busy = $state(false)
  let error = $state('')

  let st = $derived(app.status)
  // Only espcrypt on ESP32-S3 has a USB keyboard; espcrypt lite stores slots
  // for copying from the app and has no BOOT triggers at all.
  let canType = $derived(st.firmware === 'espcrypt' || st.firmware === 'vaultkey' || !!st.passkey)
  let typesPasswords = $derived(canType && newerThan(st.firmwareVersion, '0.1.14'))
  let free = $derived(MAX - slots.length)

  // What espvault did with the last BOOT pattern (espcrypt 0.1.17 and later).
  const triggerResults = {
    'typed': ['typed', 'text-emerald-300'],
    'no slot': ['no slot uses this pattern', 'text-amber-300'],
    'locked': ['the espvault was locked', 'text-amber-300'],
    'no clock': ['the clock was not set yet; open this app once after plugging in', 'text-amber-300'],
    'invalid slot': ['the slot could not be read; edit or add it again', 'text-amber-300'],
    'busy': ['ignored, the press answered a passkey or confirmation prompt', 'text-amber-300'],
  }
  let lastTrigger = $derived(st.trigger?.seq > 0 ? st.trigger : null)

  function newerThan(v, base) {
    const p = (s) => String(s ?? '').replace(/^v/, '').split(/[.+-]/).slice(0, 3).map((n) => parseInt(n, 10) || 0)
    const a = p(v), b = p(base)
    for (let i = 0; i < 3; i++) if (a[i] !== b[i]) return a[i] > b[i]
    return false
  }

  async function refresh() {
    if (!st.pin?.verified) { slots = []; loading = false; return }
    error = ''
    slots = (await Go.ListTOTPSlots().catch((e) => {
      if (isLocked(e)) refreshStatus()
      else error = String(e?.message ?? e)
      return []
    })) ?? []
    loading = false
  }
  $effect(() => { st.connected; st.pin?.verified; st.serial; refresh() })

  onMount(() => {
    const timer = setInterval(() => {
      let expired = false
      slots = slots.map((s) => {
        if (s.kind !== 'totp') return s
        if (s.remaining <= 1) { expired = true; return s }
        return { ...s, remaining: s.remaining - 1 }
      })
      if (expired) refresh()
    }, 1000)
    return () => clearInterval(timer)
  })

  // BOOT triggers: N presses, optionally with the last press held.
  const holds = [[0, 'short press'], [1000, 'hold 1 s'], [2000, 'hold 2 s']]
  const used = (list = slots) => new Set(list.map((s) => `${s.bootPresses}:${s.bootHoldMs}`))
  function freeTrigger(list = slots) {
    const u = used(list)
    for (const [hold] of holds) for (let n = 1; n <= MAX; n++) if (!u.has(`${n}:${hold}`)) return { presses: n, hold }
    return null
  }
  const times = (n) => (n === 1 ? 'once' : n === 2 ? 'twice' : `${n} times`)
  const triggerText = (s) => `Press BOOT ${times(s.bootPresses)}${s.bootHoldMs ? `, hold the last press ${s.bootHoldMs / 1000} s` : ''}`

  // Add a slot
  let adding = $state(null)
  function openAdd() {
    const t = freeTrigger() ?? { presses: 1, hold: 0 }
    adding = { id: null, kind: 'totp', label: '', secret: '', algorithm: 'SHA1', digits: 6, period: 30, password: '', show: false, enter: false, presses: t.presses, hold: t.hold, advanced: false }
  }
  // Edit a slot: name, BOOT pattern and, for a password, the password and Enter.
  function openEdit(slot) {
    adding = { id: slot.id, kind: slot.kind, label: slot.label, secret: '', algorithm: slot.algorithm, digits: slot.digits, period: slot.period, password: '', show: false, enter: !!slot.enter, presses: slot.bootPresses, hold: slot.bootHoldMs, advanced: false }
  }
  let triggerTaken = $derived(!!adding && canType && used(slots.filter((s) => s.id !== adding.id)).has(`${adding.presses}:${adding.hold}`))
  let addValid = $derived(!!adding && !!adding.label.trim() && (adding.id != null || !!(adding.kind === 'totp' ? adding.secret.trim() : adding.password)) && !triggerTaken)

  async function add(e) {
    e.preventDefault()
    if (!addValid) return
    const a = $state.snapshot(adding)
    busy = true
    const ok = a.id != null
      ? await run(() => Go.UpdateSlot(a.id, a.label, a.kind === 'password' ? a.password : '', canType && a.enter, Number(a.presses), Number(a.hold)), `${a.label.trim()} saved`)
      : a.kind === 'totp'
      ? await run(() => Go.AddTOTPSlot(a.label, a.secret, a.algorithm, Number(a.digits), Number(a.period), Number(a.presses), Number(a.hold)), `${a.label.trim()} added`)
      : await run(() => Go.AddPasswordSlot(a.label, a.password, canType && a.enter, Number(a.presses), Number(a.hold)), `${a.label.trim()} added`)
    busy = false
    if (ok) { adding = null; await refresh() }
  }

  async function remove(slot) {
    if (!(await ask({ title: `Delete ${slot.label}?`, danger: true, confirmText: 'Delete slot',
      message: slot.kind === 'totp' ? 'The TOTP secret is erased from the espvault. Make sure you can still sign in to this account another way.' : 'The password is erased from the espvault.' }))) return
    busy = true
    const ok = await run(() => Go.DeleteTOTPSlot(slot.id), 'Slot deleted')
    busy = false
    if (ok) await refresh()
  }

  const copy = (slot) => run(() => Go.CopySlot(slot.id), slot.kind === 'totp' ? 'Code copied; the clipboard clears in 30 s' : 'Password copied; the clipboard clears in 30 s')

  // Import from an export file
  let importing = $state(null)
  async function pickImport() {
    const incoming = await run(() => Go.SelectTOTPImportFile())
    if (!Array.isArray(incoming) || !incoming.length) return
    const have = new Set(slots.map((s) => s.label.trim().toLowerCase()))
    let room = free
    importing = incoming.map((item) => {
      const dup = have.has(item.label.trim().toLowerCase())
      const on = !dup && room > 0
      if (on) room--
      return { ...item, dup, on }
    })
  }
  let chosen = $derived(importing ? importing.filter((i) => i.on).length : 0)

  async function runImport() {
    busy = true
    let list = [...slots]
    let done = 0
    for (const item of $state.snapshot(importing).filter((i) => i.on)) {
      const t = freeTrigger(list)
      if (!t) break
      const ok = await run(() => Go.AddTOTPSlot(item.label, item.secret, item.algorithm, item.digits, item.period, t.presses, t.hold))
      if (!ok) break
      done++
      list = [...list, { label: item.label, bootPresses: t.presses, bootHoldMs: t.hold }]
    }
    busy = false
    importing = null
    await refresh()
    if (done) run(() => Promise.resolve(), `Imported ${done} account${done === 1 ? '' : 's'}`)
  }
</script>

{#if !st.connected}
  <div class="card empty">
    <div class="empty-icon"><Icon name="usb" class="h-6 w-6" /></div>
    <div class="empty-title">No espvault connected</div>
    <p class="empty-text">Plug in your espvault by USB to see and add slots.</p>
  </div>
{:else if st.pin?.notInitialized}
  <div class="card empty">
    <div class="empty-icon"><Icon name="shield" class="h-6 w-6" /></div>
    <div class="empty-title">Choose a passphrase first</div>
    <p class="empty-text">Slots are stored encrypted with the passphrase of your espvault.</p>
    <button class="btn btn-primary mt-5" onclick={() => (app.page = 'security')}>Set passphrase</button>
  </div>
{:else if !st.pin?.verified}
  <div class="card empty">
    <div class="empty-icon"><Icon name="lock" class="h-6 w-6" /></div>
    <div class="empty-title">Your espvault is locked</div>
    <p class="empty-text">Unlock it to see your codes and passwords.</p>
    <button class="btn btn-primary mt-5" onclick={() => (app.pinPrompt = { reason: '' })}><Icon name="unlock" /> Unlock</button>
  </div>
{:else}
  <section class="card p-0">
    <div class="flex flex-wrap items-center gap-3 border-b border-line px-6 py-4">
      <div class="mr-auto">
        <div class="card-title">Slots</div>
        <p class="card-desc">{slots.length} of {MAX} in use{canType ? ' · press BOOT on the espvault to type one' : ' · copy a code or password from here'}</p>
      </div>
      <button class="btn" disabled={busy || loading || free <= 0} onclick={pickImport}><Icon name="download" /> Import</button>
      <button class="btn btn-primary" disabled={busy || loading || free <= 0} onclick={openAdd}><Icon name="plus" /> Add slot</button>
    </div>

    {#if loading}
      <p class="px-6 py-10 text-center text-[13px] text-neutral-400">Reading slots…</p>
    {:else if slots.length === 0}
      <div class="empty">
        <div class="empty-icon"><Icon name="clock" class="h-6 w-6" /></div>
        <div class="empty-title">No slots yet</div>
        <p class="empty-text">Add the TOTP secret of an account, a static password, or import otpauth links from an authenticator or password manager export (iCloud Keychain, 1Password, Bitwarden, Aegis, 2FAS and others).</p>
      </div>
    {:else}
      <div class="list px-6">
        {#each slots as slot (slot.id)}
          <div class="row">
            <div class="row-icon {slot.kind === 'totp' ? 'text-violet-300' : ''}"><Icon name={slot.kind === 'totp' ? 'clock' : 'password'} /></div>
            <div class="min-w-0 flex-1">
              <div class="truncate text-[14px] font-medium text-neutral-50">{slot.label}</div>
              <div class="truncate text-[12.5px] text-neutral-500">
                {slot.kind === 'totp' ? `One-time code · ${slot.digits} digits · ${slot.period} s${slot.algorithm !== 'SHA1' ? ` · ${slot.algorithm}` : ''}` : `Password · ${slot.length} characters${slot.enter ? ' · Enter after' : ''}`}{canType ? ` · ${triggerText(slot)}` : ''}
              </div>
            </div>
            {#if slot.kind === 'totp'}
              <div class="flex items-center gap-3">
                <span class="font-mono text-[22px] font-medium tracking-[0.12em] text-violet-200 tabular-nums">{slot.code.length === 6 ? `${slot.code.slice(0, 3)} ${slot.code.slice(3)}` : slot.code}</span>
                <svg class="h-5 w-5 -rotate-90" viewBox="0 0 20 20" aria-label="{slot.remaining} seconds left">
                  <circle cx="10" cy="10" r="8" fill="none" stroke="rgb(255 255 255 / 0.08)" stroke-width="2.5" />
                  <circle cx="10" cy="10" r="8" fill="none" stroke={slot.remaining <= 5 ? '#fbbf24' : '#a78bfa'} stroke-width="2.5" stroke-dasharray="50.27" stroke-dashoffset={50.27 * (1 - slot.remaining / slot.period)} />
                </svg>
              </div>
            {:else}
              <span class="font-mono text-[15px] tracking-[0.2em] text-neutral-500">••••••••</span>
            {/if}
            <button class="btn btn-sm btn-ghost btn-icon" title="Copy" disabled={busy} onclick={() => copy(slot)}><Icon name="copy" /></button>
            <button class="btn btn-sm btn-ghost btn-icon" title="Edit" disabled={busy} onclick={() => openEdit(slot)}><Icon name="edit" /></button>
            <button class="btn btn-sm btn-ghost-danger btn-icon" title="Delete" disabled={busy} onclick={() => remove(slot)}><Icon name="trash" /></button>
          </div>
        {/each}
      </div>
    {/if}
    {#if error}<p class="px-6 pb-4 text-[13px] text-amber-300">{error}</p>{/if}
  </section>

  {#if canType && !typesPasswords && slots.some((s) => s.kind === 'password')}
    <div class="callout callout-warn mt-4 flex items-center gap-3">
      <span class="flex-1">This espvault runs espcrypt {st.firmwareVersion || '0.1.14 or older'}, which cannot type passwords yet: pressing BOOT for a password slot does nothing. Update the firmware to type them.</span>
      <button class="btn btn-sm" onclick={() => (app.page = 'esp32')}>Update firmware</button>
    </div>
  {/if}
  {#if canType && lastTrigger}
    {@const r = triggerResults[lastTrigger.result] ?? [lastTrigger.result, 'text-neutral-300']}
    <p class="mt-4 text-[13px] text-neutral-400">Last BOOT press: {times(lastTrigger.presses)}{lastTrigger.holdMs >= 1000 ? `, last held ${(lastTrigger.holdMs / 1000).toFixed(1)} s` : ''} · <span class={r[1]}>{r[0]}</span></p>
  {/if}
  <p class="hint mt-4">
    {#if canType}Put the cursor in the code or password field and press BOOT on the espvault in the pattern of the slot. It types with the US keyboard layout{newerThan(st.firmwareVersion, '0.1.16') ? ', also while the espvault is locked and without espcrypt. One-time codes need the time, which espcrypt sets when it runs (also in the background)' : '; espcrypt 0.1.16 and older only type while the espvault is unlocked'}.{!typesPasswords ? ' This firmware types one-time codes only; passwords are typed from the espcrypt release after 0.1.14.' : ''}
    {:else}espcrypt lite has no keyboard, so slots are copied from here. The app works out the codes from the secret stored on the espvault.{/if}
  </p>
{/if}

{#if adding}
  <div class="modal-backdrop">
    <form class="modal" onsubmit={add}>
      <div class="card-title mb-5"><Icon name={adding.id != null ? 'edit' : 'plus'} /> {adding.id != null ? 'Edit slot' : 'Add slot'}</div>
      {#if adding.id == null}
      <div class="mb-5 grid grid-cols-2 gap-2">
        <button type="button" class="choice {adding.kind === 'totp' ? 'choice-on' : ''}" onclick={() => (adding.kind = 'totp')}>
          <div class="flex items-center gap-2 text-[13.5px] font-medium text-neutral-50"><Icon name="clock" class="h-4 w-4 text-violet-300" /> One-time code</div>
          <p class="mt-1 text-[12px] text-neutral-400">A TOTP secret from a site's 2FA setup.</p>
        </button>
        <button type="button" class="choice {adding.kind === 'password' ? 'choice-on' : ''}" onclick={() => (adding.kind = 'password')}>
          <div class="flex items-center gap-2 text-[13.5px] font-medium text-neutral-50"><Icon name="password" class="h-4 w-4 text-violet-300" /> Password</div>
          <p class="mt-1 text-[12px] text-neutral-400">A static password, typed or copied.</p>
        </button>
      </div>
      {/if}
      <div class="space-y-4">
        <label class="field"><span class="label">Name</span><input class="input" bind:value={adding.label} maxlength="64" placeholder={adding.kind === 'totp' ? 'e.g. GitHub' : 'e.g. Laptop login'} /></label>
        {#if adding.kind === 'totp' && adding.id != null}
          <p class="hint">One-time code · {adding.digits} digits · {adding.period} s. The secret key stays as it is; to use another key, add the account again.</p>
        {:else if adding.kind === 'totp'}
          <label class="field"><span class="label">Secret key</span><input class="input font-mono" bind:value={adding.secret} autocomplete="off" spellcheck="false" placeholder="JBSW Y3DP EHPK 3PXP" />
            <span class="hint mt-1.5 block">The key shown under "can't scan the QR code?" when you turn on two-factor sign-in.</span></label>
          <button type="button" class="text-[12.5px] text-neutral-400 hover:text-neutral-100" onclick={() => (adding.advanced = !adding.advanced)}>{adding.advanced ? 'Hide' : 'Show'} code settings</button>
          {#if adding.advanced}
            <div class="grid grid-cols-3 gap-3">
              <label class="field"><span class="label">Algorithm</span><select class="input" bind:value={adding.algorithm}><option>SHA1</option><option>SHA256</option><option>SHA512</option></select></label>
              <label class="field"><span class="label">Digits</span><select class="input" bind:value={adding.digits}><option value={6}>6</option><option value={7}>7</option><option value={8}>8</option></select></label>
              <label class="field"><span class="label">Period (s)</span><input class="input" type="number" min="15" max="120" bind:value={adding.period} /></label>
            </div>
          {/if}
        {:else}
          <div class="field"><label class="label" for="slotpw">Password</label>
            <div class="flex gap-2">
              <input id="slotpw" class="input font-mono" type={adding.show ? 'text' : 'password'} bind:value={adding.password} maxlength="64" autocomplete="new-password" spellcheck="false" placeholder={adding.id != null ? 'Leave empty to keep the current password' : ''} />
              <button type="button" class="btn btn-icon h-9 w-9" title={adding.show ? 'Hide' : 'Show'} onclick={() => (adding.show = !adding.show)}><Icon name="eye" /></button>
            </div>
            <span class="hint mt-1.5 block">Up to 64 characters: letters, digits, spaces and the symbols of a US keyboard.</span></div>
          {#if canType}<label class="check"><input type="checkbox" bind:checked={adding.enter} /> Press Enter after typing</label>{/if}
        {/if}
        {#if canType}
          <div>
            <span class="label">BOOT button pattern</span>
            <div class="grid grid-cols-2 gap-3">
              <select class="input" bind:value={adding.presses} aria-label="Number of presses">{#each Array.from({ length: MAX }, (_, i) => i + 1) as n}<option value={n}>Press {times(n)}</option>{/each}</select>
              <select class="input" bind:value={adding.hold} aria-label="Last press">{#each holds as [ms, l]}<option value={ms}>{l}</option>{/each}</select>
            </div>
            {#if triggerTaken}<p class="mt-1.5 text-[12.5px] text-amber-300">Another slot already uses this pattern.</p>{/if}
          </div>
          {#if adding.kind === 'password' && !typesPasswords}<p class="callout callout-warn">This espvault runs espcrypt {st.firmwareVersion || '0.1.14 or older'}, which only types one-time codes. The password is saved and can be copied here; it is typed once the firmware is updated.</p>{/if}
        {/if}
      </div>
      <div class="mt-6 flex justify-end gap-2">
        <button type="button" class="btn btn-ghost" onclick={() => (adding = null)}>Cancel</button>
        <button class="btn btn-primary" disabled={busy || !addValid}>{busy ? 'Saving…' : adding.id != null ? 'Save' : 'Add slot'}</button>
      </div>
    </form>
  </div>
{/if}

{#if importing}
  <div class="modal-backdrop">
    <div class="modal w-[36rem]">
      <div class="card-title mb-1"><Icon name="download" /> Import accounts</div>
      <p class="hint mb-4">Found {importing.length} account{importing.length === 1 ? '' : 's'}. {free} slot{free === 1 ? ' is' : 's are'} free; choose which to add.</p>
      <div class="list max-h-80 overflow-y-auto rounded-md border border-line px-3">
        {#each importing as item, i}
          <label class="check py-2.5 {item.on || chosen < free ? '' : 'opacity-50'}">
            <input type="checkbox" bind:checked={importing[i].on} disabled={!item.on && chosen >= free} />
            <span class="min-w-0 flex-1 truncate">{item.label}</span>
            {#if item.dup}<span class="badge badge-muted">already added</span>{/if}
            <span class="text-[12px] text-neutral-500">{item.digits} digits</span>
          </label>
        {/each}
      </div>
      <div class="mt-6 flex items-center justify-end gap-2">
        <span class="mr-auto text-[12.5px] text-neutral-400">{chosen} of {free} free slots</span>
        <button class="btn btn-ghost" disabled={busy} onclick={() => (importing = null)}>Cancel</button>
        <button class="btn btn-primary" disabled={busy || !chosen} onclick={runImport}>{busy ? 'Importing…' : `Import ${chosen}`}</button>
      </div>
    </div>
  </div>
{/if}
