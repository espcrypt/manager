<script>
  import { onMount } from 'svelte'
  import { app, Go, run, changed, go } from '../store.svelte.js'
  import { cached } from '../resource.svelte.js'
  import Sheet from '../ui/Sheet.svelte'
  import Spinner from '../ui/Spinner.svelte'
  import Icon from '../ui/Icon.svelte'
  import Disclosure from '../ui/Disclosure.svelte'

  const MAX = 8
  const slot = app.sheet.slot
  const holds = [[0, 'short press'], [1000, 'hold 1 s'], [2000, 'hold 2 s']]
  const times = (n) => (n === 1 ? 'once' : n === 2 ? 'twice' : `${n} times`)
  let slots = $state(cached('slots') ?? null)
  let form = $state({
    kind: slot?.kind ?? app.sheet.kind, label: slot?.label ?? '', secret: '', password: '', show: false, enter: !!slot?.enter, advanced: false,
    algorithm: slot?.algorithm ?? 'SHA1', digits: slot?.digits ?? 6, period: slot?.period ?? 30, presses: slot?.bootPresses ?? 1, hold: slot?.bootHoldMs ?? 0,
  })
  let busy = $state(false)
  let st = $derived(app.status)
  let canType = $derived(st.firmware === 'espcrypt' || st.firmware === 'vaultkey' || !!st.passkey)
  const used = (list) => new Set((list ?? []).filter((s) => s.id !== slot?.id).map((s) => `${s.bootPresses}:${s.bootHoldMs}`))
  let taken = $derived(canType && used(slots).has(`${form.presses}:${form.hold}`))
  let full = $derived(!slot && (slots?.length ?? 0) >= MAX)
  let valid = $derived(!!slots && !full && !taken && !!form.label.trim() && (!!slot || !!(form.kind === 'totp' ? form.secret.trim() : form.password)))
  const close = () => { if (!busy) app.sheet = null }

  onMount(async () => {
    slots = (await run(() => Go.ListTOTPSlots())) || []
    if (slot) return
    const taken = used(slots)
    for (const [hold] of holds) for (let n = 1; n <= MAX; n++) if (!taken.has(`${n}:${hold}`)) { form.presses = n; form.hold = hold; return }
  })

  async function save() {
    if (!valid || busy) return
    const a = $state.snapshot(form)
    busy = true
    const ok = slot
      ? await run(() => Go.UpdateSlot(slot.id, a.label, a.kind === 'password' ? a.password : '', canType && a.enter, +a.presses, +a.hold), 'Saved')
      : a.kind === 'totp'
      ? await run(() => Go.AddTOTPSlot(a.label, a.secret, a.algorithm, +a.digits, +a.period, +a.presses, +a.hold), 'Code added')
      : await run(() => Go.AddPasswordSlot(a.label, a.password, canType && a.enter, +a.presses, +a.hold), 'Password added')
    busy = false
    if (!ok) return
    close()
    if (!slot) go('slots')
    changed()
  }
</script>

<Sheet title={slot ? `Edit ${slot.label}` : form.kind === 'totp' ? 'New one-time code' : 'New password'} onclose={close} onsubmit={save}>
  <label class="field"><span>Name</span><input class="input" bind:value={form.label} maxlength="64" placeholder={form.kind === 'totp' ? 'e.g. GitHub' : 'e.g. Laptop login'} /></label>
  {#if form.kind === 'totp' && !slot}
    <label class="field"><span>Secret key</span><input class="input" bind:value={form.secret} autocomplete="off" spellcheck="false" placeholder="From “can't scan the QR code?”" /></label>
    <Disclosure label="Code settings" bind:open={form.advanced} />
    {#if form.advanced}
      <div class="grid grid-cols-3 gap-2">
        <label class="field"><span>Algorithm</span><select class="input" bind:value={form.algorithm}><option>SHA1</option><option>SHA256</option><option>SHA512</option></select></label>
        <label class="field"><span>Digits</span><select class="input" bind:value={form.digits}><option value={6}>6</option><option value={7}>7</option><option value={8}>8</option></select></label>
        <label class="field"><span>Seconds</span><input class="input" type="number" min="15" max="120" bind:value={form.period} /></label>
      </div>
    {/if}
  {:else if form.kind === 'password'}
    <div class="field"><span>Password</span>
      <div class="flex gap-1.5">
        <input class="input" type={form.show ? 'text' : 'password'} bind:value={form.password} maxlength="64" autocomplete="new-password" spellcheck="false" placeholder={slot ? 'Empty keeps the current one' : 'Up to 64 characters'} aria-label="Password" />
        <button type="button" class="btn w-8 px-0" title={form.show ? 'Hide' : 'Show'} onclick={() => (form.show = !form.show)}><Icon name="eye" /></button>
      </div>
    </div>
    {#if canType}<label class="check"><input type="checkbox" bind:checked={form.enter} /> Press Enter after typing</label>{/if}
  {/if}
  {#if canType}
    <div class="field"><span>Type it by pressing BOOT</span>
      <div class="flex gap-1.5">
        <select class="input" bind:value={form.presses} aria-label="Presses">{#each Array.from({ length: MAX }, (_, i) => i + 1) as n}<option value={n}>{times(n)}</option>{/each}</select>
        <select class="input" bind:value={form.hold} aria-label="Last press">{#each holds as [ms, label]}<option value={ms}>{label}</option>{/each}</select>
      </div>
    </div>
    {#if taken}<p class="text-[12px] text-warn">Another slot already uses this pattern.</p>{/if}
  {/if}
  {#if full}<p class="text-[12px] text-warn">All {MAX} places are in use. Delete one first.</p>{/if}
  {#snippet footer()}
    <button type="button" class="btn" onclick={close}>Cancel</button>
    <button type="submit" class="btn btn-primary" disabled={!valid || busy}>{#if busy || !slots}<Spinner class="h-3.5 w-3.5" />{/if}{slot ? 'Save' : 'Add'}</button>
  {/snippet}
</Sheet>
