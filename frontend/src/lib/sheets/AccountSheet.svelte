<script>
  import { onMount } from 'svelte'
  import { BrowserOpenURL } from '../../../wailsjs/runtime/runtime.js'
  import { app, Go, run, changed } from '../store.svelte.js'
  import { changeUrl } from '../site.js'
  import Sheet from '../ui/Sheet.svelte'
  import Spinner from '../ui/Spinner.svelte'
  import Icon from '../ui/Icon.svelte'
  import Combo from '../ui/Combo.svelte'
  import Disclosure from '../ui/Disclosure.svelte'
  import Password from '../ui/Password.svelte'

  const existing = app.sheet.account
  // Tags used before, as suggestions. The board keeps the tag in the place of
  // what was a folder in earlier versions.
  let used = $state([])
  let form = $state({ id: 0, title: '', username: '', email: '', password: '', notes: '', folder: '', url: '', secret: '', algorithm: 'SHA1', digits: 6, period: 30, show: false, more: false })
  let extra = { urls: [] }
  let fields = $state([])
  let loading = $state(!!existing)
  let busy = $state(false)
  let valid = $derived(!!form.title.trim() && !loading)
  const close = () => { if (!busy) app.sheet = null }

  onMount(async () => {
    Go.ListAccounts().then((list) => { used = [...new Set((list ?? []).map((a) => a.folder).filter(Boolean))].sort((x, y) => x.localeCompare(y)) }).catch(() => {})
    if (!existing) return
    const a = await run(() => Go.GetAccount(existing.id))
    if (!a) return close()
    extra = { urls: a.urls.slice(1) }
    fields = (a.fields ?? []).map((f) => ({ ...f }))
    if (a.password) change = changeUrl(a.id, a.urls)
    form = { ...form, id: a.id, title: a.title, username: a.username, email: a.email, password: a.password, notes: a.notes, folder: a.folder, url: a.urls[0] ?? '',
      secret: a.totp?.secret ?? '', algorithm: a.totp?.algorithm ?? 'SHA1', digits: a.totp?.digits ?? 6, period: a.totp?.period ?? 30, more: false }
    loading = false
  })

  let change = $state('')
  // Open, this sheet would put the old password back over the new one.
  function changeThere() {
    app.sheet = null
    BrowserOpenURL(change)
  }

  let fromChip = $state(false)
  async function generate() {
    let made = ''
    try { made = await Go.GeneratePassword(24) } catch {}
    fromChip = !!made
    if (!made) {
      const set = 'abcdefghijkmnopqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789-_.!?'
      made = Array.from(crypto.getRandomValues(new Uint32Array(24)), (n) => set[n % set.length]).join('')
    }
    form.password = made
    form.show = true
  }

  async function save() {
    if (!valid || busy) return
    const f = $state.snapshot(form)
    busy = true
    const account = {
      id: f.id, title: f.title.trim(), username: f.username.trim(), email: f.email.trim(), password: f.password, notes: f.notes, folder: f.folder.trim(),
      urls: [f.url.trim(), ...extra.urls].filter(Boolean), fields: $state.snapshot(fields), updated: 0,
      totp: f.secret.trim() ? { secret: f.secret.trim(), algorithm: f.algorithm, digits: +f.digits, period: +f.period } : null,
    }
    const ok = await run(() => Go.SaveAccount(account), existing ? 'Saved' : 'Account added')
    busy = false
    if (!ok) return
    app.sheet = null
    changed()
  }
</script>

<Sheet title={existing ? `Edit ${existing.title}` : 'New account'} onclose={close} onsubmit={save}>
  {#if loading}
    <div class="grid place-items-center py-8"><Spinner class="h-5 w-5" /></div>
  {:else}
    <label class="field"><span>Name</span><input class="input" bind:value={form.title} maxlength="128" placeholder="e.g. GitHub" /></label>
    <label class="field"><span>Website</span><input class="input" bind:value={form.url} autocomplete="off" spellcheck="false" placeholder="github.com" /></label>
    <div class="grid grid-cols-2 gap-2">
      <label class="field"><span>Username</span><input class="input" bind:value={form.username} autocomplete="off" spellcheck="false" /></label>
      <label class="field"><span>Email</span><input class="input" bind:value={form.email} autocomplete="off" spellcheck="false" /></label>
    </div>
    <div class="field"><span>Password</span>
      <div class="flex gap-1.5">
        <Password bind:value={form.password} autocomplete="new-password" aria-label="Password" bind:show={form.show} />
        <button type="button" class="btn w-8 px-0" title={fromChip ? "Made by the chip of your espvault" : "Make a strong password with the random generator of your espvault"} onclick={generate}><Icon name="refresh" /></button>
      </div>
      {#if change}
        <div class="mt-1.5 flex items-center gap-3">
          <p class="hint min-w-0 flex-1">With the browser extension: opens the right page of the site, makes a new password there and saves it here.</p>
          <button type="button" class="btn shrink-0" disabled={busy} onclick={changeThere}><Icon name="external" />Change on the site</button>
        </div>
      {/if}
    </div>
    <label class="field"><span>One-time code secret</span><Password bind:value={form.secret} autocomplete="off" placeholder="Optional: the key behind the QR code" /></label>
    {#if form.secret.trim()}
      <Disclosure label="Code settings" bind:open={form.more} />
      {#if form.more}
        <div class="grid grid-cols-3 gap-2">
          <label class="field"><span>Algorithm</span><select class="input" bind:value={form.algorithm}><option>SHA1</option><option>SHA256</option><option>SHA512</option></select></label>
          <label class="field"><span>Digits</span><select class="input" bind:value={form.digits}><option value={6}>6</option><option value={7}>7</option><option value={8}>8</option></select></label>
          <label class="field"><span>Seconds</span><input class="input" type="number" min="15" max="120" bind:value={form.period} /></label>
        </div>
      {/if}
    {/if}
    <div class="field"><span>Tag</span>
      <Combo label="Tag" bind:value={form.folder} options={used} placeholder="Optional, e.g. Work" />
    </div>
    {#each fields as f, i (f)}
      <div class="field"><span>{f.name || 'Field'}</span>
        <div class="flex gap-1.5">
          <Password bind:value={f.value} autocomplete="off" aria-label={f.name || 'Field'} />
          <button type="button" class="btn w-8 px-0" title="Remove" aria-label="Remove" onclick={() => fields.splice(i, 1)}><Icon name="trash" /></button>
        </div>
      </div>
    {/each}
    <label class="field"><span>Notes</span><textarea class="input !h-20 py-1.5" bind:value={form.notes}></textarea></label>
  {/if}
  {#snippet footer()}
    <button type="button" class="btn" disabled={busy} onclick={close}>Cancel</button>
    <button type="submit" class="btn btn-primary" disabled={!valid || busy}>{#if busy}<Spinner class="h-3.5 w-3.5" />{/if}{existing ? 'Save' : 'Add'}</button>
  {/snippet}
</Sheet>
