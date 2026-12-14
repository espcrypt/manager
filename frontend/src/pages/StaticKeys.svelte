<script>
  import { app, Go, run, ask, promptText, isLocked, refreshStatus } from '../lib/store.svelte.js'
  import Icon from '../lib/Icon.svelte'

  let keys = $state([])
  let loading = $state(true)
  let busy = $state(false)
  let error = $state('')
  let adding = $state(null)
  let shown = $state({})

  let st = $derived(app.status)

  async function refresh() {
    shown = {}
    if (!st.pin?.verified) { keys = []; loading = false; return }
    error = ''
    keys = (await Go.ListStaticKeys().catch((e) => {
      if (isLocked(e)) refreshStatus()
      else error = String(e?.message ?? e)
      return []
    })) ?? []
    loading = false
  }
  $effect(() => { st.connected; st.pin?.verified; st.serial; refresh() })

  async function add(e) {
    e.preventDefault()
    const a = $state.snapshot(adding)
    if (!a.value.trim()) return
    busy = true
    const ok = await run(() => Go.AddStaticKey(a.label, a.value), 'Key saved')
    busy = false
    if (ok) { adding = null; await refresh() }
  }

  async function reveal(key) {
    if (shown[key.id] != null) { delete shown[key.id]; return }
    busy = true
    const value = await run(() => Go.RevealStaticKey(key.id))
    busy = false
    if (typeof value === 'string') shown[key.id] = value
  }

  const copy = (key) => run(() => Go.CopyStaticKey(key.id), 'Key copied; the clipboard clears in 30 s')

  async function rename(key) {
    const n = await promptText('Rename key', key.label)
    if (n && n !== key.label) { await run(() => Go.RenameDataObject(key.id, n)); await refresh() }
  }

  async function remove(key) {
    if (!(await ask({ title: `Delete ${key.label}?`, danger: true, confirmText: 'Delete key',
      message: 'The value is erased from the espvault and cannot be read back.' }))) return
    busy = true
    const ok = await run(() => Go.DeleteStaticKey(key.id), 'Key deleted')
    busy = false
    if (ok) await refresh()
  }
</script>

{#if !st.connected}
  <div class="card empty">
    <div class="empty-icon"><Icon name="usb" class="h-6 w-6" /></div>
    <div class="empty-title">No espvault connected</div>
    <p class="empty-text">Plug in your espvault to see and add keys.</p>
  </div>
{:else if st.pin?.notInitialized}
  <div class="card empty">
    <div class="empty-icon"><Icon name="shield" class="h-6 w-6" /></div>
    <div class="empty-title">Choose a passphrase first</div>
    <p class="empty-text">Keys are stored encrypted with the passphrase of your espvault.</p>
  </div>
{:else if !st.pin?.verified}
  <div class="card empty">
    <div class="empty-icon"><Icon name="lock" class="h-6 w-6" /></div>
    <div class="empty-title">Your espvault is locked</div>
    <p class="empty-text">Unlock it to see your keys.</p>
  </div>
{:else}
  <section class="card p-0">
    <div class="flex flex-wrap items-center gap-3 border-b border-line px-6 py-4">
      <div class="mr-auto">
        <div class="card-title">Static keys</div>
        <p class="card-desc">{keys.length} saved · encrypted with your passphrase</p>
      </div>
      <button class="btn btn-primary" disabled={busy || loading} onclick={() => (adding = { label: '', value: '', show: false })}><Icon name="plus" /> Add key</button>
    </div>

    {#if loading}
      <p class="px-6 py-10 text-center text-[13px] text-neutral-400">Reading keys…</p>
    {:else if keys.length === 0}
      <div class="empty">
        <div class="empty-icon"><Icon name="code" class="h-6 w-6" /></div>
        <div class="empty-title">No keys yet</div>
        <p class="empty-text">Keep API keys, tokens and other fixed values on your espvault and copy them when you need them.</p>
      </div>
    {:else}
      <div class="list px-6">
        {#each keys as key (key.id)}
          <div class="row">
            <div class="row-icon text-violet-300"><Icon name="code" /></div>
            <div class="min-w-0 flex-1">
              <div class="truncate text-[14px] font-medium text-neutral-50">{key.label}</div>
              {#if shown[key.id] != null}
                <div class="break-all font-mono text-[12.5px] text-violet-200">{shown[key.id]}</div>
              {:else}
                <div class="truncate text-[12.5px] text-neutral-500">{key.size} characters</div>
              {/if}
            </div>
            <button class="btn btn-sm btn-ghost btn-icon" title={shown[key.id] != null ? 'Hide' : 'Show'} disabled={busy} onclick={() => reveal(key)}><Icon name="eye" /></button>
            <button class="btn btn-sm btn-ghost btn-icon" title="Copy" disabled={busy} onclick={() => copy(key)}><Icon name="copy" /></button>
            <button class="btn btn-sm btn-ghost btn-icon" title="Rename" disabled={busy} onclick={() => rename(key)}><Icon name="edit" /></button>
            <button class="btn btn-sm btn-ghost-danger btn-icon" title="Delete" disabled={busy} onclick={() => remove(key)}><Icon name="trash" /></button>
          </div>
        {/each}
      </div>
    {/if}
    {#if error}<p class="px-6 pb-4 text-[13px] text-amber-300">{error}</p>{/if}
  </section>
{/if}

{#if adding}
  <div class="modal-backdrop">
    <form class="modal" onsubmit={add}>
      <div class="card-title mb-5"><Icon name="plus" /> Add key</div>
      <div class="space-y-4">
        <label class="field"><span class="label">Name (optional)</span><input class="input" bind:value={adding.label} maxlength="64" placeholder="e.g. OpenAI" /></label>
        <div class="field"><label class="label" for="keyvalue">Value</label>
          <div class="flex gap-2">
            <input id="keyvalue" class="input font-mono" type={adding.show ? 'text' : 'password'} bind:value={adding.value} maxlength="4096" autocomplete="off" spellcheck="false" placeholder="Paste the key or token" />
            <button type="button" class="btn btn-icon h-9 w-9" title={adding.show ? 'Hide' : 'Show'} onclick={() => (adding.show = !adding.show)}><Icon name="eye" /></button>
          </div>
        </div>
      </div>
      <div class="mt-6 flex justify-end gap-2">
        <button type="button" class="btn btn-ghost" onclick={() => (adding = null)}>Cancel</button>
        <button class="btn btn-primary" disabled={busy || !adding.value.trim()}>{busy ? 'Saving…' : 'Add key'}</button>
      </div>
    </form>
  </div>
{/if}
