<script>
  import { app, Go, run, refreshStatus, boardState } from '../../lib/store.svelte.js'
  import { kb, storageRows } from '../../lib/storage.js'
  import Screen from '../../lib/ui/Screen.svelte'
  import Spinner from '../../lib/ui/Spinner.svelte'
  import Busy from '../../lib/ui/Busy.svelte'
  import Row from '../../lib/ui/Row.svelte'
  let { back } = $props()

  let pin = $state({ first: '', repeat: '' })
  let change = $state({ old: '', first: '', repeat: '' })
  let busy = $state('')
  let st = $derived(app.status)
  let needsStorage = $derived(boardState() === 'storage')
  let needsPIN = $derived(boardState() === 'setup')
  let rows = $derived(storageRows(st.storage))
  const byteLength = (value) => new TextEncoder().encode(value).length

  async function withBusy(name, fn, message) {
    if (busy) return false
    busy = name
    try { return await run(fn, message) }
    finally { busy = '' }
  }

  async function provision() {
    if (await withBusy('storage', () => Go.InitializeVaultStorage(), 'Storage prepared')) await refreshStatus()
  }

  async function setupPIN(e) {
    e.preventDefault()
    if (pin.first !== pin.repeat) return run(() => Promise.reject('The passphrases do not match'))
    if (await withBusy('setup', () => Go.SetupVaultPIN(pin.first), 'Passphrase set')) {
      pin = { first: '', repeat: '' }
      await refreshStatus()
    }
  }

  async function changePIN(e) {
    e.preventDefault()
    if (change.first !== change.repeat) return run(() => Promise.reject('The new passphrases do not match'))
    if (await withBusy('change', () => Go.ChangePIN(change.old, change.first), 'Passphrase changed')) {
      change = { old: '', first: '', repeat: '' }
      await refreshStatus()
    }
  }
</script>

<Screen title="Passphrase" {back}>
  <div class="space-y-2 px-3 pt-3">
    {#if !st.connected}
      <p class="hint py-6 text-center">Connect your espvault first.</p>
    {:else if needsStorage}
      <p class="hint">Its storage is prepared once. Nothing is erased.</p>
      <button type="button" class="btn btn-primary btn-wide" disabled={!!busy} onclick={provision}>{#if busy === 'storage'}<Spinner class="h-3.5 w-3.5" />{/if}Prepare storage</button>
    {:else if needsPIN}
      <form class="space-y-2" onsubmit={setupPIN}>
        <p class="hint">4 to 64 characters. There is no recovery.</p>
        <input class="input input-lg" type="password" autocomplete="new-password" placeholder="Passphrase" bind:value={pin.first} disabled={!!busy} />
        <input class="input input-lg" type="password" autocomplete="new-password" placeholder="Repeat passphrase" bind:value={pin.repeat} disabled={!!busy} />
        <button class="btn btn-primary btn-wide" disabled={!!busy || byteLength(pin.first) < 4 || byteLength(pin.first) > 64}>{#if busy === 'setup'}<Spinner class="h-3.5 w-3.5" /> Setting…{:else}Set passphrase{/if}</button>
      </form>
    {:else}
      <form class="space-y-2" onsubmit={changePIN}>
        <input class="input" type="password" autocomplete="current-password" placeholder="Current passphrase" bind:value={change.old} disabled={!!busy} />
        <input class="input" type="password" autocomplete="new-password" placeholder="New passphrase" bind:value={change.first} disabled={!!busy} />
        <input class="input" type="password" autocomplete="new-password" placeholder="Repeat new passphrase" bind:value={change.repeat} disabled={!!busy} />
        <button class="btn btn-primary btn-wide" disabled={!!busy || !change.old || byteLength(change.first) < 4 || byteLength(change.first) > 64}>{#if busy === 'change'}<Spinner class="h-3.5 w-3.5" /> Re-encrypting…{:else}Change passphrase{/if}</button>
      </form>
    {/if}
    {#if busy}<p class="hint text-center">Keep the espvault connected.</p>{/if}
  </div>
  {#if rows.length}
    <h2 class="head">Storage</h2>
    <div class="group">
      {#each rows as r}
        <div class="px-3 py-2">
          <div class="flex justify-between text-[12px]"><span>{r.label}</span><span class="text-mute tabular-nums">{kb(r.used)} of {kb(r.max)}</span></div>
          <div class="meter mt-1.5"><div class={r.pct >= 0.9 ? '!bg-warn' : ''} style="width:{Math.max(1, r.pct * 100)}%"></div></div>
        </div>
      {/each}
    </div>
  {/if}
  <p class="hint px-4 pt-3">Keys and codes are encrypted with your passphrase. The flash itself is not hardware-encrypted: keep the espvault with you.</p>
</Screen>
