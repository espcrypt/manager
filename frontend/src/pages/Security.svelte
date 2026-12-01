<script>
  import { app, Go, run, refreshStatus } from '../lib/store.svelte.js'
  import Icon from '../lib/Icon.svelte'

  let pin = $state({ first: '', repeat: '' })
  let change = $state({ old: '', first: '', repeat: '' })
  let busy = $state('')
  let st = $derived(app.status)
  let needsStorage = $derived(st.connected && !st.vaultStorageReady)
  let needsPIN = $derived(st.vaultStorageReady && st.pin?.notInitialized)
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

{#if !st.connected}
  <div class="card empty">
    <div class="empty-icon"><Icon name="usb" class="h-6 w-6" /></div>
    <div class="empty-title">No espvault connected</div>
    <p class="empty-text">Plug in your espvault by USB to set or change its passphrase.</p>
  </div>
{:else}
  <div class="grid gap-6 xl:grid-cols-[minmax(0,1fr)_360px]">
    <div class="min-w-0 space-y-6">
      {#if needsStorage}
        <section class="card">
          <div class="card-title mb-2"><Icon name="database" /> Prepare storage</div>
          <p class="card-desc mb-5">The espvault needs its storage prepared once. Nothing is erased and no eFuses are changed.</p>
          <button class="btn btn-primary" disabled={!!busy} onclick={provision}>{busy === 'storage' ? 'Preparing…' : 'Prepare storage'}</button>
        </section>
      {:else if needsPIN}
        <form class="card" onsubmit={setupPIN}>
          <div class="card-title mb-2"><Icon name="shield" /> Choose a passphrase</div>
          <p class="card-desc mb-5">It encrypts the vault keyfiles, SSH keys and slots on the espvault. Use 4 to 64 characters; longer is much harder to guess if someone takes the device. There is no recovery.</p>
          <div class="grid max-w-md gap-3">
            <input class="input" type="password" autocomplete="new-password" placeholder="Passphrase" bind:value={pin.first} disabled={!!busy} />
            <input class="input" type="password" autocomplete="new-password" placeholder="Repeat passphrase" bind:value={pin.repeat} disabled={!!busy} />
          </div>
          {#if busy === 'setup'}<p class="hint mt-3" role="status">Setting the passphrase… keep the espvault connected; this takes a little while.</p>{/if}
          <button class="btn btn-primary mt-5" disabled={!!busy || byteLength(pin.first) < 4 || byteLength(pin.first) > 64}>{busy === 'setup' ? 'Setting passphrase…' : 'Set passphrase'}</button>
        </form>
      {:else}
        <form class="card" onsubmit={changePIN}>
          <div class="card-title mb-2"><Icon name="shield" /> Change passphrase</div>
          <p class="card-desc mb-5">Everything on the espvault is re-encrypted with the new passphrase.</p>
          <div class="grid max-w-md gap-3">
            <input class="input" type="password" autocomplete="current-password" placeholder="Current passphrase" bind:value={change.old} disabled={!!busy} />
            <input class="input" type="password" autocomplete="new-password" placeholder="New passphrase (4–64 characters)" bind:value={change.first} disabled={!!busy} />
            <input class="input" type="password" autocomplete="new-password" placeholder="Repeat new passphrase" bind:value={change.repeat} disabled={!!busy} />
          </div>
          {#if busy === 'change'}<p class="hint mt-3" role="status">Re-encrypting… keep the espvault connected.</p>{/if}
          <button class="btn btn-primary mt-5" disabled={!!busy || !change.old || byteLength(change.first) < 4 || byteLength(change.first) > 64}>{busy === 'change' ? 'Changing…' : 'Change passphrase'}</button>
        </form>
      {/if}

      <section class="card">
        <div class="card-title mb-2"><Icon name="warning" /> What the passphrase protects</div>
        <p class="card-desc">Keyfiles, SSH keys and slots are stored in an AES-GCM container that only your passphrase opens. The rest of the flash is not hardware-encrypted, so someone with the device could replace the firmware and capture a passphrase typed later. Use a long, unique passphrase and keep the espvault with you.</p>
      </section>
    </div>

    <aside class="space-y-6">
      <section class="card">
        <div class="card-title mb-4"><Icon name="chip" /> Device</div>
        <dl class="kv grid-cols-[120px_1fr]">
          <dt>Serial</dt><dd class="font-mono text-[12.5px]">{st.serial || '–'}</dd>
          <dt>Passphrase</dt><dd>{st.pin?.text || 'Unknown'}</dd>
          <dt>Secure Boot</dt><dd>{st.secureBoot ? 'On (set before)' : 'Off'}</dd>
          <dt>Flash encryption</dt><dd>{st.flashEncrypted ? 'On (set before)' : 'Off'}</dd>
          <dt>eFuses</dt><dd>Never written</dd>
        </dl>
        <p class="hint mt-4">espcrypt keeps every board reflashable: it never turns on Secure Boot or flash encryption.</p>
      </section>
    </aside>
  </div>
{/if}
