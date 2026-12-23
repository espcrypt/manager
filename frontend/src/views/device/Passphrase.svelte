<script>
  import { app, Go, run, refreshStatus, boardState, ask } from '../../lib/store.svelte.js'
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

  let off = $state('')
  let overWifi = $derived(String(st.port ?? '').startsWith('wifi'))
  let options = $derived(!!st.boardOptions && !overWifi)

  async function passphraseOff(e) {
    e?.preventDefault()
    if (!(await ask({ title: 'Use without a passphrase?', danger: true, confirmText: 'Turn passphrase off',
      message: 'Then anyone who has this espvault can use everything on it: vault keyfiles, passwords, SSH keys and the rest. Nobody is asked for a passphrase anymore.' + (st.chipKey === 'on' ? '\n\nIts data stays sealed with its chip, so a copy of the flash is useless elsewhere.' : '\n\nTip: turn on the chip key (Device → Firmware) so a copy of its flash cannot be read elsewhere.') + '\n\nAfter you confirm, press BOOT on the board, then hold BOOT for 2 seconds.' }))) return
    if (await withBusy('off', () => Go.TurnOffPassphrase(needsPIN ? '' : off), 'This espvault works without a passphrase now')) {
      off = ''
      await refreshStatus()
    }
  }

  async function passphraseOn(e) {
    e.preventDefault()
    if (pin.first !== pin.repeat) return run(() => Promise.reject('The passphrases do not match'))
    if (await withBusy('on', () => Go.TurnOnPassphrase(pin.first), 'Passphrase set')) {
      pin = { first: '', repeat: '' }
      await refreshStatus()
    }
  }

  async function boardConfirm(on) {
    if (!on && !(await ask({ title: 'Stop asking for BOOT?', danger: true, confirmText: 'Turn off',
      message: 'Deleting keys, exporting private keys and similar steps then no longer ask you to press BOOT on the espvault. A program on this computer could then do them without you noticing.\n\nTurning on the chip key and secure boot always asks for BOOT.\n\nAfter you confirm, press BOOT on the board one last time, then hold BOOT for 2 seconds.' }))) return
    if (await withBusy('confirm', () => Go.SetBoardConfirm(on), on ? 'The espvault asks for BOOT again' : 'BOOT confirmation is off')) await refreshStatus()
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

<Screen title="Passphrase & safety" {back}>
  <div class="card mx-6 mt-1 space-y-3 p-4">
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
      {#if options}
        <button type="button" class="btn btn-quiet btn-wide" disabled={!!busy} onclick={passphraseOff}>{#if busy === 'off'}<Spinner class="h-3.5 w-3.5" /> Confirm on the board…{:else}Use without a passphrase{/if}</button>
      {/if}
    {:else if st.noPassphrase}
      <p class="note">This espvault has no passphrase: whoever has it can use it. Set one to protect it.</p>
      <form class="space-y-2" onsubmit={passphraseOn}>
        <input class="input" type="password" autocomplete="new-password" placeholder="New passphrase" bind:value={pin.first} disabled={!!busy} />
        <input class="input" type="password" autocomplete="new-password" placeholder="Repeat passphrase" bind:value={pin.repeat} disabled={!!busy} />
        <button class="btn btn-primary btn-wide" disabled={!!busy || !options || byteLength(pin.first) < 4 || byteLength(pin.first) > 64}>{#if busy === 'on'}<Spinner class="h-3.5 w-3.5" /> Confirm on the board…{:else}Set passphrase{/if}</button>
      </form>
    {:else}
      <form class="space-y-2" onsubmit={changePIN}>
        <input class="input" type="password" autocomplete="current-password" placeholder="Current passphrase" bind:value={change.old} disabled={!!busy} />
        <input class="input" type="password" autocomplete="new-password" placeholder="New passphrase" bind:value={change.first} disabled={!!busy} />
        <input class="input" type="password" autocomplete="new-password" placeholder="Repeat new passphrase" bind:value={change.repeat} disabled={!!busy} />
        <button class="btn btn-primary btn-wide" disabled={!!busy || !change.old || byteLength(change.first) < 4 || byteLength(change.first) > 64}>{#if busy === 'change'}<Spinner class="h-3.5 w-3.5" /> Re-encrypting…{:else}Change passphrase{/if}</button>
      </form>
      {#if options}
        <form class="space-y-2 pt-3" onsubmit={passphraseOff}>
          <p class="hint">Or use this espvault without a passphrase:</p>
          <input class="input" type="password" autocomplete="current-password" placeholder="Current passphrase" bind:value={off} disabled={!!busy} />
          <button class="btn btn-danger btn-wide" disabled={!!busy || byteLength(off) < 4}>{#if busy === 'off'}<Spinner class="h-3.5 w-3.5" /> Confirm on the board…{:else}Turn passphrase off{/if}</button>
        </form>
      {/if}
    {/if}
    {#if busy}<p class="hint text-center">Keep the espvault connected.</p>{/if}
  </div>
  {#if st.connected && st.boardOptions}
    <h2 class="head">Safety</h2>
    <div class="group">
      <div class="item">
        <span class="min-w-0 flex-1">
          <span class="title block">Confirm dangerous steps with BOOT</span>
          <span class="sub block">{st.skipConfirm ? 'Off: deleting and exporting happen without a press on the board' : 'On: deleting and exporting ask for BOOT on the board'}</span>
        </span>
        <button type="button" class="btn" disabled={!!busy || overWifi} onclick={() => boardConfirm(!!st.skipConfirm)}>
          {#if busy === 'confirm'}<Spinner class="h-3.5 w-3.5" />{/if}{st.skipConfirm ? 'Turn on' : 'Turn off'}
        </button>
      </div>
    </div>
    {#if overWifi}<p class="hint px-6 pt-3">Connect the espvault with USB to change these.</p>{/if}
  {/if}
  {#if rows.length}
    <h2 class="head">Storage</h2>
    <div class="group">
      {#each rows as r}
        <div class="px-4 py-3.5">
          <div class="flex justify-between text-[12px]"><span>{r.label}</span><span class="text-mute tabular-nums">{kb(r.used)} of {kb(r.max)}</span></div>
          <div class="meter mt-1.5"><div class={r.pct >= 0.9 ? '!bg-warn' : ''} style="width:{Math.max(1, r.pct * 100)}%"></div></div>
        </div>
      {/each}
    </div>
  {/if}
  <p class="hint px-6 pt-3">{st.noPassphrase ? 'Without a passphrase, keys and codes are protected only by having the board' + (st.chipKey === 'on' ? ' and its chip key.' : '.') : 'Keys and codes are encrypted with your passphrase.'} The flash itself is not hardware-encrypted: keep the espvault with you.</p>
</Screen>
