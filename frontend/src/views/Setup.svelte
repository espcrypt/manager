<script>
  import { onMount } from 'svelte'
  import { app, Go, run, refreshStatus, boardState, go } from '../lib/store.svelte.js'
  import Icon from '../lib/ui/Icon.svelte'
  import Spinner from '../lib/ui/Spinner.svelte'
  import Toggle from '../lib/ui/Toggle.svelte'
  import Password from '../lib/ui/Password.svelte'

  let { finish } = $props()
  let step = $state(0)
  let busy = $state('')
  let settings = $state(null)
  let quick = $state(null)
  let pin = $state({ first: '', repeat: '' })
  let secured = $state('')
  let extension = $state(false)
  let imported = $state(false)
  let st = $derived(app.status)
  let phase = $derived(boardState())
  let canSkipPin = $derived(!!st.boardOptions && !String(st.port ?? '').startsWith('wifi'))
  const names = ['Welcome', 'Features', 'Protect', 'Passwords', 'Browser', 'Done']
  const byteLength = (value) => new TextEncoder().encode(value).length
  const system = /Mac/.test(navigator.userAgent) ? 'Mac' : /Win/.test(navigator.userAgent) ? 'Windows' : 'computer'

  onMount(() => { Go.GetSettings().then((s) => { settings = s }).catch(() => {}); Go.QuickUnlockStatus(app.devices.find((d) => d.active)?.id ?? '').then((q) => { quick = q }).catch(() => {}) })

  async function save(key, value) {
    if (!settings) return
    settings = { ...settings, [key]: value }
    await run(() => Go.SaveSettings($state.snapshot(settings)))
  }

  async function begin() {
    busy = 'begin'
    let ok = true
    if (phase === 'storage') ok = await run(() => Go.InitializeVaultStorage())
    busy = ''
    if (ok !== undefined && ok !== false) { await refreshStatus(); step = 1 }
  }

  async function setPin(e) {
    e.preventDefault()
    if (pin.first !== pin.repeat) return run(() => Promise.reject('The two passphrases are not the same'))
    busy = 'pin'
    const ok = await run(() => Go.SetupVaultPIN(pin.first))
    busy = ''
    if (ok) { secured = 'passphrase'; pin = { first: '', repeat: '' }; await refreshStatus(); step = 3 }
  }

  async function skipPin() {
    busy = 'skip'
    const ok = await run(() => Go.TurnOffPassphrase(''))
    busy = ''
    if (ok) { secured = 'none'; await refreshStatus(); step = 3 }
  }

  async function importPasswords() {
    app.sheet = { type: 'password-import' }
    imported = true
  }

  async function installExtension() {
    busy = 'ext'
    const ok = await run(() => Go.InstallExtensionInBrowser())
    busy = ''
    if (ok) extension = true
  }
</script>

<div class="under-bar z-20 flex flex-col bg-bg">
  <div class="flex items-center justify-center gap-1.5 pt-6">
    {#each names as n, i}<span class="h-1.5 rounded-full transition-all {i === step ? 'w-6 bg-accent' : i < step ? 'w-1.5 bg-accent/60' : 'w-1.5 bg-edge'}" title={n}></span>{/each}
  </div>

  <div class="mx-auto flex min-h-0 w-full max-w-md flex-1 flex-col justify-center overflow-y-auto px-6 py-6">
    {#if step === 0}
      <div class="space-y-5 text-center">
        <span class="mx-auto flex h-16 w-16 items-center justify-center rounded-2xl bg-accent/15 text-accent"><Icon name="chip" class="h-8 w-8" /></span>
        <div><h1 class="text-2xl font-semibold">Welcome to your espvault</h1><p class="mt-2 text-mute">We set it up in 4 quick steps.</p></div>
        {#if phase === 'none' || phase === 'searching' || phase === 'reading' || phase === 'boot'}
          <p class="hint flex items-center justify-center gap-2"><Spinner class="h-3.5 w-3.5" /> Looking for your espvault…</p>
          <p class="hint">Plug it in with the USB cable.</p>
        {:else}
          <button type="button" class="btn btn-primary btn-wide btn-lg" disabled={!!busy} onclick={begin}>{#if busy}<Spinner class="h-4 w-4" />{/if}Start</button>
        {/if}
      </div>
    {:else if step === 1}
      <div class="space-y-4">
        <div class="text-center"><h1 class="text-2xl font-semibold">What should it do?</h1><p class="mt-1 text-mute">You can change all of this later.</p></div>
        <div class="group !mx-0">
          {#if quick?.available}<Toggle label={`Unlock with ${quick.name}`} hint="No typing your passphrase every time" checked={!settings?.noQuickUnlock} onchange={(v) => save('noQuickUnlock', !v)} />{/if}
          <Toggle label="Connect by itself" hint="Finds your espvault when you plug it in" checked={!!settings?.autoConnect} onchange={(v) => save('autoConnect', v)} />
          <Toggle label="Keep running in the background" hint={`Starts with your ${system}, ready when you need it`} checked={!!settings?.runInBackground} onchange={(v) => { save('runInBackground', v); if (v) save('noStartAtLogin', false) }} />
          <Toggle label="Tell me when it connects" checked={!!settings?.notifyOnConnect} onchange={(v) => save('notifyOnConnect', v)} />
          <Toggle label="Work with the browser" hint="Fills in passwords and codes on websites" checked={!settings?.noBrowserExtension} onchange={(v) => save('noBrowserExtension', !v)} />
          <Toggle label="Update by itself" hint="Keeps the app and your espvault safe and new" checked={!settings?.noAutoUpdate} onchange={(v) => save('noAutoUpdate', !v)} />
        </div>
        <button type="button" class="btn btn-primary btn-wide btn-lg" onclick={() => (step = phase === 'setup' || phase === 'storage' ? 2 : 3)}>Next</button>
      </div>
    {:else if step === 2}
      <form class="space-y-4" onsubmit={setPin}>
        <div class="text-center"><h1 class="text-2xl font-semibold">Lock it with a passphrase</h1><p class="mt-1 text-mute">Pick something you can remember. There is no way to recover it.</p></div>
        <Password class="input input-lg" autocomplete="new-password" placeholder="Passphrase (4 or more characters)" bind:value={pin.first} disabled={!!busy} />
        <Password class="input input-lg" autocomplete="new-password" placeholder="Type it again" bind:value={pin.repeat} disabled={!!busy} />
        <button class="btn btn-primary btn-wide btn-lg" disabled={!!busy || byteLength(pin.first) < 4 || byteLength(pin.first) > 64 || phase === 'storage'}>{#if busy === 'pin'}<Spinner class="h-4 w-4" />{/if}Set passphrase</button>
        {#if canSkipPin}
          <button type="button" class="btn btn-quiet btn-wide" disabled={!!busy} onclick={skipPin}>{#if busy === 'skip'}<Spinner class="h-3.5 w-3.5" /> Press BOOT on the board…{:else}Skip: use without a passphrase{/if}</button>
          <p class="hint text-center">Without a passphrase, anyone who holds your espvault can use it.</p>
        {/if}
      </form>
    {:else if step === 3}
      <div class="space-y-4 text-center">
        <span class="mx-auto flex h-14 w-14 items-center justify-center rounded-2xl bg-accent/15 text-accent"><Icon name="password" class="h-7 w-7" /></span>
        <div><h1 class="text-2xl font-semibold">Bring your passwords</h1><p class="mt-1 text-mute">Have them in Chrome, 1Password, Bitwarden or another app? Move them here in one go.</p></div>
        <button type="button" class="btn btn-primary btn-wide btn-lg" onclick={importPasswords}>Choose a file…</button>
        {#if imported}<p class="hint">Finished? Continue below.</p>{/if}
        <button type="button" class="btn btn-quiet btn-wide" onclick={() => (step = 4)}>{imported ? 'Continue' : 'Not now'}</button>
      </div>
    {:else if step === 4}
      <div class="space-y-4 text-center">
        <span class="mx-auto flex h-14 w-14 items-center justify-center rounded-2xl bg-accent/15 text-accent"><Icon name="wifi" class="h-7 w-7" /></span>
        <div><h1 class="text-2xl font-semibold">Use it in your browser</h1><p class="mt-1 text-mute">Passwords fill in on websites, with one click.</p></div>
        <button type="button" class="btn btn-primary btn-wide btn-lg" disabled={!!busy} onclick={installExtension}>{#if busy === 'ext'}<Spinner class="h-4 w-4" />{/if}Add to my browser</button>
        {#if extension}
          <ol class="mx-auto max-w-xs space-y-1.5 text-left text-[13px] text-mute">
            <li><b class="text-ink">1.</b> On the extensions page (chrome://extensions), turn on <b class="text-ink">Developer mode</b> (top right).</li>
            <li><b class="text-ink">2.</b> Click <b class="text-ink">Load unpacked</b> and pick the <b class="text-ink">extension</b> folder that just opened.</li>
          </ol>
        {/if}
        <button type="button" class="btn btn-wide {extension ? 'btn-primary' : 'btn-quiet'}" onclick={() => (step = 5)}>{extension ? 'Done, next' : 'Not now'}</button>
      </div>
    {:else}
      <div class="space-y-5 text-center">
        <span class="mx-auto flex h-16 w-16 items-center justify-center rounded-full bg-ok/15 text-ok"><Icon name="check" class="h-8 w-8" /></span>
        <div><h1 class="text-2xl font-semibold">Success with your espvault!</h1><p class="mt-2 text-mute">{secured === 'none' ? 'It is ready. You can add a passphrase any time.' : 'It is protected and ready to use.'}</p></div>
        <button type="button" class="btn btn-primary btn-wide btn-lg" onclick={finish}>Open my espvault</button>
      </div>
    {/if}
  </div>

  {#if step > 0 && step < 5}
    <div class="flex justify-between px-6 pb-5"><button type="button" class="text-xs text-mute hover:text-ink" disabled={!!busy || step === 3} onclick={() => (step = Math.max(1, step - 1))}>{step > 1 && step !== 3 ? 'Back' : ''}</button><button type="button" class="text-xs text-mute hover:text-ink" onclick={finish}>Skip setup</button></div>
  {/if}
</div>
