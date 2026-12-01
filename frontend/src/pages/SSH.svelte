<script>
  import { onMount } from 'svelte'
  import { app, Go, run, ask, promptText, refreshStatus, withVaultPIN } from '../lib/store.svelte.js'
  import Icon from '../lib/Icon.svelte'

  let settings = $state({})
  let keys = $state([])
  let label = $state('')
  let showNew = $state(false)
  let busy = $state(false)

  async function load() {
    if (!app.status.connected) { keys = []; return }
    keys = (await Go.ListSSHKeys().catch(() => [])) ?? []
  }
  onMount(async () => { settings = await Go.GetSettings(); load() })
  $effect(() => { app.status.connected; app.status.pin?.verified; app.status.serial; load() })

  let locked = $derived(!app.status.pin?.verified)
  let initialized = $derived(app.status.vaultStorageReady && app.status.pin && !app.status.pin.notInitialized)
  let ag = $derived(app.status.agent ?? {})
  let ready = $derived(ag.running && ag.configInstalled)

  async function save() { await run(() => Go.SaveSettings($state.snapshot(settings)), 'Settings saved') }

  async function generate(e) {
    e.preventDefault()
    busy = true
    const k = await withVaultPIN(() => Go.GenerateSSHKey(label), 'SSH key created on your espvault', 'Unlock your espvault to create the SSH key.')
    busy = false
    if (k && k !== true) { label = ''; showNew = false; load() }
  }
  async function rename(k) {
    const n = await promptText('Rename SSH key', k.label)
    if (n && n !== k.label) { await run(() => Go.RenameSSHKey(k.deviceId, k.id, n)); load() }
  }
  async function del(k) {
    if (!(await ask({ title: 'Delete SSH key', danger: true, confirmText: 'Delete forever', typeToConfirm: k.label,
      message: `"${k.label}" is erased from ${k.deviceLabel}. The private key exists nowhere else, so servers that only trust this key will no longer let you in.` }))) return
    await run(() => Go.DeleteSSHKey(k.deviceId, k.id), 'SSH key deleted')
    load()
  }

  async function turnOn() {
    await run(async () => {
      await Go.StartAgent()
      if (!ag.configInstalled) await Go.SetSSHConfig(true)
      settings.agentAutostart = true
      await Go.SaveSettings($state.snapshot(settings))
      await refreshStatus()
    }, 'SSH now uses your espvault')
  }
  async function turnOff() {
    await run(async () => {
      await Go.StopAgent()
      await Go.SetSSHConfig(false)
      settings.agentAutostart = false
      await Go.SaveSettings($state.snapshot(settings))
      await refreshStatus()
    }, 'SSH agent turned off')
  }
</script>

<div class="grid gap-6 xl:grid-cols-[minmax(0,1fr)_340px]">
  <div class="min-w-0 space-y-6">
    <section class="card flex flex-wrap items-center gap-5">
      <div class="icon-tile h-11 w-11 {ready ? 'icon-tile-accent' : ''}"><Icon name="terminal" class="h-5 w-5" /></div>
      <div class="min-w-64 flex-1">
        <div class="flex items-center gap-2 font-medium text-neutral-50"><span class="dot {ready ? 'bg-emerald-400' : ag.running ? 'bg-amber-400' : 'bg-neutral-600'}"></span>{ready ? 'SSH uses your espvault' : ag.running ? 'The agent runs, but ssh does not use it yet' : 'SSH agent is off'}</div>
        <p class="mt-1 text-[13px] text-neutral-400">{ready ? 'ssh, scp, git and VS Code Remote sign in with the keys on your espvault.' : 'Turn it on and ssh and git sign in with keys made on your espvault. No key files on disk.'}</p>
      </div>
      {#if ready}
        <button class="btn" onclick={turnOff}><Icon name="stop" /> Turn off</button>
      {:else}
        <button class="btn btn-primary" onclick={turnOn}><Icon name="play" /> Turn on</button>
      {/if}
    </section>

    {#if !app.status.connected}
      <div class="card empty">
        <div class="empty-icon"><Icon name="usb" class="h-6 w-6" /></div>
        <div class="empty-title">No espvault connected</div>
        <p class="empty-text">Plug in your espvault to see its SSH keys.</p>
      </div>
    {:else if !initialized}
      <div class="card empty">
        <div class="empty-icon"><Icon name="shield" class="h-6 w-6" /></div>
        <div class="empty-title">Choose a passphrase first</div>
        <p class="empty-text">SSH keys are stored encrypted with the passphrase of your espvault.</p>
        <button class="btn btn-primary mt-5" onclick={() => (app.page = 'security')}>Set passphrase</button>
      </div>
    {:else}
      <section class="card p-0">
        <div class="flex flex-wrap items-center gap-3 border-b border-line px-6 py-4">
          <div class="mr-auto">
            <div class="card-title">SSH keys</div>
            <p class="card-desc">ECDSA P-256 keys made by the espvault's hardware random generator. Only signatures leave it.</p>
          </div>
          <button class="btn btn-primary" disabled={locked} onclick={() => (showNew = !showNew)}><Icon name="plus" /> New SSH key</button>
        </div>
        {#if showNew}
          <form class="flex flex-wrap gap-3 border-b border-line bg-white/[0.015] px-6 py-4" onsubmit={generate}>
            <input class="input min-w-56 flex-1" bind:value={label} placeholder="Name, e.g. laptop or github" />
            <button class="btn btn-primary" disabled={!label || busy}>{busy ? 'Generating…' : 'Generate'}</button>
          </form>
        {/if}
        <div class="list px-6">
          {#each keys as k (k.deviceId + ':' + k.id)}
            <div class="row">
              <div class="row-icon text-violet-300"><Icon name="key" /></div>
              <div class="min-w-0 flex-1">
                <div class="truncate text-[14px] font-medium text-neutral-50">{k.label}</div>
                <div class="truncate font-mono text-[12px] text-neutral-500">{k.fingerprint}</div>
              </div>
              <button class="btn btn-sm" onclick={() => run(() => Go.CopyText(k.authorized), 'Public key copied')}><Icon name="copy" /> Copy public key</button>
              <button class="btn btn-sm btn-ghost btn-icon" title="Rename" disabled={locked} onclick={() => rename(k)}><Icon name="edit" /></button>
              <button class="btn btn-sm btn-ghost-danger btn-icon" title="Delete" disabled={locked} onclick={() => del(k)}><Icon name="trash" /></button>
            </div>
          {:else}
            <p class="py-10 text-center text-[13px] text-neutral-500">{locked ? 'Unlock your espvault to see and create SSH keys.' : 'No SSH keys yet. Make one, then add its public key to your server or GitHub.'}</p>
          {/each}
        </div>
      </section>
      {#if locked && keys.length}<p class="hint">ssh can still see these keys while the espvault is locked; signing asks you to unlock it first.</p>{/if}
    {/if}
  </div>

  <aside class="space-y-6">
    <section class="card">
      <div class="card-title mb-4"><Icon name="cog" /> Options</div>
      <div class="space-y-3">
        <label class="check"><input type="checkbox" bind:checked={settings.confirmSign} onchange={save} /> Ask before every SSH sign-in</label>
        <label class="check"><input type="checkbox" bind:checked={settings.agentAutostart} onchange={save} /> Start the agent with the app</label>
      </div>
      <p class="hint mt-4">When the espvault is locked and ssh needs a key, the app asks for the passphrase and the connection continues once it is unlocked.</p>
    </section>
    <details class="card">
      <summary class="card-title cursor-pointer"><Icon name="code" /> Use in a terminal</summary>
      <p class="hint mt-4">Without changing ~/.ssh/config:</p>
      <pre class="selectable mt-1.5 rounded-md border border-line bg-base p-3 font-mono text-[12px]">$env:SSH_AUTH_SOCK = "{ag.socket}"</pre>
      <p class="hint mt-4">Sign git commits:</p>
      <pre class="selectable mt-1.5 rounded-md border border-line bg-base p-3 font-mono text-[12px]">git config --global gpg.format ssh
git config --global user.signingkey "key::&lt;public key&gt;"
git config --global commit.gpgsign true</pre>
      <p class="hint mt-4">~/.ssh/config: {ag.configInstalled ? 'IdentityAgent is set for all hosts.' : 'not changed.'}</p>
    </details>
  </aside>
</div>
