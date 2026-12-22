<script>
  import { onMount } from 'svelte'
  import { EventsOn } from '../../../wailsjs/runtime/runtime.js'
  import { Go, run, boardState, askUnlock } from '../../lib/store.svelte.js'
  import Icon from '../../lib/ui/Icon.svelte'
  import Spinner from '../../lib/ui/Spinner.svelte'

  let { done, cancel } = $props()

  let form = $state({ name: '', host: '', port: 22, user: '', folder: '', method: 'password', password: '', keyPath: '', keyPassphrase: '', useKey: '' })
  let probe = $state(null)
  let setup = $state(null)
  let startFolder = ''
  let busy = $state(false)
  let answer = $state({ password: '', keyPassphrase: '', sudoPassword: '', folder: '', method: '', keyPath: '' })
  let boardKeys = $state([])
  let phase = $derived(boardState())

  onMount(() => {
    // The page was left while a server was being set up: go on with that.
    Go.ServerSetupState().then((s) => { if (s && !setup) setup = s }).catch(() => {})
    Go.ServerBoardKeys().then((k) => (boardKeys = k ?? [])).catch(() => {})
    return EventsOn('server:setup', (s) => (setup = s))
  })

  let failed = $derived(setup?.steps?.find((s) => s.state === 'failed'))
  let need = $derived(failed?.need ?? '')
  let canProbe = $derived(!!form.host.trim() && !!form.user.trim() && form.port > 0 && form.port < 65536)

  async function pickKey(target) {
    const path = await run(() => Go.ChooseServerKey())
    if (typeof path === 'string') target.keyPath = path
  }

  async function check(e) {
    e?.preventDefault()
    if (!canProbe || busy) return
    busy = true
    probe = await run(() => Go.ProbeServer({ name: form.name, host: form.host, port: +form.port, user: form.user, folder: form.folder }))
    busy = false
    if (probe === true) probe = null
  }

  async function begin() {
    if (phase !== 'unlocked') return askUnlock('Unlock your espvault: the key for this server is made on it.')
    busy = true
    const r = { ...probe.request, method: form.method, password: form.method === 'password' ? form.password : '', keyPath: form.method === 'keyfile' ? form.keyPath : '', keyPassphrase: form.method === 'keyfile' ? form.keyPassphrase : '', useKey: form.method === 'board' ? form.useKey : '' }
    const s = await run(() => Go.StartServerSetup(r))
    form.password = ''
    form.keyPassphrase = ''
    busy = false
    if (s && s !== true) { setup = s; startFolder = r.folder }
  }

  async function retry() {
    const r = { ...$state.snapshot(answer) }
    if (need === 'folder') { r.folder = answer.folder.trim(); startFolder = r.folder }
    else r.folder = startFolder
    if (need === 'password') { r.method = answer.method || 'password'; if (r.method === 'password') r.keyPath = '' }
    await run(() => Go.RetryServerSetup(r))
    answer = { password: '', keyPassphrase: '', sudoPassword: '', folder: '', method: '', keyPath: '' }
  }

  async function close() {
    await Go.CloseServerSetup().catch(() => {})
    if (setup?.done) done(setup.serverId)
    else cancel()
  }

  const mbs = (n) => (n >= 10 ? Math.round(n) : n.toFixed(1)) + ' MB/s'
  const marks = { done: ['check', 'text-ok'], failed: ['warning', 'text-bad'], waiting: ['', 'text-faint'] }
</script>

<section class="space-y-3 rounded-lg bg-surface p-4">
  <div class="flex items-center gap-2">
    <h2 class="min-w-0 flex-1 font-semibold">Add a server</h2>
    <button type="button" class="btn btn-icon" title="Close" disabled={setup?.running} onclick={close}><Icon name="x" /></button>
  </div>

  {#if !setup}
    <p class="text-mute text-sm">A Linux computer you can reach over SSH. espcrypt signs in once, puts a key from your espvault on it, installs what it needs and tests it. After that it only signs in with that key, and the password is never stored.</p>
    <form class="space-y-3" onsubmit={check}>
      <div class="grid grid-cols-[1fr_90px] gap-2">
        <label class="field"><span>Address</span><input class="input" bind:value={form.host} placeholder="nas.local or 192.168.1.20" autocapitalize="off" spellcheck="false" disabled={!!probe} /></label>
        <label class="field"><span>Port</span><input class="input" type="number" min="1" max="65535" bind:value={form.port} disabled={!!probe} /></label>
      </div>
      <div class="grid grid-cols-2 gap-2">
        <label class="field"><span>User name</span><input class="input" bind:value={form.user} autocapitalize="off" spellcheck="false" disabled={!!probe} /></label>
        <label class="field"><span>Name in espcrypt</span><input class="input" bind:value={form.name} placeholder={form.host || 'Home server'} /></label>
      </div>
      <label class="field"><span>Storage folder on the server</span><input class="input" bind:value={form.folder} placeholder="espcrypt (in the user's home folder)" autocapitalize="off" spellcheck="false" /></label>

      <div class="field"><span>First sign-in with</span>
        <div class="seg">
          <button type="button" aria-pressed={form.method === 'password'} onclick={() => (form.method = 'password')}>Password</button>
          <button type="button" aria-pressed={form.method === 'keyfile'} onclick={() => (form.method = 'keyfile')}>A key file</button>
          {#if boardKeys.length}<button type="button" aria-pressed={form.method === 'board'} onclick={() => (form.method = 'board')}>A key on my espvault</button>{/if}
        </div>
      </div>
      {#if form.method === 'password'}
        <label class="field"><span>Password (used once, never saved)</span><input class="input" type="password" bind:value={form.password} autocomplete="off" /></label>
      {:else if form.method === 'keyfile'}
        <div class="flex items-center gap-2"><button type="button" class="btn" onclick={() => pickKey(form)}><Icon name="key" /> Choose key file…</button><span class="hint min-w-0 flex-1 truncate">{form.keyPath || 'For example ~/.ssh/id_ed25519'}</span></div>
        <label class="field"><span>Passphrase of the key file, if it has one</span><input class="input" type="password" bind:value={form.keyPassphrase} autocomplete="off" /></label>
      {:else}
        <label class="field"><span>SSH key on your espvault that this server already knows</span>
          <select class="input" bind:value={form.useKey}><option value="">Choose…</option>{#each boardKeys as k}<option value={k.line}>{k.label} · {k.type}</option>{/each}</select>
        </label>
      {/if}

      {#if probe}
        <div class="space-y-2 rounded-lg bg-raised p-3 text-sm">
          <p><b>Is this your server?</b> It shows this host key:</p>
          <p class="font-mono text-[12px] break-all select-all">{probe.fingerprint}</p>
          <p class="hint">Compare it with <span class="font-mono">ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub</span> on the server. espcrypt remembers it and refuses the server if it ever changes.</p>
          {#if probe.known}<p class="note note-warn">This server is on your espvault already as {probe.known}. Going on sets it up again; that is safe.</p>{/if}
        </div>
        <div class="grid grid-cols-2 gap-1.5">
          <button type="button" class="btn" disabled={busy} onclick={() => (probe = null)}>Back</button>
          <button type="button" class="btn btn-primary" disabled={busy || (form.method === 'keyfile' && !form.keyPath) || (form.method === 'board' && !form.useKey)} onclick={begin}>{#if busy}<Spinner class="h-3.5 w-3.5" />{/if}Trust it and set up</button>
        </div>
      {:else}
        <div class="grid grid-cols-2 gap-1.5">
          <button type="button" class="btn" onclick={close}>Cancel</button>
          <button class="btn btn-primary" disabled={!canProbe || busy}>{#if busy}<Spinner class="h-3.5 w-3.5" />{/if}Connect</button>
        </div>
      {/if}
      <p class="hint">From outside your home, reach the server through WireGuard instead of opening SSH to the internet. Virtual machines run best over a network cable. ZFS or Btrfs snapshots on the server protect against deleting the wrong thing.</p>
    </form>
  {:else}
    <ol class="space-y-1.5">
      {#each setup.steps as s (s.id)}
        <li class="flex items-start gap-2 text-sm">
          <span class="mt-0.5 grid h-4 w-4 shrink-0 place-items-center {marks[s.state]?.[1] ?? ''}">
            {#if s.state === 'running'}<Spinner class="h-3.5 w-3.5" />{:else if marks[s.state]?.[0]}<Icon name={marks[s.state][0]} class="h-4 w-4" />{:else}<span class="h-1.5 w-1.5 rounded-full bg-faint"></span>{/if}
          </span>
          <span class="min-w-0 flex-1">
            <span class="block {s.state === 'waiting' ? 'text-mute' : ''}">{s.title}</span>
            {#if s.detail && s.state !== 'failed'}<span class="hint block">{s.detail}</span>{/if}
            {#if s.error}<span class="block text-[12px] text-bad">{s.error.charAt(0).toUpperCase() + s.error.slice(1)}</span>{/if}
          </span>
        </li>
      {/each}
    </ol>

    {#if failed && !setup.running}
      <form class="space-y-2 rounded-lg bg-raised p-3" onsubmit={(e) => { e.preventDefault(); retry() }}>
        {#if need === 'password'}
          <div class="seg">
            <button type="button" aria-pressed={(answer.method || 'password') === 'password'} onclick={() => (answer.method = 'password')}>Password</button>
            <button type="button" aria-pressed={answer.method === 'keyfile'} onclick={() => (answer.method = 'keyfile')}>A key file</button>
          </div>
          {#if answer.method === 'keyfile'}
            <div class="flex items-center gap-2"><button type="button" class="btn" onclick={() => pickKey(answer)}><Icon name="key" /> Choose key file…</button><span class="hint min-w-0 flex-1 truncate">{answer.keyPath}</span></div>
            <input class="input" type="password" placeholder="Passphrase, if it has one" bind:value={answer.keyPassphrase} autocomplete="off" />
          {:else}
            <input class="input" type="password" placeholder="Password" bind:value={answer.password} autocomplete="off" />
          {/if}
        {:else if need === 'passphrase'}
          <input class="input" type="password" placeholder="Passphrase of the key file" bind:value={answer.keyPassphrase} autocomplete="off" />
        {:else if need === 'sudo'}
          <input class="input" type="password" placeholder="sudo password" bind:value={answer.sudoPassword} autocomplete="off" />
        {:else if need === 'folder'}
          <input class="input" placeholder="Another folder, e.g. espcrypt-2" bind:value={answer.folder} autocapitalize="off" spellcheck="false" />
        {:else if need === 'root'}
          <p class="hint">Install those programs on the server yourself, then try again.</p>
        {:else if need === 'fingerprint'}
          <p class="hint">Stop here unless you changed the server yourself. Then start again and approve the new key.</p>
        {/if}
        <div class="grid grid-cols-2 gap-1.5">
          <button type="button" class="btn" onclick={close}>Stop</button>
          {#if need !== 'fingerprint'}<button class="btn btn-primary" disabled={(need === 'sudo' && !answer.sudoPassword) || (need === 'passphrase' && !answer.keyPassphrase) || (need === 'password' && !(answer.method === 'keyfile' ? answer.keyPath : answer.password))}>Try again</button>{/if}
        </div>
      </form>
    {/if}

    {#if setup.done}
      <div class="space-y-2 rounded-lg bg-ok/10 p-3 text-sm">
        <p class="font-medium">The server is ready</p>
        {#if setup.speed}
          <p class="text-mute">Files: {mbs(setup.speed.upload)} up, {mbs(setup.speed.download)} down. Machine disks: {mbs(setup.speed.diskRead)} read, {mbs(setup.speed.diskWrite)} write. Delay {setup.speed.latency.toFixed(1)} ms.</p>
          {#if setup.speed.diskRead < 40}<p class="hint">That is slow for virtual machines: they will feel sluggish. A network cable or a faster link helps. Files and vaults work fine.</p>{/if}
        {/if}
        <p class="hint">Any computer with espcrypt and this espvault sees the server by itself.</p>
        <button type="button" class="btn btn-primary btn-wide" onclick={close}>Done</button>
      </div>
    {/if}
  {/if}
</section>
