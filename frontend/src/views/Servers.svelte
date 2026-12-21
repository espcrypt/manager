<script>
  import { onMount } from 'svelte'
  import { EventsOn } from '../../wailsjs/runtime/runtime.js'
  import { app, Go, run, ask, promptText, toast, fmtBytes, fmtAgo, boardState, askUnlock, go, withVaultPIN } from '../lib/store.svelte.js'
  import Icon from '../lib/ui/Icon.svelte'
  import Spinner from '../lib/ui/Spinner.svelte'
  import PageHead from '../lib/ui/PageHead.svelte'
  import Menu from '../lib/ui/Menu.svelte'
  import Wizard from './servers/Wizard.svelte'
  import Browser from './servers/Browser.svelte'
  import Activity from './servers/Activity.svelte'

  let phase = $derived(boardState())
  let servers = $state(null)
  let adding = $state(false)
  let current = $state('')
  let browsing = $state(null)
  let vaults = $state({})
  let checking = $state({})
  let removing = $state(null)
  let busy = $state('')
  let shownKey = $state(null)

  async function load() {
    const list = await Go.ListServers().catch(() => null)
    servers = list ?? []
    if (current && !servers.some((s) => s.id === current)) current = ''
    if (!current && servers.length === 1) current = servers[0].id
  }

  async function check(id) {
    checking[id] = true
    await Go.CheckServer(id).catch(() => {})
    delete checking[id]
    await load()
    if (servers.find((s) => s.id === id)?.connected) loadVaults(id)
  }

  async function loadVaults(id) {
    try { vaults[id] = await Go.ServerVaults(id) } catch (e) { vaults[id] = { error: String(e?.message ?? e).replace(/^SERVER_[A-Z_]+: /, '') } }
  }

  onMount(() => {
    load().then(() => { for (const s of servers ?? []) check(s.id) })
    const a = EventsOn('servers:changed', () => { load(); if (current) loadVaults(current) })
    const b = EventsOn('vaults:changed', () => { if (current) loadVaults(current) })
    const c = EventsOn('server:note', (text) => toast(text))
    const t = setInterval(load, 15000)
    return () => { a(); b(); c(); clearInterval(t) }
  })
  $effect(() => { if (phase === 'unlocked' && servers) for (const s of servers) if (!s.connected && !s.checked && !checking[s.id]) check(s.id) })
  $effect(() => { if (current && !vaults[current]) loadVaults(current) })

  let server = $derived(servers?.find((s) => s.id === current))

  async function rename(s) {
    const name = await promptText('Rename server', s.name)
    if (name && name !== s.name && (await run(() => Go.RenameServer(s.id, name), 'Renamed'))) load()
  }
  async function move(s) {
    const to = await promptText('New address', s.port === 22 ? s.host : `${s.host}:${s.port}`, 'Use this when the server got a new name or IP address. Its host key must stay the same.')
    if (!to) return
    const m = to.trim().match(/^\[?([^\]]+?)\]?(?::(\d+))?$/)
    if (!m) return toast('Type an address such as nas.local or 10.0.0.5:2222', 'err')
    busy = s.id
    if (await run(() => Go.MoveServer(s.id, m[1], +(m[2] || 22)), 'Address changed')) check(s.id)
    busy = ''
  }
  async function measure(s) {
    busy = s.id
    const r = await run(() => Go.MeasureServer(s.id))
    busy = ''
    if (r && r !== true) toast(`${s.name}: files ${mbs(r.upload)} up and ${mbs(r.download)} down, disks ${mbs(r.diskRead)} read, ${r.latency.toFixed(1)} ms delay`)
  }
  const mbs = (n) => (n >= 10 ? Math.round(n) : n.toFixed(1)) + ' MB/s'

  async function askRemove(s) {
    removing = { server: s, contents: null, serverKey: true, boardKey: true, data: false }
    const c = await Go.ServerContents(s.id).catch(() => null)
    if (removing?.server.id === s.id) removing.contents = c ?? { reachable: false }
  }
  async function remove() {
    const r = removing
    if (r.data && !(await ask({ title: `Delete everything on ${r.server.name}?`, danger: true, confirmText: 'Delete for good', message: 'All vaults, machines and files that espcrypt keeps in its folder on this server are deleted. This cannot be undone.' }))) return
    busy = r.server.id
    const ok = await withVaultPIN(() => Go.RemoveServer(r.server.id, { serverKey: r.serverKey, boardKey: r.boardKey, data: r.data }), `${r.server.name} removed`)
    busy = ''
    if (ok) { removing = null; current = ''; load() }
  }

  async function newVault(s) {
    const name = await promptText('New shared vault', '', 'Every file is encrypted on this computer before it goes to the server (gocryptfs format). Several computers can work in it at the same time.', { confirmText: 'Create' })
    if (!name) return
    busy = 'vault'
    const v = await withVaultPIN(() => Go.CreateServerVault(s.id, name), `${name} is ready`)
    busy = ''
    loadVaults(s.id)
    if (v && v !== true) browseVault(s, v)
  }
  async function browseVault(s, v) {
    busy = v.id
    const open = v.open ? v : await withVaultPIN(() => Go.OpenServerVault(s.id, v.id), '', `Unlock your espvault to open ${v.name}.`)
    busy = ''
    if (open && open !== true) browsing = { place: open.place, title: open.name }
  }
  async function closeVault(s, v) {
    if (await run(() => Go.CloseServerVault(s.id, v.id), `${v.name} is closed`)) loadVaults(s.id)
  }
  async function renameVault(s, v) {
    const name = await promptText('Rename vault', v.name)
    if (name && name !== v.name && (await run(() => Go.RenameServerVault(s.id, v.id, name)))) loadVaults(s.id)
  }
  async function deleteVault(s, v) {
    if (!(await ask({ title: `Delete ${v.name}?`, danger: true, confirmText: 'Delete', message: 'Every file in this vault is deleted from the server, for all computers. This cannot be undone.' }))) return
    if (await withVaultPIN(() => Go.DeleteServerVault(s.id, v.id), `${v.name} deleted`)) loadVaults(s.id)
  }
  async function showKey(s, v) {
    if (!(await ask({ title: 'Show the key of this vault?', confirmText: 'Show', message: 'With this password the official gocryptfs program opens the vault without espcrypt, for example on the server itself. Anyone who sees it can read the vault.' }))) return
    const k = await withVaultPIN(() => Go.ServerVaultKey(s.id, v.id))
    if (k && k !== true) shownKey = { id: v.id, ...k }
  }

  async function openContainer(s, c, take = false) {
    if (c.owner && !c.owner.mine && !take) {
      if (!(await ask({ title: `${c.name} is open on ${c.owner.pc}`, danger: true, confirmText: 'Take over', message: `Only one computer can use a VeraCrypt vault at a time. Take it over only if ${c.owner.pc} crashed or is off: changes it did not send back yet end up as a separate copy. Last heard from it ${fmtAgo(Math.floor(Date.now() / 1000) - c.owner.quiet)}.` }))) return
      take = true
    }
    let password = ''
    if (c.hasPassword) {
      password = await promptText(`Open ${c.name}`, '', 'This vault also has a password.', { secret: true, confirmText: 'Open' })
      if (password === null) return
    }
    busy = c.id
    await withVaultPIN(() => Go.OpenServerContainer(s.id, c.id, take, password), `${c.name} is open`, `Unlock your espvault to open ${c.name}.`).catch(() => {})
    busy = ''
    loadVaults(s.id)
  }
  async function renameContainer(s, c) {
    const name = await promptText('Rename vault', c.name)
    if (name && name !== c.name && (await run(() => Go.RenameServerContainer(s.id, c.id, name)))) loadVaults(s.id)
  }
  async function deleteContainer(s, c) {
    if (!(await ask({ title: `Delete ${c.name}?`, danger: true, confirmText: 'Delete', message: 'The vault file is deleted from the server and its keyfile from your espvault. Everything inside is gone for good.' }))) return
    const left = await withVaultPIN(() => Go.DeleteServerContainer(s.id, c.id))
    if (left !== undefined) { toast(typeof left === 'string' && left ? left : `${c.name} deleted`); loadVaults(s.id) }
  }
  async function containerHome(s, c) {
    const path = await run(() => Go.PickVaultFile(true, c.name))
    if (typeof path !== 'string') return
    const keep = await ask({ title: `Also keep ${c.name} on the server?`, confirmText: 'Keep a copy there', message: 'Choose Cancel to move it: then it is only on this computer afterwards.' })
    busy = c.id
    await withVaultPIN(() => Go.MoveVaultToComputer(s.id, c.id, path, keep), `${c.name} is on this computer now`)
    busy = ''
    loadVaults(s.id)
  }

  const used = (s) => (s.total ? `${fmtBytes(s.total - s.free)} of ${fmtBytes(s.total)} used` : '')
</script>

<PageHead title="Servers" sub="Vaults, files and machine disks on your own Linux server">
  {#if !adding && !browsing}<button type="button" class="btn btn-primary" onclick={() => (phase === 'unlocked' ? (adding = true) : askUnlock('Unlock your espvault: servers are kept on it.'))}><Icon name="plus" /> Add server</button>{/if}
</PageHead>

<div class="min-h-0 flex-1 space-y-3 overflow-y-auto px-4 pb-4">
  {#if phase !== 'unlocked'}
    <div class="note flex items-center gap-2"><span class="min-w-0 flex-1">Unlock your espvault: it holds the keys and addresses of your servers.</span>{#if phase === 'locked'}<button type="button" class="btn h-7" onclick={() => askUnlock()}>Unlock</button>{/if}</div>
  {/if}

  {#if adding}
    <Wizard done={(id) => { adding = false; load().then(() => { current = id; check(id) }) }} cancel={() => (adding = false)} />
  {:else if browsing}
    {#key browsing.place}<Browser place={browsing.place} title={browsing.title} back={() => { browsing = null; if (current) loadVaults(current) }} />{/key}
  {:else if servers === null}
    <p class="text-mute flex items-center gap-2 text-sm"><Spinner class="h-3.5 w-3.5" /> Looking…</p>
  {:else if !servers.length}
    <div class="rounded-lg bg-surface p-6 text-center">
      <p class="font-medium">No servers yet</p>
      <p class="text-mute mx-auto mt-1 max-w-md text-sm">Keep vaults and virtual machine disks on a Linux computer at home, and reach them from every computer with espcrypt and this espvault. The server only ever sees encrypted data.</p>
      <button type="button" class="btn btn-primary mt-3" disabled={phase !== 'unlocked'} onclick={() => (adding = true)}><Icon name="plus" /> Add your first server</button>
    </div>
  {:else}
    {#if servers.length > 1}
      <div class="seg">{#each servers as s (s.id)}<button type="button" aria-pressed={current === s.id} onclick={() => (current = s.id)}><span class="mr-1 inline-block h-1.5 w-1.5 rounded-full {s.connected ? 'bg-ok' : s.error ? 'bg-warn' : 'bg-faint'}"></span>{s.name}</button>{/each}</div>
    {/if}

    {#if server}
      {@const s = server}
      {@const v = vaults[s.id]}
      <section class="space-y-2 rounded-lg bg-surface p-3">
        <div class="flex items-center gap-3">
          <span class="grid h-9 w-9 shrink-0 place-items-center rounded-lg {s.connected ? 'bg-ok/15 text-ok' : 'bg-raised text-mute'}"><Icon name="server" /></span>
          <div class="min-w-0 flex-1">
            <p class="truncate font-medium">{s.name}</p>
            <p class="hint truncate">{s.user}@{s.host}{s.port !== 22 ? ':' + s.port : ''} · {checking[s.id] ? 'connecting…' : s.connected ? 'connected' : s.error ? s.error : 'not connected'}{s.connected && used(s) ? ' · ' + used(s) : ''}</p>
          </div>
          {#if !s.connected}<button type="button" class="btn" disabled={!!checking[s.id] || phase !== 'unlocked'} onclick={() => check(s.id)}>{#if checking[s.id]}<Spinner class="h-3.5 w-3.5" />{:else}<Icon name="refresh" />{/if} Connect</button>{/if}
          <button type="button" class="btn btn-primary" disabled={!s.connected} onclick={() => (browsing = { place: 'files:' + s.id, title: s.name })}><Icon name="folder" /> Files</button>
          <Menu items={[
            { icon: 'refresh', label: 'Check again', run: () => check(s.id) },
            { icon: 'bolt', label: 'Measure speed', run: () => measure(s) },
            { icon: 'vm', label: 'Machines on this server', run: () => go('machines') },
            { icon: 'edit', label: 'Rename', run: () => rename(s) },
            { icon: 'wifi', label: 'Change address', run: () => move(s) },
            { icon: 'trash', label: 'Remove server', danger: true, run: () => askRemove(s) },
          ]} />
        </div>
        {#if busy === s.id}<p class="hint flex items-center gap-2"><Spinner class="h-3 w-3" /> {app.progress?.text || 'Working…'}</p>{/if}
        <p class="hint truncate" title={s.fingerprint}>Folder {s.folder} · signs in with a key on {s.board || 'your espvault'} · host key {s.fingerprint}</p>

        {#if removing?.server.id === s.id}
          <div class="space-y-2 rounded-lg bg-raised p-3 text-sm">
            <p><b>Remove {s.name} from espcrypt?</b></p>
            {#if !removing.contents}<p class="hint flex items-center gap-2"><Spinner class="h-3 w-3" /> Looking at what is on it…</p>
            {:else if removing.contents.reachable}<p class="text-mute">On the server: {removing.contents.vaults} shared vault{removing.contents.vaults === 1 ? '' : 's'}, {removing.contents.containers} VeraCrypt vault{removing.contents.containers === 1 ? '' : 's'}, {removing.contents.machines} machine{removing.contents.machines === 1 ? '' : 's'}.{removing.contents.busy ? ' Something is in use on another computer right now.' : ''}</p>
            {:else}<p class="note note-warn">The server cannot be reached, so nothing can be taken off it now.</p>{/if}
            <label class="check"><input type="checkbox" bind:checked={removing.serverKey} disabled={!removing.contents?.reachable} /> Take the espvault key off the server (from authorized_keys)</label>
            <label class="check"><input type="checkbox" bind:checked={removing.boardKey} /> Delete the SSH key from my espvault</label>
            <label class="check"><input type="checkbox" bind:checked={removing.data} disabled={!removing.contents?.reachable} /> Also delete all espcrypt data on the server</label>
            {#if !removing.data}<p class="hint">The encrypted data stays on the server. Without this espvault nobody can read it.</p>{/if}
            <div class="grid grid-cols-2 gap-1.5"><button type="button" class="btn" onclick={() => (removing = null)}>Cancel</button><button type="button" class="btn btn-danger" disabled={busy === s.id || !removing.contents} onclick={remove}>{#if busy === s.id}<Spinner class="h-3.5 w-3.5" />{/if}Remove</button></div>
          </div>
        {/if}
      </section>

      {#if s.connected}
        <section class="space-y-2 rounded-lg bg-surface p-3">
          <div class="flex items-center gap-2">
            <h3 class="min-w-0 flex-1 font-medium">Shared vaults</h3>
            <button type="button" class="btn h-7" disabled={busy === 'vault' || phase !== 'unlocked'} onclick={() => newVault(s)}>{#if busy === 'vault'}<Spinner class="h-3.5 w-3.5" />{:else}<Icon name="plus" />{/if} New</button>
          </div>
          <p class="hint">Opened right here in espcrypt. Several computers can use one at the same time; when two save the same file, both versions are kept.</p>
          {#if !v}<p class="hint flex items-center gap-2"><Spinner class="h-3 w-3" /> Reading…</p>
          {:else if v.error}<p class="note note-warn">{v.error}</p>
          {:else if !v.folders?.length}<p class="hint">None yet.</p>
          {:else}
            {#each v.folders as f (f.id)}
              <div class="flex items-center gap-2 rounded-sm px-1 py-1 hover:bg-raised">
                <Icon name={f.open ? 'unlock' : 'lock'} class="h-3.5 w-3.5 {f.open ? 'text-ok' : 'text-mute'}" />
                <button type="button" class="min-w-0 flex-1 text-left text-sm" onclick={() => browseVault(s, f)}><span class="block truncate">{f.name}</span>{#if f.error}<span class="block text-[12px] text-warn">{f.error}</span>{/if}</button>
                <button type="button" class="btn h-7" disabled={busy === f.id || phase !== 'unlocked'} onclick={() => browseVault(s, f)}>{#if busy === f.id}<Spinner class="h-3.5 w-3.5" />{/if}Open</button>
                <Menu items={[
                  ...(f.open ? [{ icon: 'lock', label: 'Close', run: () => closeVault(s, f) }] : []),
                  { icon: 'edit', label: 'Rename', run: () => renameVault(s, f) },
                  { icon: 'key', label: 'Show key for gocryptfs', run: () => showKey(s, f) },
                  { icon: 'trash', label: 'Delete', danger: true, run: () => deleteVault(s, f) },
                ]} />
              </div>
              {#if shownKey?.id === f.id}
                <div class="space-y-1 rounded-lg bg-raised p-2.5 text-[12px]">
                  <p>Folder on the server: <span class="font-mono select-all">{shownKey.folder}</span></p>
                  <p>Password: <span class="font-mono break-all select-all">{shownKey.password}</span></p>
                  <p class="hint">Open it with: <span class="font-mono select-all">gocryptfs "{shownKey.folder}" /mnt/vault</span></p>
                  <button type="button" class="btn h-7" onclick={() => (shownKey = null)}>Hide</button>
                </div>
              {/if}
            {/each}
          {/if}
        </section>

        <section class="space-y-2 rounded-lg bg-surface p-3">
          <div class="flex items-center gap-2">
            <h3 class="min-w-0 flex-1 font-medium">VeraCrypt vaults</h3>
            <button type="button" class="btn h-7" disabled={phase !== 'unlocked'} onclick={() => (app.sheet = { type: 'vault', server: s.id })}><Icon name="plus" /> New</button>
          </div>
          <p class="hint">A .hc32 vault opens as a drive on one computer at a time. Move one here from the Vaults page with “Move to server”.</p>
          {#if v && !v.error}
            {#if !v.containers?.length}<p class="hint">None yet.</p>{/if}
            {#each v.containers ?? [] as c (c.id)}
              {@const elsewhere = c.owner && !c.owner.mine && !c.mounted}
              <div class="flex items-center gap-2 rounded-sm px-1 py-1 hover:bg-raised">
                <Icon name={c.mounted ? 'unlock' : 'disk'} class="h-3.5 w-3.5 {c.mounted ? 'text-ok' : 'text-mute'}" />
                <span class="min-w-0 flex-1 text-sm"><span class="block truncate">{c.name}</span><span class="hint block truncate">{fmtBytes(c.size)}{c.mounted ? ' · open here' : elsewhere ? ` · open on ${c.owner.pc}` : ''}{c.error ? ' · ' + c.error : ''}</span></span>
                {#if c.mounted}
                  <button type="button" class="btn h-7" onclick={() => run(() => Go.OpenPath(c.mountPoint))}>Show</button>
                  <button type="button" class="btn h-7" onclick={() => go('vaults')}>Lock in Vaults</button>
                {:else}
                  <button type="button" class="btn h-7 {elsewhere ? '' : 'btn-primary'}" disabled={busy === c.id || phase !== 'unlocked'} title={elsewhere ? `Running on ${c.owner.pc}` : ''} onclick={() => openContainer(s, c)}>{#if busy === c.id}<Spinner class="h-3.5 w-3.5" />{/if}{elsewhere ? 'Take over' : 'Open'}</button>
                  <Menu items={[
                    { icon: 'edit', label: 'Rename', run: () => renameContainer(s, c) },
                    { icon: 'download', label: 'Move to this computer', run: () => containerHome(s, c) },
                    { icon: 'trash', label: 'Delete', danger: true, run: () => deleteContainer(s, c) },
                  ]} />
                {/if}
              </div>
            {/each}
          {/if}
        </section>
      {/if}
    {:else}
      <p class="hint">Choose a server.</p>
    {/if}
  {/if}

  <Activity />
</div>
