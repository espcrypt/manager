<script>
  import Empty from '../lib/ui/Empty.svelte'
  import { onMount, untrack } from 'svelte'
  import { EventsOn } from '../../wailsjs/runtime/runtime.js'
  import { app, Go, run, ask, promptText, toast, fmtBytes, boardState, askUnlock, go, withVaultPIN } from '../lib/store.svelte.js'
  import { lockVault, openServerVault, openElsewhere, serverVaultBusy, serverVaultMenu } from '../lib/vaults.js'
  import { remote, loadServer, loadServerVaults, listServers, plainError, serverAddress, serverAddresses, within } from '../lib/serverVaults.svelte.js'
  import { machines } from '../lib/machines.svelte.js'
  import Icon from '../lib/ui/Icon.svelte'
  import Live from '../lib/ui/Live.svelte'
  import Spinner from '../lib/ui/Spinner.svelte'
  import PageHead from '../lib/ui/PageHead.svelte'
  import Menu from '../lib/ui/Menu.svelte'
  import Busy from '../lib/ui/Busy.svelte'
  import Locked from '../lib/ui/Locked.svelte'
  import Wizard from './servers/Wizard.svelte'
  import Browser from './servers/Browser.svelte'
  import Activity from './servers/Activity.svelte'
  import { tr } from '../lib/i18n.js'

  let phase = $derived(boardState())
  let servers = $derived(machines.servers)
  let adding = $state(false)
  let current = $state('')
  let browsing = $state(null)
  let failed = $state('')
  let checking = $state({})
  let removing = $state(null)
  let busy = $state('')
  let shownKey = $state(null)
  let unreachable = $state({})
  let board = $derived(phase === 'unlocked' ? app.status.serial : '')
  let shownFor = ''

  async function load() {
    const mine = shownFor
    try {
      const list = await listServers()
      if (mine !== shownFor) return
      machines.servers = list
      failed = ''
    } catch (e) {
      if (mine !== shownFor) return
      machines.servers ??= []
      failed = tr(plainError(e))
    }
    if (current && !servers.some((s) => s.id === current)) current = ''
    if (!current && servers.length === 1) current = servers[0].id
  }

  // What the one line under the name leaves out, for the mouse.
  function about(s, failure) {
    const [inside, outside] = serverAddresses(s)
    return [
      failure,
      `${s.user}@${serverAddress(s)}`,
      outside && `Internal ${inside} · External ${outside}`,
      `Folder ${s.folder}\nSigns in with a key on ${s.board || 'your espvault'}\nHost key ${s.fingerprint}`,
    ].filter(Boolean).join('\n')
  }

  async function check(id) {
    const mine = shownFor
    checking[id] = true
    try { await within(Go.CheckServer(id), 30000, 'The server takes too long to answer'); delete unreachable[id] }
    catch (e) { if (mine === shownFor) unreachable[id] = plainError(e) }
    if (mine !== shownFor) return
    delete checking[id]
    await load()
    if (servers?.find((s) => s.id === id)?.connected) loadServer(id)
  }

  onMount(() => {
    Go.ServerSetupState().then((s) => { if (s) adding = true }).catch(() => {})
    load().then(() => { for (const s of servers ?? []) check(s.id) })
    const a = EventsOn('servers:changed', load)
    const t = setInterval(load, 15000)
    return () => { a(); clearInterval(t) }
  })
  $effect(() => {
    const now = board
    if (!now) return
    untrack(() => {
      if (now !== shownFor) {
        if (shownFor) {
          if (adding) Go.CloseServerSetup().catch(() => {})
          adding = false
          machines.servers = null
        }
        shownFor = now
        browsing = removing = shownKey = null
        current = failed = busy = ''
        checking = {}
        unreachable = {}
      } else if (failed && !servers?.length) machines.servers = null
      load()
    })
  })
  $effect(() => { if (phase === 'unlocked' && servers) for (const s of servers) if (!s.connected && !s.checked && !checking[s.id] && !unreachable[s.id]) check(s.id) })
  // Another page asked for a server, or for a shared vault on it.
  $effect(() => {
    const want = app.serverRequest
    if (!want || !servers) return
    app.serverRequest = null
    if (servers.some((s) => s.id === want.server)) current = want.server
    if (want.folder) browseVault({ id: want.server }, want.folder)
  })

  let server = $derived(servers?.find((s) => s.id === current))

  async function rename(s) {
    const name = await promptText('Rename server', s.name)
    if (name && name !== s.name && (await run(() => Go.RenameServer(s.id, name), 'Renamed'))) load()
  }
  const move = (s) => { app.sheet = { type: 'server-address', server: s, done: () => check(s.id) } }
  async function measure(s) {
    busy = s.id
    const r = await run(() => Go.MeasureServer(s.id))
    busy = ''
    if (r && r !== true) toast(`${s.name}: files ${mbs(r.upload)} up and ${mbs(r.download)} down, disks ${mbs(r.diskRead)} read, ${r.latency.toFixed(1)} ms delay`)
  }
  const mbs = (n) => (n >= 10 ? Math.round(n) : n.toFixed(1)) + ' MB/s'

  async function askRemove(s) {
    // Delete the data by default, so re-adding this server later starts clean.
    // When the server cannot be reached, nothing can be deleted and the box is off.
    removing = { server: s, contents: null, serverKey: true, boardKey: true, data: true }
    const c = await Go.ServerContents(s.id).catch(() => null)
    if (removing?.server.id === s.id) {
      removing.contents = c ?? { reachable: false }
      removing.data = !!removing.contents.reachable
    }
  }
  async function remove() {
    const r = removing
    if (r.data && !(await ask({ title: `Delete everything on ${r.server.name}?`, danger: true, confirmText: 'Delete for good', message: 'All vaults, machines and files that espcrypt keeps in its folder on this server are deleted. This cannot be undone.' }))) return
    busy = r.server.id
    const ok = await withVaultPIN(() => Go.RemoveServer(r.server.id, { serverKey: r.serverKey, boardKey: r.boardKey, data: r.data }), `${r.server.name} removed`)
    busy = ''
    if (ok) { removing = null; current = ''; load() }
  }

  async function browseVault(s, v) {
    busy = v.id
    const open = v.open ? v : await withVaultPIN(() => Go.OpenServerVault(s.id, v.id), '', `Unlock your espvault to open ${v.name}.`)
    busy = ''
    if (open && open !== true) browsing = { place: open.place, title: open.name }
  }
  async function closeVault(s, v) {
    if (await run(() => Go.CloseServerVault(s.id, v.id), `${v.name} is closed`)) loadServer(s.id)
  }
  async function renameVault(s, v) {
    const name = await promptText('Rename vault', v.name)
    if (name && name !== v.name && (await run(() => Go.RenameServerVault(s.id, v.id, name)))) loadServer(s.id)
  }
  async function deleteVault(s, v) {
    if (!(await ask({ title: `Delete ${v.name}?`, danger: true, confirmText: 'Delete', message: 'Every file in this vault is deleted from the server, for all computers. This cannot be undone.' }))) return
    if (await withVaultPIN(() => Go.DeleteServerVault(s.id, v.id), `${v.name} deleted`)) loadServer(s.id)
  }
  async function showKey(s, v) {
    if (!(await ask({ title: 'Show the key of this vault?', confirmText: 'Show', message: 'With this password the official gocryptfs program opens the vault without espcrypt, for example on the server itself. Anyone who sees it can read the vault.' }))) return
    const k = await withVaultPIN(() => Go.ServerVaultKey(s.id, v.id))
    if (k && k !== true) shownKey = { id: v.id, ...k }
  }

</script>

<PageHead title="Servers" sub="Vaults and machine disks on your own Linux server">
  {#if !adding && !browsing && (phase === 'unlocked' || servers?.length)}<button type="button" class="btn btn-primary" onclick={() => (phase === 'unlocked' ? (adding = true) : askUnlock('Unlock your espvault: servers are kept on it.'))}><Icon name="plus" /> Add server</button>{/if}
</PageHead>

<div class="page min-h-0 flex-1 space-y-4 overflow-y-auto px-6 pb-8">
  {#if phase !== 'unlocked' && !adding}
    <Locked small={!!servers?.length || !!browsing} text={servers?.length || browsing ? 'Unlock it to use your servers.' : 'It holds the keys and addresses of your servers.'} />
  {/if}

  {#if adding}
    <Wizard done={(id) => { adding = false; load().then(() => { current = id; check(id) }) }} cancel={() => (adding = false)} />
  {:else if browsing}
    {#key browsing.place}<Browser place={browsing.place} title={browsing.title} back={() => { browsing = null; if (current) loadServer(current) }} />{/key}
  {:else if !servers?.length && phase !== 'unlocked'}
  {:else if servers === null}
    <Busy text="Reading your servers…" rows={2} />
  {:else if !servers.length && failed}
    <div class="note note-warn !mx-0 flex items-center gap-2"><span class="min-w-0 flex-1">Could not read your servers: {failed}</span><button type="button" class="btn h-7" onclick={load}>Retry</button></div>
  {:else if !servers.length}
    <Empty icon="server" title="No servers yet" text="Keep vaults and virtual machine disks on a Linux computer at home, and reach them from every computer with espcrypt and this espvault. The server only ever sees encrypted data.">
      <button type="button" class="btn btn-primary" disabled={phase !== 'unlocked'} onclick={() => (adding = true)}><Icon name="plus" /> Add your first server</button>
    </Empty>
  {:else}
    {#if servers.length > 1}
      <div class="seg">{#each servers as s (s.id)}<button type="button" aria-pressed={current === s.id} onclick={() => (current = s.id)}><span class="mr-1 inline-block h-1.5 w-1.5 rounded-full {s.connected ? 'bg-ok' : s.error ? 'bg-warn' : 'bg-faint'}"></span>{s.name}</button>{/each}</div>
    {/if}

    {#if server}
      {@const s = server}
      {@const v = remote.servers.find((x) => x.id === s.id)}
      {@const failure = s.connected || checking[s.id] ? '' : tr(s.error || unreachable[s.id] || '')}
      <section class="space-y-3 card p-4">
        <div class="flex items-center gap-3">
          <span class="grid h-11 w-11 shrink-0 place-items-center rounded-lg {s.connected ? 'bg-accent/15 text-accent' : 'bg-raised text-mute'}"><Icon name="server" class="h-5 w-5" /></span>
          <div class="min-w-0 flex-1" title={about(s, failure)}>
            <p class="truncate text-[15px] font-semibold text-ink">{s.name}</p>
            <p class="flex items-center gap-1.5 text-[12.5px]">
              {#if checking[s.id] && s.connected}<Spinner class="h-3 w-3" />{:else}<span class="h-1.5 w-1.5 shrink-0 rounded-full {s.connected ? 'bg-ok' : failure ? 'bg-warn' : 'bg-faint'}"></span>{/if}
              {#if failure}<span class="min-w-0 truncate text-text first-letter:uppercase">{failure}</span>
              {:else}<span class="shrink-0 text-text">{checking[s.id] ? 'Connecting…' : s.connected ? 'Connected' : 'Not connected'}</span><span class="min-w-0 truncate text-mute">{serverAddress(s)}</span>{/if}
            </p>
          </div>
          <span class="flex shrink-0 items-center gap-2">
          {#if !s.connected}<button type="button" class="btn" disabled={!!checking[s.id] || phase !== 'unlocked'} onclick={() => check(s.id)}>{#if checking[s.id]}<Spinner class="h-3.5 w-3.5" />{:else}<Icon name="refresh" />{/if} Connect</button>{/if}
          <Menu items={[
            { icon: 'refresh', label: 'Check again', run: () => check(s.id) },
            { icon: 'bolt', label: 'Measure speed', run: () => measure(s) },
            { icon: 'vm', label: 'Machines on this server', run: () => go('machines') },
            { icon: 'edit', label: 'Rename', run: () => rename(s) },
            { icon: 'wifi', label: 'Change addresses', run: () => move(s) },
            { icon: 'trash', label: 'Remove server', danger: true, run: () => askRemove(s) },
          ]} />
          </span>
        </div>
        {#if s.total > 0}
          {@const part = Math.min(100, Math.max(0, ((s.total - s.free) / s.total) * 100))}
          <div>
            <div class="flex items-baseline gap-2 pb-1.5 text-[12.5px] tabular-nums">
              <span class="min-w-0 flex-1 truncate text-mute"><b class="font-semibold text-ink">{fmtBytes(s.total - s.free)}</b> of {fmtBytes(s.total)} used</span>
              <span class="font-semibold text-accent">{part > 0 && part < 1 ? '<1' : Math.round(part)}%</span>
            </div>
            <div class="meter !h-2.5" role="meter" aria-label="Storage used on {s.name}" aria-valuemin="0" aria-valuemax="100" aria-valuenow={Math.round(part)}><div style="width:{part}%"></div></div>
          </div>
        {/if}

        {#if removing?.server.id === s.id}
          <div class="space-y-2 well p-3 text-sm">
            <p><b>Remove {s.name} from espcrypt?</b></p>
            {#if !removing.contents}<p class="hint flex items-center gap-2"><Spinner class="h-3 w-3" /> Looking at what is on it…</p>
            {:else if removing.contents.reachable}<p class="text-mute">On the server: {removing.contents.vaults + removing.contents.containers} vault{removing.contents.vaults + removing.contents.containers === 1 ? '' : 's'}, {removing.contents.machines} machine{removing.contents.machines === 1 ? '' : 's'}.{removing.contents.busy ? ' Something is in use on another computer right now.' : ''}</p>
            {:else}<p class="note note-warn">The server cannot be reached, so nothing can be taken off it now.</p>{/if}
            <label class="check"><input type="checkbox" bind:checked={removing.serverKey} disabled={!removing.contents?.reachable} /> Take the espvault key off the server (from authorized_keys)</label>
            <label class="check"><input type="checkbox" bind:checked={removing.boardKey} /> Delete the SSH key from my espvault</label>
            <label class="check"><input type="checkbox" bind:checked={removing.data} disabled={!removing.contents?.reachable} /> Also delete the vaults and machines on the server; backups of your espvault stay</label>
            {#if !removing.data}<p class="hint">The encrypted data stays on the server. Without this espvault nobody can read it.</p>{/if}
            <div class="grid grid-cols-2 gap-2"><button type="button" class="btn" onclick={() => (removing = null)}>Cancel</button><button type="button" class="btn btn-danger" disabled={busy === s.id || !removing.contents} onclick={remove}>{#if busy === s.id}<Spinner class="h-3.5 w-3.5" />{/if}Remove</button></div>
          </div>
        {/if}
      </section>

      {#if s.connected}
        <section class="space-y-3 card p-4">
          <div class="flex items-center gap-2">
            <h3 class="label min-w-0 flex-1">Vaults</h3>
            <button type="button" class="btn" disabled={phase !== 'unlocked'} onclick={() => (app.sheet = { type: 'vault', server: s.id })}><Icon name="plus" /> New</button>
          </div>
          <p class="hint">Vaults stay on the server and open live here: only what you use is read, and every change is saved there right away. Everything is encrypted on this computer first.</p>
          {#if !v || (!v.items && v.loading)}<p class="hint flex items-center gap-2"><Spinner class="h-3 w-3" /> Reading…</p>
          {:else if v.error && !v.items}<div class="note note-warn !mx-0 flex items-center gap-2"><span class="min-w-0 flex-1">{tr(v.error)}</span><button type="button" class="btn h-7" onclick={loadServerVaults}>Retry</button></div>
          {:else if !v.folders?.length && !v.items?.length}<p class="hint">None yet.</p>
          {:else}
            <div class="divide-y divide-line border-t border-line">
            {#each v.items ?? [] as c (c.id)}
              {@const elsewhere = openElsewhere(c)}
              {@const working = serverVaultBusy(s, c)}
              <div>
              <div class="flex items-center gap-3 py-2.5">
                <span class="mark {c.mounted ? '' : 'mark-dim'}"><Icon name={c.mounted ? 'unlock' : 'disk'} class="h-4 w-4" /></span>
                <span class="min-w-0 flex-1 text-sm"><span class="title block">{c.name}</span><span class="hint block truncate">{fmtBytes(c.size)}{c.mounted ? ' · open, live on the server' : elsewhere ? ` · open on ${c.owner.pc || 'another computer'}` : ''}{c.error ? ' · ' + tr(c.error) : ''}</span></span>
                <span class="flex shrink-0 items-center gap-2">
                {#if c.mounted}
                  <button type="button" class="btn min-w-[84px]" disabled={working} onclick={() => lockVault({ id: c.vaultId, name: c.name, mounted: true })}>{#if working}<Spinner class="h-3.5 w-3.5" />{/if}Lock</button>
                {:else}
                  <button type="button" class="btn min-w-[84px] {elsewhere ? '' : 'btn-primary'}" disabled={working || phase !== 'unlocked'} title={elsewhere ? `Open on ${c.owner.pc || 'another computer'}` : ''} onclick={() => openServerVault(s, c)}>{#if working}<Spinner class="h-3.5 w-3.5" />{/if}{elsewhere ? 'Take over' : 'Unlock'}</button>
                {/if}
                {#if !working && phase === 'unlocked'}<Menu items={serverVaultMenu(s, c)} />{:else}<span class="w-8 shrink-0"></span>{/if}
                </span>
              </div>
              {#if c.mounted && !working}<Live kind="vault" server={s.id} id={c.id} class="-mt-1.5 pb-2.5 pl-11 box-content" />{/if}
              </div>
            {/each}
            {#each v.folders ?? [] as f (f.id)}
              <div class="flex items-center gap-3 py-2.5">
                <span class="mark {f.open ? '' : 'mark-dim'}"><Icon name={f.open ? 'unlock' : 'folder'} class="h-4 w-4" /></span>
                <button type="button" class="min-w-0 flex-1 text-left text-sm" onclick={() => browseVault(s, f)}><span class="title block">{f.name}</span>{#if f.error}<span class="block text-[12px] text-warn">{tr(f.error)}</span>{/if}</button>
                <span class="flex shrink-0 items-center gap-2">
                <button type="button" class="btn min-w-[84px] btn-primary" disabled={busy === f.id || phase !== 'unlocked'} onclick={() => browseVault(s, f)}>{#if busy === f.id}<Spinner class="h-3.5 w-3.5" />{/if}Open</button>
                <Menu items={[
                  ...(f.open ? [{ icon: 'lock', label: 'Close', run: () => closeVault(s, f) }] : []),
                  { icon: 'edit', label: 'Rename', run: () => renameVault(s, f) },
                  { icon: 'key', label: 'Show key for gocryptfs', run: () => showKey(s, f) },
                  { icon: 'trash', label: 'Delete', danger: true, run: () => deleteVault(s, f) },
                ]} />
                </span>
              </div>
              {#if shownKey?.id === f.id}
                <div class="space-y-1 well p-2.5 text-[12px]">
                  <p>Folder on the server: <span class="font-mono select-all">{shownKey.folder}</span></p>
                  <p>Password: <span class="font-mono break-all select-all">{shownKey.password}</span></p>
                  <p class="hint">Open it with: <span class="font-mono select-all">gocryptfs "{shownKey.folder}" /mnt/vault</span></p>
                  <button type="button" class="btn" onclick={() => (shownKey = null)}>Hide</button>
                </div>
              {/if}
            {/each}
            </div>
          {/if}
        </section>
      {/if}
    {:else}
      <p class="hint">Choose a server.</p>
    {/if}
  {/if}

  <Activity />
</div>
