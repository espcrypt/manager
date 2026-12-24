<script>
  import { onMount } from 'svelte'
  import { EventsOn } from '../../../wailsjs/runtime/runtime.js'
  import { app, Go, run, ask, choose, refreshStatus, transportLabel, isUnlocking, boardState, go } from '../../lib/store.svelte.js'
  import { serverTitle } from '../../lib/serverVaults.svelte.js'
  import Screen from '../../lib/ui/Screen.svelte'
  import Spinner from '../../lib/ui/Spinner.svelte'
  import Busy from '../../lib/ui/Busy.svelte'
  import Row from '../../lib/ui/Row.svelte'
  import { remember, remembered } from '../../lib/resource.svelte.js'
  import { tr } from '../../lib/i18n.js'
  let { back } = $props()
  import Sheet from '../../lib/ui/Sheet.svelte'
  import Toggle from '../../lib/ui/Toggle.svelte'
  import Password from '../../lib/ui/Password.svelte'

  let ms = $state(remembered('mirror') ?? { configured: false })
  let loaded = $state(!!remembered('mirror'))
  let busy = $state('')
  let step = $state(0)
  let mainId = $derived(app.devices.find((d) => d.active)?.id ?? '')
  let backupId = $state('')
  let backupTargetId = $state('')
  let others = $derived(app.devices.filter((d) => d.id !== mainId))
  // Connected, but not one of the two that are kept in sync.
  let outside = $derived(app.devices.filter((d) => !d.mirrorRole))
  let backupDev = $derived(app.devices.find((d) => d.id === backupId))
  let backupTarget = $derived(app.devices.find((d) => d.id === backupTargetId))
  let mainDev = $derived(app.devices.find((d) => d.id === mainId))
  const short = (d) => (d ? `${d.chip} · ${d.serial ? d.serial.slice(-6) : d.port}` : '')

  let auto = $state(null)
  async function loadAuto() { auto = await Go.GetAutoBackup().catch(() => null) }
  // The servers are on the espvault, so they are only known while it is unlocked.
  let servers = $state(null)
  let phase = $derived(boardState())
  $effect(() => {
    if (phase !== 'unlocked') { servers = null; return }
    Go.ListServers().then((l) => (servers = l ?? [])).catch(() => {})
  })
  let there = $derived(auto?.server ? serverTitle(servers?.find((s) => s.id === auto.server) ?? { name: auto.serverName }) : '')
  let sending = $state(false)
  async function setServer(id) {
    sending = !!id
    const name = serverTitle(servers?.find((s) => s.id === id) ?? { name: '' })
    if (!(await run(() => Go.SetBackupServer(id), id ? `Backups go to ${name} too` : 'Backups stay on this computer'))) sending = false
    await loadAuto()
  }
  async function saveAuto(patch) {
    const next = { ...auto, ...patch }
    if (await run(() => Go.SetAutoBackup(next.enabled, next.folder, Number(next.keep)), patch.enabled === undefined ? 'Saved' : next.enabled ? 'Daily backup is on' : 'Daily backup is off')) await loadAuto()
  }
  async function pickFolder() {
    const f = await run(() => Go.ChooseBackupFolder())
    if (typeof f === 'string') await saveAuto({ folder: f })
  }
  async function backupNow() {
    busy = 'now'
    await run(() => Go.BackupNow(), auto.server ? `Backup saved, also on ${there}` : 'Backup saved')
    busy = ''
    await loadAuto()
  }

  async function load() {
    ms = remember('mirror', (await Go.GetMirrorStatus().catch(() => null)) ?? { configured: false })
    loaded = true
  }
  onMount(() => {
    load()
    loadAuto()
    const offs = [EventsOn('mirror:changed', load), EventsOn('devices:changed', load), EventsOn('backup:done', () => { sending = false; loadAuto() })]
    const t = setInterval(load, 3000)
    return () => { offs.forEach((o) => o()); clearInterval(t) }
  })
  $effect(() => {
    if (backupId && !others.some((d) => d.id === backupId)) backupId = ''
    if (!backupId) backupId = (others.length === 1 ? others[0] : null)?.id ?? ''
    if (backupTargetId && !app.devices.some((d) => d.id === backupTargetId)) backupTargetId = ''
    if (!backupTargetId) backupTargetId = mainDev?.id ?? app.devices[0]?.id ?? ''
  })

  async function withBusy(name, fn, ok) {
    busy = name
    const r = await run(fn, ok)
    busy = ''
    await load()
    await refreshStatus()
    return r
  }

  async function start() {
    if (!(await ask({ title: `Make ${short(backupDev)} a mirror?`, danger: true, confirmText: 'Overwrite backup and start', board: 'confirm',
      message: `Everything on ${short(backupDev)} is replaced with the data of ${short(mainDev)}: keyfiles, SSH keys, passkeys and codes. The backup then opens with the main espvault's passphrase. From then on, changes on either espvault are copied to the other one automatically whenever both are connected.` }))) return
    const ok = await withBusy('start', () => Go.StartMirror(mainId, backupId), 'Mirror set up: the backup now holds the same data')
    if (ok) step = 0
  }

  async function stop() {
    if (!(await ask({ title: 'Stop mirroring?', confirmText: 'Stop mirroring', message: 'Both espvaults keep their data, but changes are no longer copied between them.' }))) return
    await withBusy('stop', () => Go.StopMirror(), 'Mirror mode stopped')
  }

  async function resolve(keep) {
    const keepDev = keep === 'main' ? ms.main : ms.backup
    const loseDev = keep === 'main' ? ms.backup : ms.main
    if (!(await ask({ title: `Keep ${keepDev.label}?`, danger: true, board: 'confirm', confirmText: keep === 'main' ? 'Keep main' : 'Keep backup',
      message: `The changes made on ${loseDev.label} since the last sync are overwritten with the data of ${keepDev.label}.` }))) return
    await withBusy('resolve', () => Go.ResolveMirrorConflict(keep), 'Conflict resolved')
  }

  async function backupFile() {
    const r = await withBusy('file', () => Go.BackupToFile(backupTargetId))
    if (r && r !== true) run(() => Promise.resolve(), `Encrypted backup saved: ${r.split(/[\\/]/).pop()}`)
  }

  // Restore in steps: the file, its passphrase (the backup is opened here in
  // the app), then what goes on the espvault. A board with less room or memory
  // (an ESP32-C3) only takes what fits; the list does not let you pick more.
  let rs = $state(null)
  const kb = (n) => `${(n / 1024).toFixed(1)} KB`
  const kindLabel = { keyfile: 'Keyfile', ssh: 'SSH key', slot: 'Slot (old)', key: 'Static key', server: 'Server', other: 'Entry' }

  async function restoreFile() {
    const target = backupTarget
    if (!target) return
    let from = 'file'
    if (servers?.length) {
      from = await choose('Restore a backup', [['file', 'From a file on this computer'], ...servers.map((s) => [s.id, `From ${serverTitle(s)}`])], '', 'Next')
      if (!from) return
    }
    let outline
    try {
      if (from === 'file') outline = await Go.OpenBackup()
      else {
        busy = 'restore'
        const list = (await Go.ServerBackups(from).finally(() => { busy = '' })) ?? []
        if (!list.length) throw 'There are no backups on this server yet'
        const path = await choose('Which backup?', list.map((b) => [b.path, `${b.name.replace(/^espcrypt-backup-|\.espcrypt$/g, '')} · ${kb(b.size)}`]), 'The newest is at the top. Each name has the chip, the date and the end of the ID of the espvault.', 'Next')
        if (!path) return
        outline = await Go.OpenServerBackup(from, path)
      }
    } catch (e) {
      if (String(e?.message ?? e) !== 'cancelled') run(() => Promise.reject(e))
      return
    }
    const budget = await Go.GetRestoreBudget(target.id).catch(() => null)
    rs = { step: 'pass', target, outline, budget, pass: '', err: '', busy: false, entries: [], sel: [], passkeys: outline.passkeys, slots: outline.slots > 0, confirm: '', tpass: '', tpass2: '' }
    // The backup of an espvault without a passphrase opens by itself.
    rs.busy = true
    const entries = await Go.DecryptBackup('').catch(() => null)
    if (!rs) return
    rs.busy = false
    if (entries) opened(entries)
  }

  function closeRestore() {
    Go.CloseBackup()
    rs = null
  }

  function opened(entries) {
    rs.entries = entries ?? []
    // Everything that fits, in order.
    const sel = []
    for (const en of rs.entries) if (fits(sel, en)) sel.push(en.index)
    rs.sel = sel
    rs.step = 'pick'
    rs.pass = '' // the app holds the opened backup; the passphrase is not needed again
  }

  async function decryptBackup(e) {
    e?.preventDefault()
    if (!rs.pass || rs.busy) return
    rs.busy = true
    rs.err = ''
    try {
      opened(await Go.DecryptBackup(rs.pass))
    } catch (err) {
      rs.err = tr(String(err?.message ?? err).replace(/^Error: /, ''))
    }
    rs.busy = false
  }

  // Container bytes of a selection: header, tag, brackets and the entries.
  function sizeOf(sel) {
    if (rs.entries.length && sel.length === rs.entries.length) return rs.outline.bytes
    return 32 + 16 + 1 + sel.reduce((n, i) => n + rs.entries[i].bytes, 0)
  }
  function fits(sel, en) {
    if (!rs.budget) return true
    return sel.length < rs.budget.maxEntries && sizeOf([...sel, en.index]) <= rs.budget.bytes
  }
  function toggle(en) {
    if (rs.sel.includes(en.index)) rs.sel = rs.sel.filter((i) => i !== en.index)
    else if (fits(rs.sel, en)) rs.sel = [...rs.sel, en.index].sort((a, b) => a - b)
  }
  let used = $derived(rs?.step === 'pick' ? sizeOf(rs.sel) : 0)
  let tooBig = $derived(rs?.budget && rs.outline.bytes > rs.budget.bytes)

  // The espvault keeps its own passphrase; one without a passphrase gets a new one.
  let tpassOk = $derived(rs?.budget?.noPass || rs && new TextEncoder().encode(rs.tpass).length >= 4 && new TextEncoder().encode(rs.tpass).length <= 64 && (rs.budget?.hasPass !== false || rs.tpass === rs.tpass2))
  let canRestore = $derived(rs && !rs.busy && rs.sel.length > 0 && tpassOk && rs.confirm.trim().toUpperCase() === 'RESTORE')

  async function doRestore() {
    if (!canRestore) return
    rs.busy = true
    rs.err = ''
    busy = 'restore'
    try {
      const r = await Go.RestoreBackup({ deviceId: rs.target.id, entries: $state.snapshot(rs.sel), passkeys: rs.passkeys, slots: rs.slots, targetPass: rs.tpass })
      rs = null
      run(() => Promise.resolve(), r)
      await load()
      await refreshStatus()
    } catch (err) {
      if (rs) rs.err = tr(String(err?.message ?? err).replace(/^Error: /, ''))
    }
    busy = ''
    if (rs) rs.busy = false
  }


</script>

<Screen title="Backup and sync" {back} busy={!!busy}>
  <h2 class="head">Backup file</h2>
  <div class="card mx-6 mt-1 space-y-3 p-4">
    <p class="hint">{app.status.noPassphrase ? 'Without a passphrase on the espvault, anyone with this file can open it. Keep it somewhere safe.' : 'Encrypted with your passphrase, exactly as stored.'}</p>
    <select class="input" bind:value={backupTargetId} disabled={!!busy} aria-label="Backup device">
      <option value="">Choose an espvault</option>
      {#each app.devices as d (d.id)}<option value={d.id}>{short(d)} · {transportLabel(d.transport)}</option>{/each}
    </select>
    <div class="grid grid-cols-2 gap-1.5">
      <button type="button" class="btn btn-primary" disabled={!backupTarget || !!busy} onclick={backupFile}>{#if busy === 'file'}<Spinner class="h-3.5 w-3.5" />{/if}Back up…</button>
      <button type="button" class="btn" disabled={!backupTarget || !!busy} onclick={restoreFile}>{#if busy === 'restore'}<Spinner class="h-3.5 w-3.5" />{/if}Restore…</button>
    </div>
  </div>

  <h2 class="head">Daily backup</h2>
  <div class="card mx-6 mt-1 space-y-3 p-4">
    {#if auto}
      <div class="-mx-3.5 -mt-1.5"><Toggle label="Back up every day" hint="While the app is open and the espvault is unlocked, a backup file is saved by itself." checked={auto.enabled} disabled={!!busy} onchange={(v) => saveAuto({ enabled: v })} /></div>
      {#if auto.enabled}
        <button type="button" class="btn btn-wide" onclick={pickFolder}>Folder: {auto.folder}</button>
        <label class="flex items-center justify-between gap-3 text-[13.5px] font-medium"><span>Backups to keep</span><input class="input !w-20 text-center" type="number" min="1" max="365" value={auto.keep} onchange={(e) => saveAuto({ keep: e.currentTarget.value })} /></label>
        {#if servers === null}
          {#if auto.server}<p class="hint">Also goes to {there}. Unlock your espvault to change that.</p>{/if}
        {:else if servers.length}
          <label class="flex items-center justify-between gap-3 text-[13.5px] font-medium"><span class="shrink-0">Also on a server</span>
            <select class="input !w-64" value={auto.server} disabled={!!busy} onchange={(e) => setServer(e.currentTarget.value)}><option value="">No</option>{#each servers as s (s.id)}<option value={s.id}>{serverTitle(s)}</option>{/each}</select>
          </label>
        {:else}
          <p class="hint">Do you have a server of your own? <button type="button" class="font-medium text-accent hover:underline" onclick={() => go('servers')}>Add it</button>, and the backups can go there too.</p>
        {/if}
        {#if auto.server}
          {#if auto.serverError && !sending}<p class="note note-warn !mx-0">Not on {there}: {auto.serverError}. The app keeps trying.</p>
          {:else}<p class="hint flex items-center gap-2">{#if sending}<Spinner class="h-3 w-3" /> Sending it to {there}…{:else if auto.serverLast}Last one on {there}: {auto.serverLast}, in the folder “backups”. The server cannot open it.{:else}{there} gets it with the next backup.{/if}</p>{/if}
        {/if}
        <p class="hint">{auto.last ? `Last backup ${auto.last}` : 'No backup yet'}{auto.next ? ` · next ${auto.next}` : ''} · {auto.files} file{auto.files === 1 ? '' : 's'} in the folder</p>
        <div class="grid grid-cols-2 gap-1.5">
          <button type="button" class="btn" disabled={!!busy} onclick={backupNow}>{#if busy === 'now'}<Spinner class="h-3.5 w-3.5" />{/if}Back up now</button>
          <button type="button" class="btn" onclick={() => run(() => Go.ShowBackupFolder())}>Show folder</button>
        </div>
      {/if}
    {/if}
  </div>

  <h2 class="head">Second espvault</h2>
  {#if !loaded}
    <Busy text="Reading sync status…" />
  {:else if ms.configured && step === 0}
    <div class="group">
      <Row title={ms.state === 'waiting' ? 'Waiting for both espvaults' : tr(ms.message)} sub={ms.lastSync ? `Last sync ${ms.lastSync}` : ''} />
      {#each [['Main', ms.main], ['Backup', ms.backup]] as [role, b]}
        <Row title={`${role}: ${b.label}`} sub={b.connected ? `${transportLabel(b.transport)} · ${b.unlocked ? tr('unlocked') : tr('locked')}` : 'Not connected'}>
          {#snippet right()}
            {#if b.connected && !b.unlocked && ms.state === 'unlock'}<button type="button" class="btn h-7" disabled={isUnlocking(b.id)} onclick={() => (app.pinPrompt = { reason: 'Unlock to sync the passkeys and codes.', deviceId: b.id, label: b.label })}>Unlock</button>{/if}
          {/snippet}
        </Row>
      {/each}
    </div>
    {#if ms.state === 'waiting'}<p class="hint px-6 pt-3">{tr(ms.message)}</p>{/if}
    {#if ms.note}<p class="hint px-6 pt-3">{tr(ms.note)}</p>{/if}
    {#if outside.length}
      <p class="note note-warn">Connected, but not part of this sync: {outside.map(short).join(', ')}.</p>
      <div class="px-6 pt-2"><button type="button" class="btn btn-wide" disabled={!!busy} onclick={() => (step = 2)}>Sync other espvaults…</button></div>
    {/if}
    {#if ms.state === 'error'}<p class="note note-warn">{tr(ms.error)}. The app keeps retrying.</p>{/if}
    {#if ms.state === 'conflict'}
      <p class="note note-warn">Both changed separately. Keep one; the other is overwritten.</p>
      <div class="grid grid-cols-2 gap-2 px-6 pt-3">
        <button type="button" class="btn" disabled={!!busy} onclick={() => resolve('main')}>Keep main</button>
        <button type="button" class="btn" disabled={!!busy} onclick={() => resolve('backup')}>Keep backup</button>
      </div>
    {/if}
    <div class="grid grid-cols-2 gap-2 px-6 pt-3">
      <button type="button" class="btn" disabled={!!busy || ms.state === 'waiting'} onclick={() => withBusy('sync', () => Go.SyncMirrorNow())}>Sync now</button>
      <button type="button" class="btn" disabled={!!busy} onclick={() => withBusy('swap', () => Go.SwapMirror(), 'Swapped')}>Swap</button>
    </div>
    <div class="px-6 pt-1.5"><button type="button" class="btn btn-quiet btn-wide text-bad" disabled={!!busy} onclick={stop}>Stop syncing</button></div>
  {:else}
    <div class="card mx-6 mt-1 space-y-3 p-4">
      <p class="hint">A second espvault becomes an exact copy and stays in sync.{ms.configured ? ' This replaces the sync you have now; those espvaults keep their data.' : ''}</p>
      {#if step === 0}
        <button type="button" class="btn btn-wide" disabled={!mainId} onclick={() => (step = 2)}>Set up sync</button>
      {:else}
        {#if !others.length}
          <Busy text="Waiting for the second espvault…" />
          <p class="hint">Plug it in by USB. Over Wi-Fi it only shows here after you paired it with this computer once, on its Wireless page.</p>
        {:else}
        {#if others.length > 1}
          <select class="input" bind:value={backupId} aria-label="Second espvault"><option value="">Choose it</option>{#each others as d (d.id)}<option value={d.id}>{short(d)}</option>{/each}</select>
        {/if}
        {#if backupDev}
          <p class="text-[12px] text-warn">{short(backupDev)} is overwritten with the data of {short(mainDev)}.</p>
        {/if}
        {/if}
        <div class="grid grid-cols-2 gap-1.5">
          <button type="button" class="btn" onclick={() => (step = 0)}>Cancel</button>
          <button type="button" class="btn btn-primary" disabled={!backupId || !!busy} onclick={start}>{#if busy === 'start'}<Spinner class="h-3.5 w-3.5" />{/if}Start</button>
        </div>
      {/if}
    </div>
  {/if}
</Screen>

{#if rs}
  <Sheet title={`Restore to ${short(rs.target)}`} onclose={() => { if (!rs.busy) closeRestore() }} onsubmit={(e) => (rs.step === 'pass' ? decryptBackup(e) : doRestore())}>
    <p class="hint break-all">{rs.outline.fileName} · {rs.outline.created?.slice(0, 10)} · {kb(rs.outline.bytes)}</p>
    {#if rs.step === 'pass'}
      <Password class="input input-lg" placeholder="Passphrase of the backup" bind:value={rs.pass} autocomplete="off" disabled={rs.busy} oninput={() => (rs.err = '')} />
      {#if rs.busy}<Busy text="Opening the backup…" />{/if}
      {#if tooBig}<p class="text-[12px] text-warn">Too large for this espvault ({kb(rs.budget.bytes)}); you choose what to restore next.</p>{/if}
    {:else}
      <p class="hint">{rs.sel.length} of {rs.entries.length} chosen · {kb(used)}{rs.budget ? ` of ${kb(rs.budget.bytes)}` : ''}</p>
      <div class="-mx-5 max-h-44 divide-y divide-line overflow-y-auto border-y border-line">
        {#each rs.entries as en (en.index)}
          {@const on = rs.sel.includes(en.index)}
          {@const can = on || fits(rs.sel, en)}
          <label class="item {can ? '' : 'opacity-45'}">
            <input type="checkbox" class="accent-accent" checked={on} disabled={!can || rs.busy} onchange={() => toggle(en)} />
            <span class="min-w-0 flex-1"><span class="title block">{en.label}</span><span class="sub block">{kindLabel[en.kind] ?? 'Entry'} · {kb(en.bytes)}</span></span>
          </label>
        {/each}
      </div>
      {#if rs.outline.passkeys}<label class="check {rs.budget?.passkeys ? '' : 'opacity-45'}"><input type="checkbox" bind:checked={rs.passkeys} disabled={!rs.budget?.passkeys} /> Passkeys{rs.budget?.passkeys ? '' : ' (need an S3)'}</label>{/if}
      {#if rs.outline.slots}<label class="check {rs.budget?.slots ? '' : 'opacity-45'}"><input type="checkbox" bind:checked={rs.slots} disabled={!rs.budget?.slots} /> {rs.outline.slots} codes and passwords{rs.budget?.slots ? '' : ' (need an S3)'}</label>{/if}
      {#if !rs.budget?.noPass}<Password class="input" placeholder={rs.budget?.hasPass !== false ? 'Passphrase of this espvault' : 'New passphrase'} bind:value={rs.tpass} autocomplete="off" disabled={rs.busy} oninput={() => (rs.err = '')} />{/if}
      {#if rs.budget?.hasPass === false}<Password class="input" placeholder="Repeat it" bind:value={rs.tpass2} autocomplete="off" disabled={rs.busy} />{/if}
      <label class="field"><span>Everything on it is replaced. Type RESTORE.</span><input class="input" bind:value={rs.confirm} autocomplete="off" disabled={rs.busy} /></label>
    {/if}
    {#if rs.err}<p class="text-[12px] text-bad">{rs.err}</p>{/if}
    {#snippet footer()}
      <button type="button" class="btn" disabled={rs.busy} onclick={closeRestore}>Cancel</button>
      {#if rs.step === 'pass'}<button type="submit" class="btn btn-primary" disabled={!rs.pass || rs.busy}>Open</button>
      {:else}<button type="submit" class="btn btn-danger" disabled={!canRestore}>{rs.busy ? 'Restoring…' : `Restore ${rs.sel.length}`}</button>{/if}
    {/snippet}
  </Sheet>
{/if}
