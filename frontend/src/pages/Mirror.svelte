<script>
  import { onMount } from 'svelte'
  import { EventsOn } from '../../wailsjs/runtime/runtime.js'
  import { app, Go, run, ask, refreshStatus, transportLabel, firmwareName, isUnlocking } from '../lib/store.svelte.js'
  import Icon from '../lib/Icon.svelte'

  let ms = $state({ configured: false })
  let busy = $state('')
  let step = $state(0)
  let mainId = $derived(app.devices.find((d) => d.active)?.id ?? '')
  let backupId = $state('')
  let backupTargetId = $state('')
  let others = $derived(app.devices.filter((d) => d.id !== mainId))
  let backupDev = $derived(app.devices.find((d) => d.id === backupId))
  let backupTarget = $derived(app.devices.find((d) => d.id === backupTargetId))
  let mainDev = $derived(app.devices.find((d) => d.id === mainId))
  const short = (d) => (d ? `${d.chip} · ${d.serial ? d.serial.slice(-6) : d.port}` : '')

  async function load() {
    ms = (await Go.GetMirrorStatus().catch(() => null)) ?? { configured: false }
  }
  onMount(() => {
    load()
    const offs = [EventsOn('mirror:changed', load), EventsOn('devices:changed', load)]
    const t = setInterval(load, 3000)
    return () => { offs.forEach((o) => o()); clearInterval(t) }
  })
  $effect(() => {
    if (backupId && !others.some((d) => d.id === backupId)) backupId = ''
    if (!backupId) backupId = (others.find((d) => d.second) ?? (others.length === 1 ? others[0] : null))?.id ?? ''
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
    if (!(await ask({ title: `Make ${short(backupDev)} a mirror?`, danger: true, confirmText: 'Overwrite backup and start', typeToConfirm: 'MIRROR',
      message: `Everything on ${short(backupDev)} is replaced with the data of ${short(mainDev)}: keyfiles, SSH keys and passkeys. The backup then opens with the main espvault's passphrase. From then on, changes on either espvault are copied to the other one automatically whenever both are connected.` }))) return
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
    if (!(await ask({ title: `Keep ${keepDev.label}?`, danger: true, confirmText: `Keep ${keep}`,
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
  const kindLabel = { keyfile: 'Keyfile', ssh: 'SSH key', slot: 'Slot (old)', other: 'Entry' }

  async function restoreFile() {
    const target = backupTarget
    if (!target) return
    let outline
    try { outline = await Go.OpenBackup() } catch (e) {
      if (String(e?.message ?? e) !== 'cancelled') run(() => Promise.reject(e))
      return
    }
    const budget = await Go.GetRestoreBudget(target.id).catch(() => null)
    rs = { step: 'pass', target, outline, budget, pass: '', err: '', busy: false, entries: [], sel: [], passkeys: outline.passkeys, slots: outline.slots > 0, confirm: '', tpass: '', tpass2: '' }
  }

  function closeRestore() {
    Go.CloseBackup()
    rs = null
  }

  async function decryptBackup(e) {
    e?.preventDefault()
    if (!rs.pass || rs.busy) return
    rs.busy = true
    rs.err = ''
    try {
      rs.entries = (await Go.DecryptBackup(rs.pass)) ?? []
      // Everything that fits, in order.
      const sel = []
      for (const en of rs.entries) if (fits(sel, en)) sel.push(en.index)
      rs.sel = sel
      rs.step = 'pick'
      rs.pass = '' // the app holds the opened backup; the passphrase is not needed again
    } catch (err) {
      rs.err = String(err?.message ?? err).replace(/^Error: /, '')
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
  let tpassOk = $derived(rs && new TextEncoder().encode(rs.tpass).length >= 4 && new TextEncoder().encode(rs.tpass).length <= 64 && (rs.budget?.hasPass !== false || rs.tpass === rs.tpass2))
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
      if (rs) rs.err = String(err?.message ?? err).replace(/^Error: /, '')
    }
    busy = ''
    if (rs) rs.busy = false
  }

  const badge = (s) => s === 'sync' ? (ms.message === 'In sync' ? 'badge-ok' : 'badge-warn') : s === 'conflict' || s === 'error' ? 'badge-err' : 'badge-warn'
</script>

{#if ms.configured && !ms.main?.connected && !ms.backup?.connected}
  <!-- A mirror pair, but neither espvault is connected: nothing to show. -->
{:else if ms.configured}
  <section class="card mb-6">
    <div class="mb-4 flex flex-wrap items-center gap-3">
      <div class="card-title"><Icon name="sync" /> Synced copy</div>
      <span class="badge {badge(ms.state)}">{ms.message}</span>
      <span class="ml-auto text-xs text-neutral-500">{ms.lastSync ? `Last sync ${ms.lastSync}` : ''}</span>
    </div>
    <div class="grid items-center gap-3 md:grid-cols-[1fr_auto_1fr]">
      {#each [['Main', ms.main], ['Backup', ms.backup]] as [role, b], i}
        {#if i === 1}<div class="grid place-items-center text-violet-300"><Icon name="sync" class="h-5 w-5" /></div>{/if}
        <div class="rounded-md border border-line p-4">
          <div class="text-[12.5px] font-medium text-neutral-400">{role}</div>
          <div class="mt-1 font-medium text-neutral-50">{b.label}</div>
          <div class="mt-2 flex flex-wrap gap-2 text-xs">
            <span class="badge badge-muted">{firmwareName(b.firmware || (b.passkey ? 'espcrypt' : 'espcrypt lite'))}</span>
            {#if b.connected}<span class="badge badge-ok">over {transportLabel(b.transport)}</span>{:else}<span class="badge badge-muted">not connected</span>{/if}
            {#if b.connected}{#if b.unlocked}<span class="badge badge-ok">unlocked</span>{:else}<span class="badge badge-warn">locked</span>{/if}{/if}
          </div>
          {#if b.connected}<div class="mt-2 text-xs text-neutral-500">Revision {b.rev}{b.passkey ? ` · passkeys ${b.passkeyRev}` : ''}</div>{/if}
          {#if b.connected && !b.unlocked && ms.state === 'unlock'}
            <button class="btn btn-sm mt-3" disabled={isUnlocking(b.id)} onclick={() => (app.pinPrompt = { reason: 'Unlock to sync the passkeys between both espvaults.', deviceId: b.id, label: b.label })}><Icon name="unlock" /> {isUnlocking(b.id) ? 'Unlocking…' : 'Unlock'}</button>
          {/if}
        </div>
      {/each}
    </div>
    {#if ms.state === 'error'}
      <div class="callout callout-warn mt-4 text-sm">{ms.error}. The app keeps retrying every few seconds; nothing is lost.</div>
    {/if}
    {#if ms.state === 'conflict'}
      <div class="callout callout-warn mt-4 flex flex-wrap items-center gap-3">
        <div class="flex-1 text-sm">Both espvaults were changed separately. Pick the one with the data you want to keep; the other is overwritten.</div>
        <button class="btn btn-sm" disabled={!!busy} onclick={() => resolve('main')}>Keep main</button>
        <button class="btn btn-sm" disabled={!!busy} onclick={() => resolve('backup')}>Keep backup</button>
      </div>
    {/if}
    <div class="mt-4 flex flex-wrap gap-2">
      <button class="btn btn-sm" disabled={!!busy} onclick={() => withBusy('sync', () => Go.SyncMirrorNow())}><Icon name="bolt" /> Sync now</button>
      <button class="btn btn-sm" disabled={!!busy} onclick={() => withBusy('swap', () => Go.SwapMirror(), 'Main and backup swapped')}>Swap main and backup</button>
      <button class="btn btn-sm btn-ghost text-rose-300" disabled={!!busy} onclick={stop}>Stop mirroring</button>
    </div>
    <p class="hint mt-3">Changes are copied automatically, in both directions, whenever both espvaults are connected. The data stays encrypted while it is copied: the app never sees keyfiles, SSH keys or passkeys.{ms.main.passkey && ms.backup.passkey ? ' Passkeys are copied while both espvaults are unlocked.' : ''}</p>
  </section>
{:else}
  <section class="card mb-6">
    <div class="card-title mb-2"><Icon name="sync" /> Keep a synced copy</div>
    {#if step === 0}
      <p class="mb-4 max-w-2xl text-sm text-neutral-400">A second espvault becomes an exact copy of your main one: keyfiles, SSH keys and passkeys. Lose or break one, and the other just keeps working. Every change on either espvault is copied to the other automatically while both are connected.</p>
      <button class="btn btn-primary" disabled={!mainId} onclick={() => (step = 2)}><Icon name="plus" /> Set up a mirror</button>
      {#if !mainId}<p class="hint mt-2">Connect your espvault first.</p>{:else}<p class="hint mt-2">Main: {short(mainDev)} (the active espvault).</p>{/if}
    {:else}
      <ol class="mb-6 flex gap-2 text-xs">
        {#each ['Connect the backup', 'Copy'] as s, i}
          <li class="rounded-md px-3 py-1 {step >= i + 2 ? 'bg-violet-500/20 text-violet-200' : 'bg-white/[0.05] text-neutral-500'}">{i + 1}. {s}</li>
        {/each}
      </ol>
      {#if step === 2}
        {#if !others.length}
          <div class="mb-4 flex items-center gap-4 rounded-md border border-dashed border-line-strong p-5">
            <div class="h-3 w-3 animate-pulse rounded-full bg-violet-400"></div>
            <div class="text-sm"><div class="font-medium">Connect your second espvault</div><div class="text-neutral-400">Plug it in by USB. A new espvault board first gets espcrypt on the Firmware page.</div></div>
            <button class="btn btn-sm ml-auto" onclick={() => (app.page = 'esp32')}>Flash firmware</button>
          </div>
        {:else}
          {#if backupDev}
            <p class="mb-4 text-sm text-neutral-400">{short(backupDev)} becomes the backup of {short(mainDev)}. Its current data is overwritten.</p>
          {:else}
            <p class="mb-3 text-sm text-neutral-400">Several other espvaults are connected. Which one becomes the backup of {short(mainDev)}? Its current data is overwritten.</p>
            <select class="input mb-4 max-w-sm" bind:value={backupId} aria-label="Backup espvault">
              <option value="">Choose the backup espvault</option>
              {#each others as d (d.id)}<option value={d.id}>{short(d)}{d.mirrorRole ? ` · mirror: ${d.mirrorRole}` : ''}</option>{/each}
            </select>
          {/if}

        {/if}
        <div class="flex gap-2">
          <button class="btn btn-ghost" onclick={() => (step = 0)}>Cancel</button>
          <button class="btn btn-primary" disabled={!backupId || !!busy} onclick={start}>{busy === 'start' ? 'Copying…' : 'Copy to backup and start mirroring'}</button>
        </div>
      {/if}
    {/if}
  </section>
{/if}

<section class="card">
  <div class="card-title mb-2"><Icon name="file" /> Backup file</div>
  <p class="mb-3 max-w-2xl text-sm text-neutral-400">Save everything on an espvault to a file, or put a file back on the same or another espvault.</p>
  <div class="callout callout-info mb-4 flex max-w-2xl gap-3">
    <Icon name="lock" class="mt-0.5 h-4 w-4 shrink-0 text-violet-300" />
    <div>
      <div class="font-medium text-neutral-100">The backup is encrypted with your passphrase</div>
      The espvault hands over its data exactly as it is stored: encrypted. That is why it does not need to be unlocked to make a backup, and why the file is useless without the passphrase. To restore, you open the file with that passphrase; the espvault you restore to keeps its own passphrase.
      {#if backupTarget?.unlocked === false}<div class="mt-1 text-neutral-400">Passkeys and slots are only included while the espvault is unlocked.</div>{/if}
    </div>
  </div>
  <div class="flex flex-wrap gap-2">
    <select class="input max-w-sm" bind:value={backupTargetId} disabled={!!busy} aria-label="Backup device">
      <option value="">Choose a connected espvault</option>
      {#each app.devices as d (d.id)}<option value={d.id}>{short(d)}{d.mirrorRole ? ` · mirror: ${d.mirrorRole}` : ''} · {transportLabel(d.transport)}</option>{/each}
    </select>
    <button class="btn" disabled={!backupTarget || !!busy} onclick={backupFile}><Icon name="download" /> {busy === 'file' ? 'Saving…' : 'Back up to file…'}</button>
    <button class="btn" disabled={!backupTarget || !!busy} onclick={restoreFile}><Icon name="upload" /> {busy === 'restore' ? 'Restoring…' : 'Restore from file…'}</button>
  </div>
</section>

{#if rs}
  <div class="modal-backdrop z-50">
    <div class="modal w-[34rem] max-w-[95vw]">
      <div class="card-title mb-1"><Icon name="upload" /> Restore to {short(rs.target)}</div>
      <p class="hint mb-4">{rs.outline.fileName} · made {rs.outline.created?.slice(0, 10)} on {rs.outline.chip} · {kb(rs.outline.bytes)}</p>

      {#if rs.step === 'pass'}
        <form onsubmit={decryptBackup}>
          <p class="mb-3 text-[13px] leading-relaxed text-neutral-300">The backup is encrypted. Enter the passphrase that was in use when it was made; the app opens it here so you can choose what goes on the espvault.</p>
          <label class="label" for="bpass">Passphrase of the backup</label>
          <input id="bpass" class="input h-10 text-[15px]" type="password" bind:value={rs.pass} autocomplete="off" disabled={rs.busy} oninput={() => (rs.err = '')} />
          {#if rs.err}<p class="mt-2 text-sm text-rose-300">{rs.err}</p>{/if}
          {#if rs.busy}<p class="hint mt-2">Opening the backup…</p>{/if}
          {#if tooBig}<p class="mt-3 text-[13px] text-amber-200">This backup is larger than {short(rs.target)} can hold ({kb(rs.budget.bytes)}). After the passphrase you choose which parts to restore.</p>{/if}
          <div class="mt-5 flex justify-end gap-2">
            <button type="button" class="btn btn-ghost" onclick={closeRestore}>Cancel</button>
            <button type="submit" class="btn btn-primary" disabled={!rs.pass || rs.busy}>Open backup</button>
          </div>
        </form>
      {:else}
        {#if rs.budget}
          <div class="mb-1 flex justify-between text-xs text-neutral-400">
            <span>{rs.sel.length} of {rs.entries.length} entries · {kb(used)}</span>
            <span>room on {rs.budget.chip}: {kb(rs.budget.bytes)}{rs.budget.reason === 'memory' ? ' (its memory)' : ''}</span>
          </div>
          <div class="mb-4 h-1.5 overflow-hidden rounded-full bg-white/[0.06]"><div class="h-full rounded-full {used > rs.budget.bytes ? 'bg-rose-400' : 'bg-violet-400'}" style="width: {Math.min(100, (used / Math.max(1, rs.budget.bytes)) * 100)}%"></div></div>
        {/if}
        <div class="max-h-72 overflow-y-auto rounded-md border border-line">
          {#each rs.entries as en (en.index)}
            {@const on = rs.sel.includes(en.index)}
            {@const can = on || fits(rs.sel, en)}
            <label class="flex items-center gap-3 border-b border-line px-3 py-2 text-sm last:border-0 {can ? 'cursor-pointer hover:bg-white/[0.03]' : 'opacity-45'}" title={can ? '' : 'Does not fit next to what is chosen; untick something first'}>
              <input type="checkbox" checked={on} disabled={!can || rs.busy} onchange={() => toggle(en)} />
              <span class="badge badge-muted shrink-0">{kindLabel[en.kind] ?? 'Entry'}</span>
              <span class="min-w-0 flex-1 truncate text-neutral-100">{en.label}</span>
              <span class="shrink-0 text-xs text-neutral-500">{kb(en.bytes)}</span>
            </label>
          {/each}
          {#if !rs.entries.length}<p class="px-3 py-6 text-center text-sm text-neutral-500">This backup has no entries.</p>{/if}
        </div>
        {#if rs.outline.passkeys || rs.outline.slots}
          <div class="mt-3 space-y-1.5 text-sm">
            {#if rs.outline.passkeys}
              <label class="flex items-center gap-2 {rs.budget?.passkeys ? '' : 'opacity-45'}"><input type="checkbox" bind:checked={rs.passkeys} disabled={!rs.budget?.passkeys} /> Passkeys{rs.budget?.passkeys ? '' : ' (need an ESP32-S3)'}</label>
            {/if}
            {#if rs.outline.slots}
              <label class="flex items-center gap-2 {rs.budget?.slots ? '' : 'opacity-45'}"><input type="checkbox" bind:checked={rs.slots} disabled={!rs.budget?.slots} /> {rs.outline.slots} slots{rs.budget?.slots ? '' : ' (need an ESP32-S3)'}</label>
            {/if}
          </div>
        {/if}
        {#if rs.budget?.hasPass !== false}
          <label class="label mt-4" for="tpass">Passphrase of {short(rs.target)}</label>
          <input id="tpass" class="input" type="password" bind:value={rs.tpass} autocomplete="off" disabled={rs.busy} oninput={() => (rs.err = '')} />
          <p class="hint mt-1">Its own passphrase, not the backup's. {short(rs.target)} keeps it; checked here first, so a wrong one changes nothing.</p>
        {:else}
          <label class="label mt-4" for="tpass">New passphrase for {short(rs.target)}</label>
          <input id="tpass" class="input" type="password" bind:value={rs.tpass} autocomplete="off" disabled={rs.busy} oninput={() => (rs.err = '')} />
          <input class="input mt-2" type="password" placeholder="Repeat it" bind:value={rs.tpass2} autocomplete="off" disabled={rs.busy} />
          <p class="hint mt-1">{short(rs.target)} has no passphrase yet. 4 to 64 characters; the backup's passphrase is not used for it.</p>
        {/if}
        <div class="callout callout-warn mt-4 text-[13px]">Everything now on {short(rs.target)} is replaced by what you chose. It keeps {rs.budget?.hasPass !== false ? 'its own' : 'the new'} passphrase; the app unlocks it for you.</div>
        {#if rs.err}<p class="mt-3 text-sm text-rose-300">{rs.err}</p>{/if}
        <label class="label mt-3" for="rconfirm">Type RESTORE to confirm</label>
        <input id="rconfirm" class="input" bind:value={rs.confirm} autocomplete="off" disabled={rs.busy} />
        <div class="mt-5 flex justify-end gap-2">
          <button type="button" class="btn btn-ghost" onclick={closeRestore} disabled={rs.busy}>Cancel</button>
          <button type="button" class="btn btn-primary bg-rose-500/90 hover:bg-rose-500" disabled={!canRestore} onclick={doRestore}>{rs.busy ? 'Restoring…' : `Restore ${rs.sel.length} ${rs.sel.length === 1 ? 'entry' : 'entries'}`}</button>
        </div>
      {/if}
    </div>
  </div>
{/if}
