<script>
  import { onMount, untrack } from 'svelte'
  import { app, Go, run, withVaultPIN, toast, fmtBytes, folderOf, go } from '../store.svelte.js'
  import { nameOf, web } from '../files.js'
  import Sheet from '../ui/Sheet.svelte'
  import Icon from '../ui/Icon.svelte'
  import { tr } from '../i18n.js'

  const encrypt = app.sheet.mode === 'encrypt'
  const keep = encrypt ? 'files-remove-original' : 'files-remove-encrypted'
  let remove = $state(localStorage.getItem(keep) === '1')
  let known = $state({})
  let failed = $state({})
  let paths = $derived(app.sheet?.type === 'files' ? app.sheet.paths : [])
  let busy = $derived(!!app.sheet?.busy)
  let good = $derived(paths.filter((p) => !known[p]?.error))
  let total = $derived(good.reduce((n, p) => n + (known[p]?.size ?? 0), 0))
  const why = (todo) => (todo.length > 1 ? (encrypt ? 'Unlock your espvault to encrypt these files.' : 'Unlock your espvault to decrypt these files.')
    : encrypt ? `Unlock your espvault to encrypt ${nameOf(todo[0])}.` : `Unlock your espvault to decrypt ${nameOf(todo[0])}.`)

  $effect(() => {
    const fresh = paths.filter((p) => !untrack(() => known[p]))
    if (!fresh.length || !encrypt) return
    for (const p of fresh) known[p] = { name: nameOf(p) }
    Go.LookAtFiles(fresh).then((list) => { for (const f of list ?? []) known[f.path] = f }).catch(() => {})
  })
  $effect(() => { localStorage.setItem(keep, remove ? '1' : '0') })
  onMount(() => () => { if (busy) Go.StopFiles() })

  async function add(folder) {
    const list = await run(() => Go.PickFilesToSeal(folder))
    if (Array.isArray(list)) app.sheet.paths = [...new Set([...paths, ...list])]
  }
  const drop = (p) => { app.sheet.paths = paths.filter((x) => x !== p) }
  function close() {
    if (busy) return Go.StopFiles()
    app.sheet = null
  }

  async function save() {
    if (busy || !good.length) return
    const sheet = app.sheet
    const todo = [...good]
    sheet.busy = true
    failed = {}
    const work = () => (encrypt ? Go.EncryptFiles(todo, remove) : Go.DecryptFiles(todo, remove))
    const list = await withVaultPIN(work, null, why(todo)).catch(() => undefined)
    if (app.sheet !== sheet) return
    sheet.busy = false
    if (!Array.isArray(list)) return
    const ok = list.filter((d) => !d.error)
    for (const d of list) if (d.error) failed[d.path] = tr(d.error)
    for (const d of ok) if (d.kept) toast(d.kept, 'err')
    if (ok.length) toast(ok.length === 1 ? `${nameOf(ok[0].out)} is ready` : `${ok.length} files are ready`)
    if (ok.length === list.length) {
      app.sheet = null
      go('files')
    } else sheet.paths = paths.filter((p) => !ok.some((d) => d.path === p))
  }
</script>

<Sheet title={encrypt ? 'Encrypt files' : 'Decrypt files'} onclose={close} onsubmit={save}>
  <div class="space-y-3.5" style="--wails-drop-target:drop">
    <p>{encrypt ? 'An encrypted file comes next to each one. Only your espvault can open it, or another one with its backup.' : 'The original comes next to the encrypted file, and anyone who uses this computer can read it then.'}</p>
    {#if paths.length}
      <div class="-mx-5 max-h-64 divide-y divide-line overflow-y-auto border-y border-line">
        {#each paths as p (p)}
          {@const f = known[p]}
          {@const wrong = f?.error || failed[p]}
          <div class="item !px-5">
            <span class="mark mark-dim"><Icon name={f?.folder ? 'folder' : 'file'} class="h-4 w-4" /></span>
            <span class="min-w-0 flex-1">
              <span class="title block">{nameOf(p)}</span>
              <span class="sub block {wrong ? 'text-warn' : ''}" title={p}>{wrong || [f?.size !== undefined ? fmtBytes(f.size) : '', folderOf(p)].filter(Boolean).join(' · ')}</span>
            </span>
            {#if !busy}<button type="button" class="btn btn-icon" title="Leave out" onclick={() => drop(p)}><Icon name="x" /></button>{/if}
          </div>
        {/each}
      </div>
    {/if}
    {#if encrypt && !busy}
      <div class="flex items-center gap-2">
        <button type="button" class="btn" data-focus={paths.length ? undefined : ''} onclick={() => add(false)}><Icon name="file" /> {paths.length ? 'More files' : 'Choose files'}</button>
        <button type="button" class="btn" onclick={() => add(true)}><Icon name="folder" /> {paths.length ? 'Another folder' : 'Choose a folder'}</button>
        {#if !paths.length && !web}<span class="hint ml-1">or drop them here</span>{/if}
      </div>
    {/if}
    {#if paths.length}
      <label class="flex items-start gap-2.5 text-[13.5px] text-ink">
        <input type="checkbox" class="mt-[3px] accent-accent" bind:checked={remove} disabled={busy} />
        <span>{encrypt ? `Delete the original${good.length === 1 ? '' : 's'} afterwards` : `Delete the encrypted file${good.length === 1 ? '' : 's'} afterwards`}
          {#if encrypt}<span class="hint block">For good, not to the recycle bin. Only after the encrypted file was read back and is the same.</span>{/if}</span>
      </label>
    {/if}
    {#if paths.length && !app.status.connected}<p class="note note-warn">Connect your espvault first.</p>{/if}
  </div>
  {#snippet footer()}
    <button type="button" class="btn" onclick={close}>{busy ? 'Stop' : 'Cancel'}</button>
    <button type="submit" class="btn btn-primary" data-focus={paths.length ? '' : undefined} disabled={busy || !good.length || !app.status.connected}>{busy ? (encrypt ? 'Encrypting…' : 'Decrypting…') : encrypt ? 'Encrypt' : 'Decrypt'}{total && !busy ? ` ${fmtBytes(total)}` : ''}</button>
  {/snippet}
</Sheet>
