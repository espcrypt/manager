<script>
  import { onMount } from 'svelte'
  import { EventsOn } from '../../../wailsjs/runtime/runtime.js'
  import { Go, run, ask, fmtBytes } from '../../lib/store.svelte.js'
  import Icon from '../../lib/ui/Icon.svelte'
  import Spinner from '../../lib/ui/Spinner.svelte'
  import { conflict } from './clip.svelte.js'

  let transfers = $state([])
  let files = $state([])

  function upsert(list, item) {
    const i = list.findIndex((x) => x.id === item.id)
    if (i < 0) return [item, ...list]
    const copy = [...list]
    copy[i] = item
    return copy
  }

  onMount(() => {
    Go.ListTransfers().then((t) => (transfers = t ?? [])).catch(() => {})
    Go.ServerOpenFiles().then((f) => (files = f ?? [])).catch(() => {})
    const a = EventsOn('server:transfer', (t) => (transfers = upsert(transfers, t)))
    const b = EventsOn('server:file', (f) => {
      files = f.state === 'closed' ? files.filter((x) => x.id !== f.id) : upsert(files, f)
    })
    const t = setInterval(() => Go.ServerOpenFiles().then((f) => (files = f ?? [])).catch(() => {}), 5000)
    return () => { a(); b(); clearInterval(t) }
  })

  let active = $derived(transfers.filter((t) => t.state === 'running'))
  let finished = $derived(transfers.filter((t) => t.state !== 'running'))
  const pct = (t) => (t.total > 0 ? Math.min(100, Math.round((t.done / t.total) * 100)) : 0)
  const fileText = { open: 'Open', saving: 'Saving to the server…', saved: 'Saved on the server', conflict: 'Also changed elsewhere: saved as a copy', waiting: 'Waiting for the server; changes are kept safe here', failed: 'Not saved' }

  async function closeFile(f) {
    let discard = false
    if (f.state === 'waiting' || f.state === 'failed') {
      if (!(await ask({ title: `Close ${f.name}?`, danger: true, confirmText: 'Close and throw away', message: 'Its last changes are not on the server yet. They are lost if you close it now.' }))) return
      discard = true
    }
    if (await run(() => Go.CloseServerFile(f.id, discard))) files = files.filter((x) => x.id !== f.id)
  }

  function choose(policy) {
    conflict.open?.resolve(policy)
    conflict.open = null
  }
</script>

<svelte:window onkeydown={(e) => { if (conflict.open && e.key === 'Escape') { e.preventDefault(); choose('') } }} />

{#if conflict.open}
  <div class="fixed inset-0 z-40 grid place-items-center bg-black/65 p-4" role="presentation">
    <div class="rise w-[400px] max-w-full space-y-3 rounded-lg border border-edge bg-surface p-4 shadow-2xl" role="dialog" aria-modal="true">
      <h2 class="font-semibold">{conflict.open.names.length === 1 ? `${conflict.open.names[0]} is there already` : `${conflict.open.names.length} items are there already`}</h2>
      {#if conflict.open.names.length > 1}<p class="hint max-h-24 overflow-y-auto">{conflict.open.names.join(', ')}</p>{/if}
      <div class="grid gap-1.5">
        <button type="button" class="btn btn-primary" onclick={() => choose('keep')}>Keep both</button>
        <button type="button" class="btn btn-danger" onclick={() => choose('replace')}>Replace</button>
        <button type="button" class="btn" onclick={() => choose('skip')}>Skip these</button>
        <button type="button" class="btn btn-quiet" onclick={() => choose('')}>Cancel</button>
      </div>
    </div>
  </div>
{/if}

{#if files.length}
  <section class="space-y-1.5 rounded-lg bg-surface p-3">
    <h3 class="text-[12px] font-medium text-mute">Files open from a server</h3>
    {#each files as f (f.id)}
      <div class="flex items-center gap-2 text-sm">
        {#if f.state === 'saving'}<Spinner class="h-3.5 w-3.5" />{:else}<Icon name="file" class="h-3.5 w-3.5 {f.state === 'conflict' || f.state === 'failed' || f.state === 'waiting' ? 'text-warn' : 'text-mute'}" />{/if}
        <span class="min-w-0 flex-1"><span class="block truncate">{f.name}</span><span class="hint block truncate">{f.message || fileText[f.state] || f.state}</span></span>
        <button type="button" class="btn h-7" onclick={() => run(() => Go.OpenPath(f.local))}>Open</button>
        <button type="button" class="btn h-7" disabled={f.state === 'saving'} onclick={() => run(() => Go.SaveServerFile(f.id), 'Saved on the server')}>Save now</button>
        <button type="button" class="btn btn-icon" title="Close" onclick={() => closeFile(f)}><Icon name="x" /></button>
      </div>
    {/each}
    <p class="hint">Changes are sent to the server a second after you save. Close a file here when you are done with it.</p>
  </section>
{/if}

{#if transfers.length}
  <section class="space-y-2 rounded-lg bg-surface p-3">
    <div class="flex items-center gap-2"><h3 class="min-w-0 flex-1 text-[12px] font-medium text-mute">Transfers</h3>{#if finished.length}<button type="button" class="btn h-7" onclick={async () => { await run(() => Go.ClearTransfers()); transfers = active }}>Clear finished</button>{/if}</div>
    {#each transfers as t (t.id)}
      <div class="space-y-1">
        <div class="flex items-center gap-2 text-sm">
          <Icon name={t.kind === 'delete' ? 'trash' : t.to === 'local' ? 'download' : 'upload'} class="h-3.5 w-3.5 shrink-0 text-mute" />
          <span class="min-w-0 flex-1"><span class="block truncate">{t.title}</span>
            <span class="hint block truncate {t.state === 'failed' ? '!text-bad' : ''}">
              {#if t.state === 'running'}{t.note || t.current} · {t.filesDone}/{t.files} files{t.total ? ` · ${fmtBytes(t.done)} of ${fmtBytes(t.total)}` : ''}{t.speed > 0 ? ` · ${fmtBytes(t.speed)}/s` : ''}
              {:else if t.state === 'done'}Done{t.skipped ? ` · ${t.skipped} skipped` : ''}
              {:else if t.state === 'cancelled'}Stopped
              {:else}{(t.errors ?? [])[0] || 'Failed'}{/if}
            </span>
          </span>
          {#if t.state === 'running'}<button type="button" class="btn h-7" onclick={() => run(() => Go.CancelTransfer(t.id))}>Stop</button>{/if}
        </div>
        {#if t.state === 'running'}<div class="meter"><div style="width:{Math.max(2, pct(t))}%"></div></div>{/if}
        {#if t.state !== 'running' && (t.errors ?? []).length > 1}<p class="hint">{t.errors.length} problems: {t.errors.slice(0, 3).join('; ')}</p>{/if}
      </div>
    {/each}
  </section>
{/if}
