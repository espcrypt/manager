<script>
  import { onMount, tick } from 'svelte'
  import { EventsOn, OnFileDrop, OnFileDropOff } from '../../../wailsjs/runtime/runtime.js'
  import { app, Go, run, ask, toast, fmtBytes, cleanError } from '../../lib/store.svelte.js'
  import Icon from '../../lib/ui/Icon.svelte'
  import Spinner from '../../lib/ui/Spinner.svelte'
  import { mac, clip, joinPath, parentPath, baseName, transfer } from './clip.svelte.js'

  let { place, title, back } = $props()

  let dir = $state('')
  let entries = $state([])
  let loading = $state(true)
  let error = $state('')
  let selected = $state(new Set())
  let anchor = $state('')
  let renaming = $state('')
  let newName = $state('')
  let sort = $state({ key: 'name', up: true })
  let dropOn = $state('')
  let list
  const mod = mac ? '⌘' : 'Ctrl+'

  let asked = 0
  async function load(to = dir, keep = false) {
    const mine = ++asked
    loading = true
    try {
      const got = (await Go.ListServerFolder(place, to)) ?? []
      if (mine !== asked) return
      if (to !== dir) { selected = new Set(); anchor = '' }
      dir = to
      entries = got
      error = ''
      if (keep) selected = new Set([...selected].filter((n) => got.some((e) => e.name === n)))
    } catch (e) {
      if (mine !== asked) return
      error = cleanError(String(e?.message ?? e)).replace(/^SERVER_[A-Z_]+: /, '')
      if (to !== dir && !entries.length) dir = to
    }
    loading = false
  }

  onMount(() => {
    Go.ServerHome(place).then((home) => load(home || '/')).catch((e) => { error = cleanError(e?.message ?? e); loading = false })
    const off = EventsOn('server:transfer', (t) => {
      if ((t.state === 'done' || t.state === 'failed' || t.state === 'cancelled') && (t.to === place || t.from === place)) load(dir, true)
    })
    OnFileDrop((x, y, paths) => {
      const row = document.elementFromPoint(x, y)?.closest('[data-folder]')
      upload(paths, row ? joinPath(dir, row.dataset.folder) : dir)
    }, true)
    return () => { off(); OnFileDropOff() }
  })

  let shown = $derived([...entries].sort((a, b) => {
    if (a.dir !== b.dir) return a.dir ? -1 : 1
    const k = sort.key
    const d = k === 'name' ? a.name.localeCompare(b.name, undefined, { numeric: true, sensitivity: 'base' }) : (a[k] ?? 0) - (b[k] ?? 0)
    return sort.up ? d : -d
  }))
  let chosen = $derived(shown.filter((e) => selected.has(e.name)))
  let crumbs = $derived(dir === '/' ? [['/', '/']] : dir.split('/').reduce((acc, part, i) => {
    if (i === 0) return [['/', '/']]
    if (!part) return acc
    return [...acc, [part, joinPath(acc.at(-1)[1], part)]]
  }, []))

  function sortBy(key) { sort = { key, up: sort.key === key ? !sort.up : true } }

  function pick(e, entry) {
    const name = entry.name
    if (e.shiftKey && anchor) {
      const names = shown.map((x) => x.name)
      const [a, b] = [names.indexOf(anchor), names.indexOf(name)].sort((x, y) => x - y)
      const range = names.slice(a, b + 1)
      selected = new Set((mac ? e.metaKey : e.ctrlKey) ? [...selected, ...range] : range)
      return
    }
    if (mac ? e.metaKey : e.ctrlKey) {
      const s = new Set(selected)
      s.has(name) ? s.delete(name) : s.add(name)
      selected = s
    } else selected = new Set([name])
    anchor = name
  }

  async function open(entry) {
    if (entry.dir) return load(joinPath(dir, entry.name))
    const f = await run(() => Go.OpenServerFile(place, joinPath(dir, entry.name)))
    if (f && f !== true) toast(`${entry.name} is open. Changes go back to the server when you save.`)
  }

  async function newFolder() {
    let name = 'New folder'
    for (let i = 2; entries.some((e) => e.name === name); i++) name = `New folder ${i}`
    const made = await run(() => Go.MakeServerFolder(place, dir, name))
    if (typeof made !== 'string') return
    await load(dir)
    selected = new Set([made])
    startRename(made)
  }

  async function startRename(name = chosen[0]?.name) {
    if (!name) return
    renaming = name
    newName = name
    await tick()
    const input = list?.querySelector('[data-rename]')
    input?.focus()
    const dot = name.lastIndexOf('.')
    input?.setSelectionRange(0, dot > 0 && !entries.find((e) => e.name === name)?.dir ? dot : name.length)
  }
  async function finishRename(save) {
    const from = renaming
    if (!from) return
    renaming = ''
    if (!save || !newName.trim() || newName === from) return list?.focus()
    if (entries.some((e) => e.name === newName.trim())) { toast(`${newName.trim()} is here already`, 'err'); return list?.focus() }
    const name = await run(() => Go.RenameServerEntry(place, joinPath(dir, from), newName))
    if (typeof name === 'string') { await load(dir); selected = new Set([name]); anchor = name }
    list?.focus()
  }

  async function remove() {
    if (!chosen.length) return
    const what = chosen.length === 1 ? chosen[0].name : `${chosen.length} items`
    if (!(await ask({ title: `Delete ${what}?`, danger: true, confirmText: 'Delete', message: 'It is deleted from the server for good. Folders are deleted with everything in them.' }))) return list?.focus()
    if (await transfer({ kind: 'delete', from: place, paths: chosen.map((e) => joinPath(dir, e.name)), to: place, dir })) selected = new Set()
    list?.focus()
  }

  function copy(op) {
    if (!chosen.length) return
    clip.op = op
    clip.place = place
    clip.paths = chosen.map((e) => joinPath(dir, e.name))
    clip.at = Date.now()
    const what = chosen.length === 1 ? chosen[0].name : `${chosen.length} items`
    toast(op === 'cut' ? `${what} cut. Paste with ${mod}V.` : `${what} copied. Paste with ${mod}V.`)
  }

  async function paste() {
    if (clip.paths.length) {
      const req = { kind: clip.op === 'cut' ? 'move' : 'copy', from: clip.place, paths: [...clip.paths], to: place, dir }
      if (await transfer(req) && clip.op === 'cut') { clip.paths = []; clip.op = '' }
      return
    }
    const files = (await Go.ClipboardFiles().catch(() => [])) ?? []
    if (files.length) upload(files, dir)
    else toast('Nothing to paste. Copy files here or in your file manager first.')
  }

  function upload(paths, to = dir) {
    if (paths?.length) transfer({ kind: 'copy', from: 'local', paths, to: place, dir: to })
  }
  async function chooseUpload(folder) {
    const paths = await run(() => Go.ChooseUploads(folder))
    if (Array.isArray(paths)) upload(paths)
  }
  async function download() {
    const items = chosen.length ? chosen : []
    if (!items.length) return
    const to = await run(() => Go.ChooseDownloadFolder())
    if (typeof to === 'string') transfer({ kind: 'copy', from: place, paths: items.map((e) => joinPath(dir, e.name)), to: 'local', dir: to })
  }

  function step(by, extend) {
    if (!shown.length) return
    const names = shown.map((e) => e.name)
    const last = anchor && selected.has(anchor) ? names.indexOf(anchor) : by > 0 ? -1 : names.length
    const next = names[Math.max(0, Math.min(names.length - 1, last + by))]
    selected = extend ? new Set([...selected, next]) : new Set([next])
    anchor = next
    list?.querySelector(`[data-name="${CSS.escape(next)}"]`)?.scrollIntoView({ block: 'nearest' })
  }

  function key(e) {
    if (renaming || app.dialog || app.sheet) return
    const cmd = mac ? e.metaKey : e.ctrlKey
    const k = e.key
    const lower = k.toLowerCase()
    let done = true
    if (cmd && lower === 'a') selected = new Set(entries.map((x) => x.name))
    else if (cmd && lower === 'c') copy('copy')
    else if (cmd && lower === 'x') copy('cut')
    else if (cmd && lower === 'v') paste()
    else if (cmd && e.shiftKey && lower === 'n') newFolder()
    else if (cmd && lower === 'r' || k === 'F5') load(dir, true)
    else if (cmd && lower === 'd' && !mac) download()
    else if (mac && e.metaKey && k === 'Backspace') remove()
    else if (!mac && k === 'Delete') remove()
    else if (mac && k === 'Enter' && !e.metaKey) startRename()
    else if (!mac && k === 'F2') startRename()
    else if ((mac && e.metaKey && (k === 'ArrowDown' || lower === 'o')) || (!mac && k === 'Enter')) { if (chosen.length === 1) open(chosen[0]) }
    else if ((mac && e.metaKey && k === 'ArrowUp') || (!mac && e.altKey && k === 'ArrowUp') || (!mac && k === 'Backspace')) { if (dir !== '/') load(parentPath(dir)) }
    else if (k === 'ArrowDown') step(1, e.shiftKey)
    else if (k === 'ArrowUp') step(-1, e.shiftKey)
    else if (k === 'Home') step(-shown.length, e.shiftKey)
    else if (k === 'End') step(shown.length, e.shiftKey)
    else if (k === 'Escape') { if (selected.size) selected = new Set(); else back() }
    else done = false
    if (done) { e.preventDefault(); e.stopPropagation() }
  }

  let dragging = []
  let target = ''
  const windows = !window.espcryptWeb && /Windows/.test(navigator.userAgent)
  function moveTo(to, copy) {
    const paths = dragging.filter((p) => p !== to && parentPath(p) !== to)
    dragging = []
    dropOn = ''
    target = ''
    if (to && paths.length) transfer({ kind: copy ? 'copy' : 'move', from: place, paths, to: place, dir: to })
  }
  async function dragStart(e, entry) {
    if (!selected.has(entry.name)) selected = new Set([entry.name])
    dragging = chosen.map((x) => joinPath(dir, x.name))
    target = ''
    if (!windows) {
      e.dataTransfer.effectAllowed = 'copyMove'
      e.dataTransfer.setData('text/plain', dragging.join('\n'))
      return
    }
    // A native drag, so the files can also be dropped in Explorer or on the desktop.
    e.preventDefault()
    const names = chosen.length === 1 ? chosen[0].name : `${chosen.length} items`
    const r = await Go.DragOutFiles(place, dragging).catch((err) => ({ error: String(err?.message ?? err) }))
    if (r?.inside) return moveTo(target, r.copy)
    dragging = []
    dropOn = ''
    if (r?.error) toast(cleanError(r.error), 'err')
    else if (r?.done) toast(`${names} copied to your computer`)
  }
  function dropInto(e, to) {
    e.preventDefault()
    if (!windows) moveTo(to, mac ? e.altKey : e.ctrlKey)
  }
  function over(e, name, to) {
    if (!dragging.length || dragging.includes(to)) { target = ''; dropOn = ''; return }
    e.preventDefault()
    dropOn = name
    target = to
  }

  const when = (unix) => (unix ? new Date(unix * 1000).toLocaleString(undefined, { dateStyle: 'medium', timeStyle: 'short' }) : '')
  const tips = mac
    ? '⌘A all · ⌘C copy · ⌘X cut · ⌘V paste · Return rename · ⌘⌫ delete · ⌘↓ open · ⌘↑ up · ⇧⌘N new folder'
    : 'Ctrl+A all · Ctrl+C copy · Ctrl+X cut · Ctrl+V paste · F2 rename · Delete · Enter open · Alt+↑ up · Ctrl+Shift+N new folder · Ctrl+D download'
</script>

<section class="flex min-h-[420px] flex-col overflow-hidden card">
  <div class="flex shrink-0 flex-wrap items-center gap-1.5 border-b border-line p-2">
    <button type="button" class="btn btn-icon" title="Back to the server" onclick={back}><Icon name="back" /></button>
    <span class="min-w-0 font-medium">{title}</span>
    <nav class="flex min-w-0 flex-1 items-center gap-0.5 overflow-x-auto text-[12px] text-mute">
      {#each crumbs as [label, path], i}
        {#if i > 1}<span class="text-faint">/</span>{/if}
        <button type="button" class="shrink-0 rounded-sm px-1 py-0.5 hover:bg-raised hover:text-ink {dropOn === path ? 'bg-accent/15' : ''}" ondragover={(e) => over(e, path, path)} ondragleave={() => (dropOn = '')} ondrop={(e) => dropInto(e, path)} onclick={() => load(path)}>{label}</button>
      {/each}
    </nav>
    <button type="button" class="btn btn-icon" title="New folder ({mac ? '⇧⌘N' : 'Ctrl+Shift+N'})" onclick={newFolder}><Icon name="plus" /></button>
    <button type="button" class="btn btn-icon" title="Upload files" onclick={() => chooseUpload(false)}><Icon name="upload" /></button>
    <button type="button" class="btn btn-icon" title="Upload a folder" onclick={() => chooseUpload(true)}><Icon name="folder" /></button>
    <button type="button" class="btn btn-icon" title="Download the selection" disabled={!chosen.length} onclick={download}><Icon name="download" /></button>
    <button type="button" class="btn btn-icon" title="Rename ({mac ? 'Return' : 'F2'})" disabled={chosen.length !== 1} onclick={() => startRename()}><Icon name="edit" /></button>
    <button type="button" class="btn btn-icon" title="Delete" disabled={!chosen.length} onclick={remove}><Icon name="trash" /></button>
    <button type="button" class="btn btn-icon" title="Refresh" onclick={() => load(dir, true)}>{#if loading}<Spinner class="h-3.5 w-3.5" />{:else}<Icon name="refresh" />{/if}</button>
  </div>

  <div class="grid shrink-0 grid-cols-[1fr_90px_150px] gap-2 border-b border-line px-3 py-1 text-[11.5px] text-mute">
    {#each [['name', 'Name'], ['size', 'Size'], ['modified', 'Changed']] as [k, label]}
      <button type="button" class="text-left hover:text-ink {k !== 'name' ? 'text-right' : ''}" onclick={() => sortBy(k)}>{label}{sort.key === k ? (sort.up ? ' ↑' : ' ↓') : ''}</button>
    {/each}
  </div>

  <div bind:this={list} class="min-h-0 flex-1 overflow-y-auto outline-none" style="--wails-drop-target:drop" tabindex="0" role="listbox" aria-multiselectable="true" aria-label="Files" onkeydown={key} ondragover={(e) => { if (e.target === list) { dropOn = ''; target = '' } }} onclick={(e) => { if (e.target === list) selected = new Set() }}>
    {#if error}
      <div class="note note-warn m-3 flex items-center gap-2"><span class="min-w-0 flex-1">{error}</span><button type="button" class="btn h-7" onclick={() => load(dir)}>Try again</button></div>
    {/if}
    {#if dir !== '/' && !error}
      <div class="grid grid-cols-[1fr_90px_150px] gap-2 px-3 py-1 text-[13px] text-mute {dropOn === '..' ? 'bg-accent/15' : 'hover:bg-raised'}" role="option" aria-selected="false" tabindex="-1" ondblclick={() => load(parentPath(dir))} ondragover={(e) => over(e, '..', parentPath(dir))} ondragleave={() => (dropOn = '')} ondrop={(e) => dropInto(e, parentPath(dir))}><span class="flex items-center gap-2"><Icon name="back" class="h-3.5 w-3.5" /> ..</span><span></span><span></span></div>
    {/if}
    {#each shown as e (e.name)}
      {@const on = selected.has(e.name)}
      {@const faded = clip.op === 'cut' && clip.place === place && clip.paths.includes(joinPath(dir, e.name))}
      <div data-name={e.name} data-folder={e.dir ? e.name : undefined} class="grid cursor-default grid-cols-[1fr_90px_150px] items-center gap-2 px-3 py-1 text-[13px] select-none {on ? 'bg-accent/15 text-ink' : 'hover:bg-raised'} {dropOn === e.name ? 'outline outline-1 outline-accent' : ''} {faded ? 'opacity-50' : ''}"
        role="option" aria-selected={on} tabindex="-1" draggable={!e.protected && renaming !== e.name}
        onclick={(ev) => { ev.stopPropagation(); pick(ev, e); list.focus() }} ondblclick={() => open(e)} onkeydown={key}
        ondragstart={(ev) => dragStart(ev, e)} ondragend={() => { if (!windows) { dragging = []; dropOn = '' } }}
        ondragover={(ev) => { if (e.dir) over(ev, e.name, joinPath(dir, e.name)); else { dropOn = ''; target = '' } }} ondragleave={() => (dropOn = '')} ondrop={(ev) => dropInto(ev, joinPath(dir, e.name))}>
        <span class="flex min-w-0 items-center gap-2">
          <Icon name={e.dir ? 'folder' : 'file'} class="h-3.5 w-3.5 shrink-0 {e.dir ? 'text-accent' : 'text-mute'}" />
          {#if renaming === e.name}
            <input data-rename class="input !h-6 min-w-0 flex-1 text-[12.5px]" bind:value={newName} onkeydown={(ev) => { ev.stopPropagation(); if (ev.key === 'Enter') { ev.preventDefault(); finishRename(true) } else if (ev.key === 'Escape') { ev.preventDefault(); finishRename(false) } }} onblur={() => finishRename(true)} onclick={(ev) => ev.stopPropagation()} />
          {:else}
            <span class="truncate">{e.name}</span>{#if e.link}<span class="hint">link</span>{/if}{#if e.protected}<Icon name="lock" class="h-3 w-3 text-faint" />{/if}
          {/if}
        </span>
        <span class="text-right text-[12px] text-mute tabular-nums">{e.dir ? '' : fmtBytes(e.size)}</span>
        <span class="text-right text-[12px] text-mute">{when(e.modified)}</span>
      </div>
    {/each}
    {#if !loading && !error && !entries.length}<p class="hint px-3 py-8 text-center">Empty folder. Drop files here, or paste them with {mod}V.</p>{/if}
  </div>

  <div class="flex shrink-0 items-center gap-2 border-t border-line px-3 py-1.5 text-[11.5px] text-mute">
    <span class="shrink-0">{chosen.length ? `${chosen.length} of ${entries.length} selected` : `${entries.length} item${entries.length === 1 ? '' : 's'}`}{chosen.some((e) => !e.dir) ? ' · ' + fmtBytes(chosen.reduce((n, e) => n + (e.dir ? 0 : e.size), 0)) : ''}</span>
    <span class="min-w-0 flex-1 truncate text-right" title={tips}>{tips}</span>
  </div>
</section>
