<script>
  // What the window of the app does by itself and a browser does not: choosing
  // files on the computer where espcrypt runs, questions, and the screen of a
  // virtual machine. Only used with espcrypt --web.
  import { onMount } from 'svelte'
  import { EventsOn } from '../../../wailsjs/runtime/runtime.js'
  import { toast, cleanError, fmtBytes } from '../store.svelte.js'
  import Sheet from '../ui/Sheet.svelte'
  import Icon from '../ui/Icon.svelte'
  import Spinner from '../ui/Spinner.svelte'
  import { tr } from '../i18n.js'

  const web = window.espcryptWeb
  let list = $state([])
  let screen = $state(null)
  let lost = $state(false)
  let sending = $state('')
  let ask = $derived(list[0])

  let at = $state(null)
  let picked = $state([])
  let name = $state('')
  let error = $state('')
  let loading = $state(false)
  let busy = $state(false)
  let chooser = $state()

  async function open(path) {
    loading = true
    error = ''
    try {
      at = await web.folder(ask.id, path)
      picked = []
    } catch (e) {
      // The folder it starts in may be gone.
      if (!at && path) return open('')
      error = tr(String(e))
    } finally {
      loading = false
    }
  }

  let shown = ''
  $effect(() => {
    if (!ask || ask.id === shown) return
    shown = ask.id
    at = null
    picked = []
    error = ''
    name = ask.name ?? ''
    if (ask.kind !== 'ask') open(ask.folder ?? '')
  })

  onMount(() => {
    const offs = [
      EventsOn('web:dialog', (d) => { if (!list.some((x) => x.id === d.id)) list = [...list, d] }),
      EventsOn('web:answered', (id) => { list = list.filter((d) => d.id !== id) }),
      EventsOn('web:screen', (s) => { screen = s }),
      EventsOn('web:notify', (text) => toast(text)),
      EventsOn('web:lost', (v) => { lost = v; if (v) list = [] }),
      EventsOn('web:upload', (file) => { sending = file }),
    ]
    const close = (e) => { if (e.origin === location.origin && e.data === 'espcrypt:close-screen') screen = null }
    window.addEventListener('message', close)
    return () => { for (const off of offs) off(); window.removeEventListener('message', close) }
  })

  async function answer(a) {
    const { id } = ask
    busy = true
    try {
      await web.answer(id, a)
      list = list.filter((d) => d.id !== id)
    } catch (e) {
      error = cleanError(e)
    } finally {
      busy = false
    }
  }
  const cancel = () => answer(ask.kind === 'ask' ? { button: ask.buttons.at(-1) } : {})

  function press(e, entry) {
    if (entry.folder) return open(entry.path)
    if (ask.kind === 'save') { name = entry.name; return }
    if (ask.kind === 'files' && (e.ctrlKey || e.metaKey)) picked = picked.includes(entry.path) ? picked.filter((p) => p !== entry.path) : [...picked, entry.path]
    else picked = [entry.path]
  }
  const joined = (folder, file) => folder + (folder.endsWith(at.separator) ? '' : at.separator) + file

  function done() {
    if (ask.kind === 'ask') return
    if (ask.kind === 'folder') return at?.path && answer({ paths: [at.path] })
    if (ask.kind === 'save') {
      const file = name.trim()
      if (!file || !at?.path) return
      if (/[\\/]/.test(file)) { error = 'Give only the name of the file'; return }
      if (at.entries.some((x) => x.name.toLowerCase() === file.toLowerCase())) { error = `There already is a ${file} here. Choose another name.`; return }
      return answer({ paths: [joined(at.path, file)] })
    }
    if (picked.length) answer({ paths: picked })
  }

  async function send(e) {
    const files = [...e.currentTarget.files]
    if (!files.length) return
    busy = true
    error = ''
    try {
      const paths = []
      for (const f of files) paths.push(await web.upload(f))
      await answer({ paths })
    } catch (err) {
      error = cleanError(err)
    } finally {
      busy = false
    }
  }
  let ready = $derived(ask?.kind === 'folder' ? !!at?.path : ask?.kind === 'save' ? !!name.trim() && !!at?.path : picked.length > 0)
</script>

{#if ask?.kind === 'ask'}
  <Sheet title={tr(ask.title)} onclose={cancel} z="z-50">
    <p class="whitespace-pre-line text-text">{tr(ask.message)}</p>
    {#if error}<p class="text-bad" role="alert">{error}</p>{/if}
    {#snippet footer()}
      {#each [...ask.buttons].reverse() as b, i (b)}<button type="button" class="btn {i ? 'btn-primary' : ''}" disabled={busy} onclick={() => answer({ button: b })}>{tr(b)}</button>{/each}
    {/snippet}
  </Sheet>
{:else if ask}
  <Sheet title={tr(ask.title)} onclose={cancel} onsubmit={done} z="z-50">
    {#if ask.copy}
      {#if ask.kind === 'save'}
        <button type="button" class="btn w-full" disabled={busy} onclick={() => answer({ download: true })}><Icon name="download" /> Download to this device</button>
      {:else}
        <input bind:this={chooser} type="file" class="hidden" multiple={ask.kind === 'files'} onchange={send} />
        <button type="button" class="btn w-full" disabled={busy} onclick={() => chooser.click()}>{#if busy}<Spinner class="h-3.5 w-3.5" />{:else}<Icon name="upload" />{/if} Choose from this device</button>
      {/if}
    {/if}
    <p class="hint">{ask.copy ? 'Or on the computer where espcrypt runs:' : 'On the computer where espcrypt runs:'}</p>
    <div class="flex items-center gap-2">
      <button type="button" class="btn btn-icon" title="Up" aria-label="Up" disabled={loading || !at?.path || at.top} onclick={() => open(at.parent)}><Icon name="up" /></button>
      <span class="selectable min-w-0 flex-1 truncate text-[12.5px] text-mute" title={at?.path}>{at ? at.path || 'This computer' : ''}</span>
      {#if loading}<Spinner class="h-3.5 w-3.5" />{/if}
    </div>
    <div class="h-[260px] overflow-y-auto rounded-md border border-line bg-bg p-1" role="listbox" aria-label="Files" aria-multiselectable={ask.kind === 'files'} tabindex="-1">
      {#each at?.entries ?? [] as e (e.path)}
        <button type="button" role="option" aria-selected={picked.includes(e.path)} class="flex w-full items-center gap-2 rounded-sm px-2 py-1.5 text-left {picked.includes(e.path) ? 'bg-accent/20 text-ink' : 'hover:bg-[#ffffff0a]'}" onclick={(ev) => press(ev, e)} ondblclick={() => !e.folder && ask.kind !== 'save' && done()}>
          <Icon name={e.folder ? 'folder' : 'file'} class="h-4 w-4 shrink-0 {e.folder ? 'text-accent' : 'text-mute'}" />
          <span class="min-w-0 flex-1 truncate">{e.name}</span>
          {#if !e.folder}<span class="shrink-0 text-[11.5px] text-faint">{fmtBytes(e.size)}</span>{/if}
        </button>
      {:else}
        {#if at && !loading}<p class="hint p-3 text-center">Nothing here</p>{/if}
      {/each}
    </div>
    {#if ask.kind === 'save'}<label class="block"><span class="hint">Name</span><input class="input mt-1 w-full" bind:value={name} spellcheck="false" /></label>{/if}
    {#if error}<p class="text-bad" role="alert">{error}</p>{/if}
    {#snippet footer()}
      <button type="button" class="btn" onclick={cancel}>Cancel</button>
      <button type="submit" class="btn btn-primary" disabled={!ready || busy}>{ask.kind === 'save' ? 'Save here' : ask.kind === 'folder' ? 'Use this folder' : 'Choose'}</button>
    {/snippet}
  </Sheet>
{/if}

{#if screen}
  <iframe class="fixed inset-0 z-[60] h-full w-full border-0 bg-black" title={screen.name} allow="fullscreen; clipboard-read" src={'/?screen=' + encodeURIComponent(screen.token) + '&language=' + document.documentElement.lang + '&name=' + encodeURIComponent(screen.name)}></iframe>
{/if}

{#if lost || sending}
  <div class="fixed bottom-4 left-1/2 z-[65] flex -translate-x-1/2 items-center gap-2 rounded-lg border border-edge bg-raised px-4 py-2 text-ink shadow-2xl" role="status">
    <Spinner class="h-3.5 w-3.5" /> {lost ? 'espcrypt does not answer; trying again' : `Sending ${sending}…`}
  </div>
{/if}
