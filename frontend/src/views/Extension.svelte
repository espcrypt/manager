<script>
  // The browsers there is an extension for, and what is left to do in one after
  // the app did its part.
  import { onMount } from 'svelte'
  import { app, Go, run } from '../lib/store.svelte.js'
  import Spinner from '../lib/ui/Spinner.svelte'
  import { tr } from '../lib/i18n.js'

  let { done = () => {}, class: cls = '' } = $props()
  let browsers = $state([])
  let busy = $state('')
  let steps = $state({ id: '', list: [] })

  onMount(async () => { browsers = (await Go.GetExtensionBrowsers()) ?? [] })

  async function install(id) {
    busy = id
    const left = await run(() => Go.InstallExtension(id))
    busy = ''
    if (!left) return
    steps = { id, list: left.steps ?? [] }
    if (left.folder) app.sheet = { type: 'extension', folder: left.folder }
    done()
  }
</script>

<div class="group text-left {cls}">
  {#each browsers as b (b.id)}
    <div>
      <div class="item">
        <span class="min-w-0 flex-1">
          <span class="title block">{b.name}</span>
          {#if !b.found}<span class="sub block">Not found on this computer</span>{/if}
        </span>
        <button type="button" class="btn h-7" disabled={!!busy} aria-label="Add to {b.name}" onclick={() => install(b.id)}>{#if busy === b.id}<Spinner class="h-3 w-3" />{/if}Add</button>
      </div>
      {#if steps.id === b.id && steps.list.length}
        <ol class="list-decimal space-y-1.5 pr-4 pb-3 pl-9 text-[13px] text-mute" role="status">
          {#each steps.list as step}<li>{tr(step)}</li>{/each}
        </ol>
      {/if}
    </div>
  {/each}
</div>
