<script>
  import { onMount } from 'svelte'
  import { Go, run } from '../store.svelte.js'
  import Spinner from './Spinner.svelte'

  let info = $state(null)
  let busy = $state(false)
  const load = () => Go.VCInfo().then((i) => (info = i)).catch(() => {})
  onMount(load)

  async function update() {
    busy = true
    await run(() => Go.VCInstall(), 'VeraCrypt is up to date')
    busy = false
    load()
  }
</script>

{#if info?.outdated}
  <div class="note note-warn mb-4 flex items-center gap-3">
    <span class="min-w-0 flex-1">This version of VeraCrypt has a fault on the Mac: a locked vault can stay readable, and macOS says there is a problem with the server “fuse-t”. The new version fixes both.</span>
    <button type="button" class="btn btn-primary" disabled={busy} onclick={update}>{#if busy}<Spinner class="h-3.5 w-3.5" />{/if}Update VeraCrypt</button>
  </div>
{/if}
