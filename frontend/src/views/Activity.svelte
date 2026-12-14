<script>
  import { app, Go, run } from '../lib/store.svelte.js'
  import Screen from '../lib/ui/Screen.svelte'

  let { back } = $props()
  let problems = $state(false)
  let rows = $derived(app.logs.filter((l) => (problems ? l.level === 'warn' || l.level === 'error' : l.level !== 'debug')).slice().reverse())
  const copy = () => run(() => Go.CopyText(app.logs.map((l) => `${l.time} [${l.level}] ${l.msg}`).join('\n')), 'Activity copied')
  async function clear() {
    await Go.ClearLogs()
    app.logs = []
  }
</script>

{#snippet action()}
  <button type="button" class="btn btn-quiet h-7" onclick={copy}>Copy</button>
  <button type="button" class="btn btn-quiet h-7" onclick={clear}>Clear</button>
{/snippet}

<Screen title="Activity" {back} {action}>
  <div class="seg mx-3 my-2.5">
    <button type="button" aria-pressed={!problems} onclick={() => (problems = false)}>Everything</button>
    <button type="button" aria-pressed={problems} onclick={() => (problems = true)}>Problems</button>
  </div>
  {#if rows.length}
    <div class="group selectable">
      {#each rows as l}
        <div class="px-3 py-1.5">
          <div class="text-[12px] break-words {l.level === 'error' ? 'text-bad' : l.level === 'warn' ? 'text-warn' : 'text-text'}">{l.msg}</div>
          <div class="text-[10px] text-faint tabular-nums">{l.time}</div>
        </div>
      {/each}
    </div>
  {:else}
    <p class="hint py-8 text-center">{problems ? 'No problems.' : 'Nothing yet.'}</p>
  {/if}
</Screen>
