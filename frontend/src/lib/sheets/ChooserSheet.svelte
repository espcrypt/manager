<script>
  import { app } from '../store.svelte.js'
  import { tryOpen, openMachine } from '../vaults.js'
  import Sheet from '../ui/Sheet.svelte'

  const { path, password, choices, machine } = app.sheet
  let pick = $state(choices[0].id)
  const close = () => (app.sheet = null)
  function open() {
    close()
    if (machine) openMachine(path, +pick)
    else tryOpen(path, password, +pick)
  }
</script>

<Sheet title="Which keyfile opens it?" onclose={close} onsubmit={open}>
  <p class="hint break-all">{path.split(/[\\/]/).pop()}</p>
  <div class="-mx-5 divide-y divide-line border-y border-line">
    {#each choices as choice}
      <label class="item !px-5 item-press"><input type="radio" class="accent-accent" value={choice.id} bind:group={pick} /><span class="title">{choice.label}</span></label>
    {/each}
  </div>
  {#snippet footer()}
    <button type="button" class="btn" onclick={close}>Cancel</button>
    <button type="submit" class="btn btn-primary">{machine ? 'Open machine' : 'Open vault'}</button>
  {/snippet}
</Sheet>
