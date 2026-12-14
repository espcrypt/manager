<script>
  import { app } from '../store.svelte.js'
  import Sheet from '../ui/Sheet.svelte'

  let typed = $state('')
  const normalize = (s) => (s ?? '').normalize('NFC').replace(/[‘’]/g, "'").replace(/[“”]/g, '"').replace(/\s+/g, ' ').trim().toLowerCase()
  let ok = $derived(!app.dialog?.typeToConfirm || normalize(typed) === normalize(app.dialog.typeToConfirm))

  function close(result) {
    if (app.dialog && app.dialog.input !== undefined) result = result ? app.dialog.input : null
    app.dialog?.resolve(result)
    app.dialog = null
    typed = ''
  }
</script>

{#if app.dialog}
  <Sheet title={app.dialog.title} z="z-50" onclose={() => close(false)} onsubmit={() => { if (ok) close(true) }}>
    {#if app.dialog.message}<p class="leading-relaxed whitespace-pre-line">{app.dialog.message}</p>{/if}
    {#if app.dialog.input !== undefined}<input class="input" type={app.dialog.secret ? 'password' : 'text'} bind:value={app.dialog.input} />{/if}
    {#if app.dialog.typeToConfirm}
      <label class="field"><span>Type <b class="text-bad">{app.dialog.typeToConfirm}</b> to confirm</span>
        <input class="input" bind:value={typed} autocomplete="off" autocapitalize="off" autocorrect="off" spellcheck="false" /></label>
    {/if}
    {#snippet footer()}
      <button type="button" class="btn" onclick={() => close(false)}>Cancel</button>
      <button type="submit" class="btn {app.dialog?.danger ? 'btn-danger' : 'btn-primary'}" disabled={!ok}>{app.dialog?.confirmText}</button>
    {/snippet}
  </Sheet>
{/if}
