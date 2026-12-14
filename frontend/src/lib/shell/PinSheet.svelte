<script>
  import { app } from '../store.svelte.js'
  import Sheet from '../ui/Sheet.svelte'
  import UnlockFields from './UnlockFields.svelte'

  function close(result) {
    const prompt = app.pinPrompt
    app.pinPrompt = null
    prompt?.resolve?.(result)
  }
  let device = $derived(app.pinPrompt?.deviceId ? app.devices.find((d) => d.id === app.pinPrompt.deviceId) : null)
  let done = $derived(app.pinPrompt?.deviceId ? !!device?.unlocked : !!app.status.pin?.verified)
  $effect(() => { if (app.pinPrompt && done) close(true) })
</script>

{#if app.pinPrompt}
  <Sheet title={`Unlock ${app.pinPrompt.label ?? 'your espvault'}`} z="z-40" onclose={() => close(false)}>
    {#if app.pinPrompt.reason}<p class="hint">{app.pinPrompt.reason}</p>{/if}
    <UnlockFields auto deviceId={app.pinPrompt.deviceId} label={app.pinPrompt.label} done={() => close(true)} />
  </Sheet>
{/if}
