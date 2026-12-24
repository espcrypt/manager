<script>
  import { app, go } from '../store.svelte.js'
  import Icon from './Icon.svelte'
  import Spinner from './Spinner.svelte'
  import { tr } from '../i18n.js'
  let { searching = false } = $props()
  let problem = $derived(searching && !app.search.connecting ? app.search.problem ?? '' : '')
  let title = $derived(!searching ? 'Not connected' : problem === 'blocked' ? 'Local network is blocked' : problem === 'silent' ? 'No answer on Wi-Fi' : problem ? 'Wi-Fi is not working well' : app.search.connecting ? 'Connecting…' : 'Checking Wi-Fi…')
</script>

<div class="flex min-h-0 flex-1 flex-col items-center justify-center px-8 pb-10 text-center" role="status" aria-live="polite">
  <span class="relative grid h-16 w-16 place-items-center rounded-2xl bg-accent/10 text-accent">
    <Icon name="usb" class="h-7 w-7" />
    {#if searching}<span class="absolute -right-1.5 -bottom-1.5 grid h-7 w-7 place-items-center rounded-full bg-bg"><Spinner class="h-4 w-4 text-accent" /></span>{/if}
  </span>
  <h1 class="mt-4 text-[17px] font-semibold text-ink">{title}</h1>
  <p class="mt-1 max-w-xs text-[13px] text-mute">
    {#if problem === 'blocked'}Allow espcrypt in System Settings → Privacy &amp; Security → Local Network, then open the app again.
    {:else if problem === 'silent'}Still trying. Check that the espvault has power, Wi-Fi is on for it and this computer is on the same network.
    {:else if problem}{tr(problem)}
    {:else if searching}{app.search.connecting ? `Connecting to ${app.search.connecting}…` : `Looking for your ${app.search.paired > 1 ? `${app.search.paired} paired espvaults` : 'espvault'}. Or plug it in by USB.`}
    {:else}Plug in your espvault by USB. It connects by itself.{/if}
  </p>
  <button type="button" class="btn btn-primary mt-4 px-3" onclick={() => go('esp32')}><Icon name="chip" /> Go to firmware</button>
</div>
