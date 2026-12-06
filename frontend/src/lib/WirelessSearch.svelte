<script>
  // Shows what the app is looking for over Wi-Fi and Bluetooth: a spinner
  // while it searches or connects, and when the next search is due.
  import { app } from './store.svelte.js'
  let { compact = false } = $props()

  let now = $state(Date.now())
  $effect(() => {
    const t = setInterval(() => (now = Date.now()), 500)
    return () => clearInterval(t)
  })
  let s = $derived(app.search)
  let busy = $derived(s.wifi || s.ble || !!s.connecting)
  let text = $derived(
    s.connecting ? `Connecting to ${s.connecting}…`
    : s.wifi && s.ble ? 'Searching Wi-Fi and Bluetooth…'
    : s.wifi ? 'Searching Wi-Fi…'
    : s.ble ? 'Searching Bluetooth…'
    : s.next ? `Next search in ${Math.max(0, Math.ceil((s.next - now) / 1000))}s`
    : 'Searching…')
  let who = $derived(s.waiting.length === 1 ? s.waiting[0] : `${s.waiting.length} paired espvaults`)
</script>

{#if s.waiting.length || busy}
  <div class="flex items-center gap-2 text-[12px] {busy ? 'text-violet-300' : 'text-neutral-500'}" role="status" aria-live="polite">
    {#if busy}
      <span class="relative flex h-3 w-3 shrink-0">
        <span class="absolute inset-0 animate-ping rounded-full bg-violet-400/40"></span>
        <span class="absolute inset-0 animate-spin rounded-full border-[1.5px] border-violet-400/30 border-t-violet-300"></span>
      </span>
    {:else}
      <span class="h-1.5 w-1.5 shrink-0 rounded-full bg-neutral-600"></span>
    {/if}
    <span class="truncate">{text}{#if !compact && s.waiting.length && !s.connecting}<span class="text-neutral-500"> · looking for {who}</span>{/if}</span>
  </div>
{/if}
