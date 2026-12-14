<script>
  import Icon from './Icon.svelte'
  import Spinner from './Spinner.svelte'
  let { title, back, busy = false, action, children } = $props()
  function key(e) {
    if (e.key === 'Escape' && !e.defaultPrevented && !document.querySelector('[data-sheet], [role=menu]')) back()
  }
</script>

<svelte:window onkeydown={key} />

<div class="flex shrink-0 items-center gap-1.5 px-2.5 pt-2.5 pb-1.5">
  <button type="button" class="btn btn-icon" title="Back (Esc)" onclick={back}><Icon name="back" /></button>
  <h1 class="text-[15px] leading-5 font-semibold text-ink">{title}</h1>
  {#if busy}<Spinner class="ml-1 h-3 w-3 text-mute" />{/if}
  {#if action}<div class="ml-auto">{@render action()}</div>{/if}
</div>
<div class="min-h-0 flex-1 overflow-y-auto pb-4">{@render children()}</div>
