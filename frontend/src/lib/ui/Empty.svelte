<script>
  import Icon from './Icon.svelte'
  let { icon, title, text = '', children } = $props()
</script>

<div class="flex flex-col items-center px-8 py-14 text-center">
  <span class="grid h-14 w-14 place-items-center rounded-2xl bg-accent/10 text-accent"><Icon name={icon} class="h-6 w-6" /></span>
  <p class="mt-4 text-[15px] font-semibold text-ink">{title}</p>
  {#if text}<p class="mt-1 max-w-sm text-[13px] leading-relaxed text-mute">{text}</p>{/if}
  {#if children}<div class="mt-4 flex flex-wrap justify-center gap-2">{@render children()}</div>{/if}
</div>
