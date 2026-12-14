<script>
  import Icon from './Icon.svelte'
  let { label, open = $bindable(false) } = $props()
</script>

<button type="button" class="flex w-full items-center gap-2 rounded-sm py-1.5 text-left text-[12px] text-mute hover:text-ink" aria-expanded={open} onclick={() => (open = !open)}>
  <Icon name="chevron" class="h-4 w-4 transition-transform {open ? 'rotate-90' : ''}" />
  {label}
</button>
