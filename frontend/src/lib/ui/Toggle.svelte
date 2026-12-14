<script>
  let { checked = false, label, hint = '', disabled = false, onchange } = $props()
</script>

<button type="button" role="switch" aria-checked={checked} {disabled} class="item item-press disabled:opacity-40" onclick={() => onchange?.(!checked)}>
  <span class="min-w-0 flex-1">
    <span class="block text-[13px] text-ink">{label}</span>
    {#if hint}<span class="block text-[11.5px] text-mute">{hint}</span>{/if}
  </span>
  <span class="relative h-[18px] w-8 shrink-0 rounded-xs transition-colors {checked ? 'bg-accent' : 'bg-edge'}">
    <span class="absolute top-0.5 h-[14px] w-[14px] rounded-[3px] transition-all {checked ? 'left-[16px] bg-white' : 'left-0.5 bg-mute'}"></span>
  </span>
</button>
