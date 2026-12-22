<script>
  let { checked = false, label, hint = '', disabled = false, onchange } = $props()
</script>

<button type="button" role="switch" aria-checked={checked} {disabled} class="item item-press disabled:opacity-40" onclick={() => onchange?.(!checked)}>
  <span class="min-w-0 flex-1">
    <span class="block text-[13.5px] font-medium text-ink">{label}</span>
    {#if hint}<span class="block mt-px text-[12px] leading-[1.4] text-mute">{hint}</span>{/if}
  </span>
  <span class="relative h-5 w-9 shrink-0 rounded-full transition-colors {checked ? 'bg-accent' : 'bg-edge'}">
    <span class="absolute top-0.5 h-4 w-4 rounded-full shadow-sm shadow-black/50 transition-all duration-150 {checked ? 'left-[18px] bg-white' : 'left-0.5 bg-[#c9c9d2]'}"></span>
  </span>
</button>
