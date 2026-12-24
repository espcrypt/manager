<script>
  // A size in whole GB. The slider goes up faster further to the right, so that
  // 5 GB and 2 TB can both be chosen; the box next to it takes an exact number.
  let { value = $bindable(), min = 1, max, disabled = false, label = 'Size' } = $props()

  const clamp = (n) => Math.min(max, Math.max(min, Math.round(n) || min))
  const at = (n) => (max > min ? Math.round((Math.log(clamp(n) / min) / Math.log(max / min)) * 1000) : 0)
  let place = $derived(at(value))
  $effect(() => { if (value !== clamp(value)) value = clamp(value) })
</script>

<div class="field"><span>{label}</span>
  <div class="flex items-center gap-3">
    <input type="range" class="min-w-0 flex-1" min="0" max="1000" style="--fill: {place / 10}%" aria-label={label} aria-valuetext="{value} GB" {disabled}
      value={place} oninput={(e) => (value = clamp(min * (max / min) ** (e.currentTarget.value / 1000)))} />
    <input type="number" class="input !w-24 text-right tabular-nums" {min} {max} step="1" aria-label="{label} in GB" {disabled}
      {value} onchange={(e) => { value = clamp(+e.currentTarget.value); e.currentTarget.value = value }} />
    <span class="text-[13px] text-mute">GB</span>
  </div>
</div>
