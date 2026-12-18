<script>
  import { BRANDS, brandColor } from '../brands.js'
  let { slug, class: cls = 'h-4 w-4' } = $props()
  let brand = $derived(BRANDS[slug])
</script>

{#if brand?.img}
  <img class="{cls} rounded-[3px] object-contain" src={brand.img} alt="" />
{:else if brand}
  <svg class={cls} viewBox="0 0 24 24" fill={brandColor(slug)} aria-hidden="true"><path d={brand.p} /></svg>
{/if}
