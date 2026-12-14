<script>
  import Icon from './Icon.svelte'
  let { icon, title, sub = '', value = '', tone = '', onclick = null, disabled = false, right } = $props()
</script>

{#snippet body()}
  {#if icon}<span class="mark"><Icon name={icon} /></span>{/if}
  <span class="min-w-0 flex-1">
    <span class="title block">{title}</span>
    {#if sub}<span class="sub block {tone}">{sub}</span>{/if}
  </span>
  {#if value}<span class="max-w-[45%] shrink-0 truncate text-[12px] text-mute">{value}</span>{/if}
{/snippet}

{#if onclick}
  <button type="button" class="item item-press disabled:opacity-40" {disabled} {onclick}>
    {@render body()}
    {#if right}{@render right()}{/if}
    <Icon name="chevron" class="h-3.5 w-3.5 shrink-0 text-faint" />
  </button>
{:else}
  <div class="item">
    {@render body()}
    {#if right}{@render right()}{/if}
  </div>
{/if}
