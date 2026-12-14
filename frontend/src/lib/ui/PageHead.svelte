<script>
  let { title, sub = '', children } = $props()
</script>

<header class="flex shrink-0 items-center gap-2 px-4 pt-2.5 pb-1.5">
  <div class="min-w-0 flex-1">
    <h1 class="truncate text-[15px] leading-5 font-semibold text-ink">{title}</h1>
    {#if sub}<p class="truncate text-[11.5px] text-mute">{sub}</p>{/if}
  </div>
  {#if children}{@render children()}{/if}
</header>
