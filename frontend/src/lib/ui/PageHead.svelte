<script>
  let { title, sub = '', children } = $props()
</script>

<header style="--wails-draggable:drag" class="flex shrink-0 flex-wrap items-center gap-2 px-6 pt-5 pb-3.5">
  <div class="min-w-36 flex-1">
    <h1 class="truncate text-[20px] leading-7 font-semibold tracking-[-0.01em] text-ink">{title}</h1>
    {#if sub}<p class="truncate text-[12.5px] text-mute">{sub}</p>{/if}
  </div>
  {#if children}{@render children()}{/if}
</header>
