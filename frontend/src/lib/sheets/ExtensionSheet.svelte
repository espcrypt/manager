<script>
  // Loading the extension by hand, for as long as the store does not have it.
  import { app, Go, run } from '../store.svelte.js'
  import Sheet from '../ui/Sheet.svelte'
  import Icon from '../ui/Icon.svelte'

  const { folder } = app.sheet
  const mac = /Mac/.test(navigator.userAgent)
  const paste = mac ? '⌘V' : 'Ctrl+V'
  const close = () => { app.sheet = null }
</script>

{#snippet step(n, title)}
  <span class="grid h-6 w-6 shrink-0 place-items-center rounded-full bg-accent/15 text-[12.5px] font-semibold text-accent">{n}</span>
  <p class="title pt-0.5">{title}</p>
{/snippet}

<Sheet title="Add espcrypt to your browser" onclose={close}>
  <p class="hint">You do this once. It takes about a minute.</p>
  <ol class="space-y-4">
    <li class="space-y-2">
      <div class="flex gap-3">{@render step(1, 'Go to the extensions page')}</div>
      <div class="space-y-2 pl-9">
        <button type="button" class="btn btn-primary" data-focus onclick={() => run(() => Go.OpenExtensionsPage(), 'Address copied')}><Icon name="external" /> Open my browser</button>
        <p class="hint">Click the address bar, press <b class="text-ink">{paste}</b> and then Enter. The address <span class="font-mono text-ink">chrome://extensions</span> is already copied.</p>
      </div>
    </li>
    <li class="space-y-1">
      <div class="flex gap-3">{@render step(2, 'Turn on Developer mode')}</div>
      <p class="hint pl-9">The switch is at the top right of that page. In Edge it is on the left.</p>
    </li>
    <li class="space-y-2">
      <div class="flex gap-3">{@render step(3, 'Load espcrypt')}</div>
      <div class="space-y-2 pl-9">
        <button type="button" class="btn" onclick={() => run(() => Go.CopyText(folder), 'Folder copied')}><Icon name="copy" /> Copy the folder</button>
        <p class="hint">Then click <b class="text-ink">Load unpacked</b> on the page. {#if mac}Press <b class="text-ink">⇧⌘G</b>, then <b class="text-ink">⌘V</b> and Enter, and click Select.{:else}Click the box at the bottom of the window, press <b class="text-ink">Ctrl+V</b> and click Select Folder.{/if}</p>
      </div>
    </li>
  </ol>
  <p class="hint">Done? The purple espcrypt icon is behind the puzzle piece at the top of your browser.</p>
  {#snippet footer()}
    <button type="button" class="btn" onclick={close}>Done</button>
  {/snippet}
</Sheet>
