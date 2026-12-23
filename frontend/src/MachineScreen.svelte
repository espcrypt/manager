<script>
  import { onMount } from 'svelte'
  import RFB from '@novnc/novnc'
  import Icon from './lib/ui/Icon.svelte'
  import TitleBar from './lib/ui/TitleBar.svelte'
  import Spinner from './lib/ui/Spinner.svelte'
  import { typeText } from './lib/typeText.js'

  const Go = window.go.main.Screen
  let name = $state('')
  let status = $state('connecting')
  let full = $state(false)
  let note = $state('')
  let area
  let rfb = null
  let url = ''
  let tries = 0
  let noteTimer

  function say(text) {
    note = text
    clearTimeout(noteTimer)
    noteTimer = setTimeout(() => (note = ''), 4000)
  }

  function connect() {
    status = 'connecting'
    rfb = new RFB(area, url, { shared: true })
    rfb.background = '#000'
    rfb.scaleViewport = true
    // The machine gets the size of this window, when its system can do that.
    rfb.resizeSession = true
    rfb.qualityLevel = 9
    rfb.compressionLevel = 0
    rfb.addEventListener('connect', () => { status = 'connected'; tries = 0; rfb.focus() })
    rfb.addEventListener('disconnect', () => {
      rfb = null
      if (tries++ < 3) { status = 'connecting'; setTimeout(connect, 700) } else status = 'stopped'
    })
  }

  onMount(async () => {
    const info = await Go.Info()
    name = info.name
    url = info.url
    connect()
  })

  async function fullscreen() { full = await Go.Fullscreen(); rfb?.focus() }
  async function paste() {
    const text = await Go.Clipboard().catch(() => '')
    if (!text) return say('There is no text on your clipboard')
    if (text.length > 2000) return say('That is too much text to type; 2000 characters at most')
    rfb.focus()
    const missing = await typeText(rfb, text)
    if (missing) say('This text has characters that are not on a US keyboard, so nothing was typed')
  }
</script>

<div class="flex h-full flex-col bg-black text-ink">
  <TitleBar class="h-11" bind:full onclose={() => Go.Close()}>
    <Icon name="vm" class="h-4 w-4 text-accent" />
    <p class="min-w-0 truncate text-[13px] font-semibold">{name}</p>
    <span class="hint min-w-0 flex-1 truncate" role="status">{note || (status === 'connected' ? '' : status === 'connecting' ? 'Connecting…' : 'Not running')}</span>
    <button type="button" class="btn h-7" disabled={status !== 'connected'} title="Type the text on your clipboard into the machine (US keyboard)" onclick={paste}><Icon name="copy" /> Type clipboard</button>
    <button type="button" class="btn h-7" disabled={status !== 'connected'} title="Send Ctrl+Alt+Del to the machine" onclick={() => { rfb.sendCtrlAltDel(); rfb.focus() }}>Ctrl+Alt+Del</button>
    <button type="button" class="btn h-7" aria-pressed={full} onclick={fullscreen}><Icon name="vm" /> {full ? 'Leave full screen' : 'Full screen'}</button>
  </TitleBar>
  <div class="relative min-h-0 flex-1">
    <div class="absolute inset-0" bind:this={area}></div>
    {#if status !== 'connected'}
      <div class="absolute inset-0 grid place-items-center bg-black/80">
        {#if status === 'connecting'}<p class="flex items-center gap-2 text-sm text-mute"><Spinner class="h-3.5 w-3.5" /> Connecting to the screen…</p>
        {:else}<div class="space-y-3 text-center"><p class="font-semibold">{name} is not running here any more</p><p class="hint">Start it in espcrypt and choose Connect.</p>
          <div class="flex justify-center gap-2"><button type="button" class="btn" onclick={() => { tries = 0; connect() }}>Try again</button><button type="button" class="btn btn-primary" onclick={() => Go.Close()}>Close window</button></div></div>{/if}
      </div>
    {/if}
  </div>
</div>
