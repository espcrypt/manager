<script>
  import { onMount } from 'svelte'
  import RFB from '@novnc/novnc'
  import Icon from './lib/ui/Icon.svelte'
  import TitleBar from './lib/ui/TitleBar.svelte'
  import Spinner from './lib/ui/Spinner.svelte'
  import { typeText } from './lib/typeText.js'
  import { fastPicture } from './lib/fastPicture.js'
  import { codeOf, numpad } from './lib/scanCodes.js'

  const Go = window.go.desktop.Screen
  let name = $state('')
  let status = $state('connecting')
  let full = $state(false)
  let note = $state('')
  let area
  let rfb = null
  let url = ''
  let tries = 0
  let noteTimer
  const mac = /Mac/.test(navigator.userAgent)
  // On Windows the picture comes straight from the machine, over this page.
  let fast = $state.raw(null)
  // In full screen the bar goes away. It comes back when the mouse rests
  // against the top, in the middle: the corners belong to the machine.
  let bar = $state(true)
  let barBox
  $effect(() => {
    bar = true
    if (!full || status !== 'connected') return
    let want, timer
    const aim = (show, wait) => {
      if (want === show) return
      want = show
      clearTimeout(timer)
      timer = setTimeout(() => (bar = show), wait)
    }
    aim(false, 3500)
    const move = (e) => {
      const middle = e.clientX > innerWidth / 4 && e.clientX < (innerWidth * 3) / 4
      if (bar) middle && e.clientY < barBox.getBoundingClientRect().bottom + 24 ? aim(true, 0) : aim(false, 600)
      else middle && e.clientY <= 1 && !e.buttons ? aim(true, 250) : aim(false, 0)
    }
    window.addEventListener('mousemove', move, true)
    return () => { clearTimeout(timer); window.removeEventListener('mousemove', move, true) }
  })
  $effect(() => fast?.showThrough(full && bar ? barBox : null))

  // In full screen the machine gets every key, also the Windows key and Alt+Tab.
  let held = new Set()
  $effect(() => {
    const on = full && status === 'connected'
    if (on) held.clear()
    Go.CatchKeys(on)
  })
  function key({ scan, key, down }) {
    const code = codeOf(scan)
    if (!rfb || !code) return
    if (down && code === 'Enter' && ['ControlLeft', 'ControlRight'].some((c) => held.has(c)) && ['AltLeft', 'AltRight'].some((c) => held.has(c))) return fullscreen()
    if (down) held.add(code)
    else held.delete(code)
    rfb.sendKey(numpad(key), code, down)
  }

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
    const mine = rfb
    rfb.addEventListener('connect', async () => {
      status = 'connected'
      tries = 0
      rfb.focus()
      const got = await fastPicture(mine, area)
      if (mine === rfb) fast = got
      else got?.stop()
    })
    rfb.addEventListener('disconnect', () => {
      rfb = null
      fast?.stop()
      fast = null
      if (tries++ < 3) { status = 'connecting'; setTimeout(connect, 700) } else status = 'stopped'
    })
  }

  onMount(async () => {
    const info = await Go.Info()
    name = info.name
    url = info.url
    window.runtime.EventsOn?.('screen:key', key)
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

<div class="relative flex h-full flex-col overflow-hidden bg-black text-ink">
  <div bind:this={barBox} class={full ? `bar-float ${mac ? 'top-16' : 'top-2'} ${bar ? '' : 'is-away'} ${fast ? '!transition-none' : ''}` : 'shrink-0'} inert={full && !bar}>
  <TitleBar class="h-11" bind:full onclose={() => Go.Close()}>
    <Icon name="vm" class="h-4 w-4 text-accent" />
    <p class="min-w-0 truncate text-[13px] font-semibold">{name}</p>
    <span class="hint min-w-0 flex-1 truncate" role="status">{note || (status === 'connected' ? (full ? 'This bar: mouse to the top. Leave: Ctrl+Alt+Enter' : '') : status === 'connecting' ? 'Connecting…' : 'Not running')}</span>
    <button type="button" class="btn h-7" disabled={status !== 'connected'} title="Type the text on your clipboard into the machine (US keyboard)" onclick={paste}><Icon name="copy" /> Type clipboard</button>
    <button type="button" class="btn h-7" disabled={status !== 'connected'} title="Send Ctrl+Alt+Del to the machine" onclick={() => { rfb.sendCtrlAltDel(); rfb.focus() }}>Ctrl+Alt+Del</button>
    <button type="button" class="btn h-7" aria-pressed={full} onclick={fullscreen}><Icon name="vm" /> {full ? 'Leave full screen' : 'Full screen'}</button>
  </TitleBar>
  </div>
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
