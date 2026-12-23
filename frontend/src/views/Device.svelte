<script>
  import Icon from '../lib/ui/Icon.svelte'
  import { app, Go, run, boardState, firmwareName, shortPort, refreshStatus } from '../lib/store.svelte.js'
  import { kb, storage } from '../lib/storage.js'
  import { canSSH } from '../lib/actions.js'
  import Row from '../lib/ui/Row.svelte'
  import PageHead from '../lib/ui/PageHead.svelte'
  import Busy from '../lib/ui/Busy.svelte'
  import Passphrase from './device/Passphrase.svelte'
  import Firmware from './device/Firmware.svelte'
  import Wireless from './device/Wireless.svelte'
  import Backup from './device/Backup.svelte'
  import SecurityKey from './device/SecurityKey.svelte'
  import Agent from './device/Agent.svelte'
  import Led from './device/Led.svelte'

  const screens = { passphrase: Passphrase, firmware: Firmware, wireless: Wireless, backup: Backup, key: SecurityKey, agent: Agent, led: Led }
  let Current = $derived(screens[app.screen])
  let phase = $derived(boardState())
  let connected = $derived(['reading', 'storage', 'setup', 'locked', 'unlocked'].includes(phase))
  let st = $derived(app.status)
  let active = $derived(app.devices.find((d) => d.active))
  let space = $derived(storage(st.storage))
  // Only the ESP32-S3 uses its LED.
  const hasLED = (chip) => !['ESP32-C3', 'ESP32-C6'].includes(chip)
  const open = (id) => (app.screen = id)
  const back = () => (app.screen = '')
  async function disconnect() {
    await run(async () => { await Go.Disconnect(); await refreshStatus() })
  }
</script>

{#if Current}
  <Current {back} />
{:else}
  <PageHead title="Device" sub="Your espvault" />
  <div class="min-h-0 flex-1 overflow-y-auto pb-8">
    <div class="group">
      {#if phase === 'searching' || phase === 'boot'}
        <Busy text="Looking for your espvault…" />
      {:else if !connected}
        <div class="item"><span class="min-w-0 flex-1"><span class="title block">None connected</span><span class="sub block">Plug it in by USB. A new ESP32 board is set up under Firmware.</span></span></div>
      {:else}
        <div class="p-4">
          <div class="flex items-center gap-3.5">
            <span class="mark mark-lg"><Icon name="chip" class="h-5 w-5" /></span>
            <div class="min-w-0 flex-1"><span class="block truncate text-[16px] leading-6 font-semibold text-ink">{active?.chip ?? 'espvault'} <span class="text-mute">{active?.serial?.slice(-6) ?? ''}</span></span>
            <div class="sub">{firmwareName(st.firmware)} {st.firmwareVersion ?? ''} · {active?.transport === 'wifi' ? `Wi-Fi ${shortPort(st.port)}` : 'USB'}</div></div>
            <button type="button" class="btn" onclick={disconnect}>Disconnect</button>
          </div>
          {#if space}
            <div class="meter mt-4"><div class={space.pct >= 0.9 ? '!bg-warn' : ''} style="width:{Math.max(1, space.pct * 100)}%"></div></div>
            <div class="sub mt-1.5">{kb(space.max - space.used)} free of {kb(space.max)}</div>
          {/if}
        </div>
      {/if}
    </div>

    <h2 class="head">Manage</h2>
    <div class="group">
      <Row icon="shield" title="Passphrase & safety" sub={phase === 'setup' ? 'Not set yet' : st.noPassphrase ? 'No passphrase' : 'Passphrase, BOOT confirmation, storage'} disabled={!connected} onclick={() => open('passphrase')} />
      <Row icon="chip" title="Firmware" sub="Update, or set up a new board" onclick={() => open('firmware')} />
      <Row icon="wifi" title="Wireless" sub={active?.transport === 'wifi' ? 'Connected over Wi-Fi' : 'Wi-Fi and paired computers'} disabled={!connected} onclick={() => open('wireless')} />
      <Row icon="sync" title="Backup and sync" sub="Backup file or a second espvault" onclick={() => open('backup')} />
      {#if hasLED(active?.chip)}<Row icon="bolt" title="LED" sub="On, off and brightness per state" disabled={!connected} onclick={() => open('led')} />{/if}
    </div>

    <h2 class="head">Sign in with it</h2>
    <div class="group">
      {#if canSSH()}<Row icon="terminal" title="SSH agent" sub={st.agent?.running ? 'On' : 'Off'} onclick={() => open('agent')} />{/if}
      <Row icon="key" title="Security key" sub="Passkey PIN and button" onclick={() => open('key')} />
    </div>
  </div>
{/if}
