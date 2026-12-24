<script>
  import { onMount } from 'svelte'
  import { app, Go, run, mod } from '../lib/store.svelte.js'
  import Toggle from '../lib/ui/Toggle.svelte'
  import Row from '../lib/ui/Row.svelte'
  import PageHead from '../lib/ui/PageHead.svelte'
  import Busy from '../lib/ui/Busy.svelte'
  import Spinner from '../lib/ui/Spinner.svelte'
  import Activity from './Activity.svelte'
  import Extension from './Extension.svelte'
  import { remember, remembered } from '../lib/resource.svelte.js'
  import { languages, tr } from '../lib/i18n.js'

  let settings = $state(remembered('settings'))
  let version = $state(remembered('version') ?? '')
  let check = $state(null)
  let checking = $state(false)
  let installing = $state(false)
  let quick = $state(remembered('quick'))
  const web = !!window.espcryptWeb
  const system = /Mac/.test(navigator.userAgent) ? 'your Mac' : /Windows/.test(navigator.userAgent) ? 'Windows' : 'your computer'

  onMount(async () => {
    settings = remember('settings', await Go.GetSettings())
    version = remember('version', await Go.AppVersion())
    look()
  })

  async function set(key, value) {
    const before = settings[key]
    settings[key] = value
    if (!(await run(() => Go.SaveSettings($state.snapshot(settings))))) settings[key] = before
    remember('settings', $state.snapshot(settings))
  }
  // Every page is made again: some of its texts are there from the start.
  async function speak(id) {
    await set('language', id)
    if (settings.language !== id) return
    sessionStorage.setItem('page', 'settings')
    location.reload()
  }
  async function look() { quick = remember('quick', await Go.QuickUnlockStatus('').catch(() => null)) }
  async function erase() {
    await run(() => Go.ForgetAllQuickUnlock(), 'Erased from this computer')
    look()
  }
  async function update() {
    if (check?.available) {
      installing = true
      if (!(await run(() => Go.InstallUpdate(), 'Installing; espcrypt restarts'))) installing = false
      return
    }
    checking = true
    try { check = await Go.CheckForUpdate() } catch (e) { check = { error: tr(String(e)) } }
    checking = false
  }
  // A number set with the espcrypt command stays in the list.
  let waits = $derived([...new Set([0, 1, 2, 5, 10, 15, 30, 60, 120, settings?.lockAfterMinutes ?? 0])].sort((a, b) => a - b))
  let updateText = $derived(checking ? 'Checking…' : installing ? 'Installing…' : !check ? `Version ${version === 'dev' ? tr('development') : version}` : check.error ? tr(check.error) : check.available ? `${check.latest} is available` : 'You have the latest version')
</script>

{#if app.screen === 'activity'}
  <Activity back={() => (app.screen = '')} />
{:else if !settings}
  <Busy text="Reading settings…" />
{:else}
  <PageHead title="Settings" sub="How espcrypt behaves" />
  <div class="min-h-0 flex-1 overflow-y-auto pb-8">
    <h2 class="head !pt-1">Background</h2>
    <div class="group">
      <Toggle label="Keep running when closed" hint="Applies after a restart" checked={!!settings.runInBackground} onchange={(v) => set('runInBackground', v)} />
      <Toggle label={`Start when you sign in to ${system}`} disabled={!settings.runInBackground} checked={!!settings.runInBackground && !settings.noStartAtLogin} onchange={(v) => set('noStartAtLogin', !v)} />
      <Toggle label="Notify when an espvault connects" checked={!!settings.notifyOnConnect} onchange={(v) => set('notifyOnConnect', v)} />
    </div>

    <h2 class="head">Unlocking and vaults</h2>
    <div class="group">
      {#if quick?.available}<Toggle label={`Unlock with ${quick.name}`} hint={`You choose it with a check mark when you unlock; turning this off erases every passphrase kept here`} checked={!settings.noQuickUnlock} onchange={async (v) => { await set('noQuickUnlock', !v); look() }} />{/if}
      {#if quick?.available || quick?.kept}
        <div class="item">
          <span class="min-w-0 flex-1">
            <span class="block text-[13.5px] font-medium text-ink">Passphrases kept on this computer</span>
            <span class="block mt-px text-[12px] leading-[1.4] text-mute">{quick.kept ? `Of ${quick.kept} espvault${quick.kept === 1 ? '' : 's'}, behind ${quick.name}` : 'None'}</span>
          </span>
          <button type="button" class="btn" disabled={!quick.kept} onclick={erase}>Erase</button>
        </div>
      {/if}
      <Toggle label="Connect automatically" checked={!!settings.autoConnect} onchange={(v) => set('autoConnect', v)} />
      <Toggle label="Stay unlocked" hint={settings.lockOnSleep ? 'Unlocks by itself after a restart, without asking' : 'Unlocks by itself after a restart or sleep, without asking'} checked={!!settings.stayUnlocked} onchange={(v) => set('stayUnlocked', v)} />
      <Toggle label="Open a vault after unlocking" checked={!!settings.openAfterUnlock} onchange={(v) => set('openAfterUnlock', v)} />
      <Toggle label="Lock vaults when disconnected" hint="When the espvault is unplugged, or gone from Wi-Fi" checked={!!settings.lockOnRemove} onchange={(v) => set('lockOnRemove', v)} />
    </div>

    {#if !web && system === 'Windows'}
    <h2 class="head">Files</h2>
    <div class="group">
      <Toggle label="Encrypt with the right mouse button" hint="“Encrypt with espcrypt” in the menu of your files and folders. Windows 11 keeps it under “Show more options”" checked={!settings.noFileMenu} onchange={(v) => set('noFileMenu', !v)} />
    </div>
    {/if}

    <h2 class="head">Lock when you are away</h2>
    <div class="group">
      <Toggle label="When the screen is locked" checked={!!settings.lockOnScreenLock} onchange={(v) => set('lockOnScreenLock', v)} />
      <Toggle label="When the computer goes to sleep" checked={!!settings.lockOnSleep} onchange={(v) => set('lockOnSleep', v)} />
      <Row title="When you do nothing for a while" sub="No key or mouse, in any program">
        {#snippet right()}
          <select class="input !w-36" value={settings.lockAfterMinutes ?? 0} onchange={(e) => set('lockAfterMinutes', Number(e.currentTarget.value))} aria-label="Lock when you do nothing for">
            {#each waits as n (n)}<option value={n}>{n === 0 ? 'Never' : n === 1 ? '1 minute' : n < 60 ? `${n} minutes` : n === 60 ? '1 hour' : `${n / 60} hours`}</option>{/each}
          </select>
        {/snippet}
      </Row>
    </div>
    <p class="hint px-6 pt-2">Closes open vaults and locks the espvault until you unlock it, also with Stay unlocked on. While another computer uses the espvault, it stays open for that one and locks when nobody uses it any more. A vault that is still in use closes when that is done.</p>

    {#if !web}
    <h2 class="head">Browser extension</h2>
    <div class="group">
      <Toggle label="Let the browser extension use this app" hint="It asks for your approval here before it reads anything. Restart the app after changing this" checked={!settings.noBrowserExtension} onchange={(v) => set('noBrowserExtension', !v)} />
    </div>
    <p class="hint px-6 pt-4 pb-2">Add it to a browser:</p>
    <Extension />
    {/if}

    <h2 class="head">App</h2>
    <div class="group">
      <Row title="Language">
        {#snippet right()}
          <select class="input !w-48" value={settings.language ?? ''} onchange={(e) => speak(e.currentTarget.value)} aria-label="Language">
            <option value="">{web ? 'As in this browser' : 'As on this computer'}</option>
            {#each languages as [id, name] (id)}<option value={id} lang={id}>{name}</option>{/each}
          </select>
        {/snippet}
      </Row>
      <Row title="Updates" sub={updateText}>
        {#snippet right()}
          <button type="button" class="btn h-7 {check?.available ? 'btn-primary' : ''}" disabled={checking || installing} onclick={update}>{#if checking || installing}<Spinner class="h-3 w-3" />{/if}{check?.available ? 'Update' : 'Check'}</button>
        {/snippet}
      </Row>
      <Toggle label="Check for updates automatically" checked={!settings.noAutoUpdate} onchange={(v) => set('noAutoUpdate', !v)} />
      <Row title="Activity log" onclick={() => (app.screen = 'activity')} />
    </div>

    {#if !web}<div class="mx-6 mt-6 grid grid-cols-2 gap-2">
      <button type="button" class="btn" onclick={() => run(() => Go.HideWindow())}>Hide window</button>
      <button type="button" class="btn" onclick={() => Go.QuitApp()}>Quit espcrypt</button>
    </div>{/if}
    <p class="hint mt-4 px-6 text-center">{mod}K search · {mod}L lock · {mod}R refresh · {mod}1–9 pages{web ? '' : ` · ${mod}W hide`}</p>
  </div>
{/if}
