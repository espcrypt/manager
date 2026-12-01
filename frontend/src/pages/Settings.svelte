<script>
  import { onMount } from 'svelte'
  import { Go, run } from '../lib/store.svelte.js'
  import Icon from '../lib/Icon.svelte'

  let settings = $state(null)
  let version = $state('')
  let check = $state(null)
  let checking = $state(false)
  let installing = $state(false)

  onMount(async () => {
    settings = await Go.GetSettings()
    version = await Go.AppVersion()
  })
  async function save() { await run(() => Go.SaveSettings($state.snapshot(settings)), 'Settings saved') }

  async function checkNow() {
    checking = true
    try { check = await Go.CheckForUpdate() } catch (e) { check = { error: String(e) } }
    checking = false
  }
  async function installNow() {
    installing = true
    if (!(await run(() => Go.InstallUpdate(), 'Installing; espcrypt restarts'))) installing = false
  }
</script>

{#if settings}
  <div class="max-w-3xl space-y-6">
    <section class="card">
      <div class="card-head"><div><div class="card-title"><Icon name="lock" /> Vault locking</div></div></div>
      <label class="check items-start"><input type="checkbox" class="mt-0.5 shrink-0" bind:checked={settings.lockOnRemove} onchange={save} />
        <span><span class="font-medium">Lock open vaults when the espvault is unplugged</span><span class="hint block">Vaults stay open while the espvault, or its synced copy, stays connected. Vaults never lock on a timer.</span></span></label>
    </section>

    <section class="card">
      <div class="card-head">
        <div>
          <div class="card-title"><Icon name="refresh" /> App updates</div>
          <p class="card-desc">You have espcrypt <span class="font-mono text-neutral-200">{version === 'dev' ? 'development build' : version || '…'}</span>.</p>
        </div>
        <div class="flex gap-2">
          <button class="btn btn-sm" disabled={checking || installing} onclick={checkNow}><Icon name="refresh" /> {checking ? 'Checking…' : 'Check now'}</button>
          {#if check?.available}<button class="btn btn-sm btn-primary" disabled={installing} onclick={installNow}>{installing ? 'Updating…' : `Update to ${check.latest}`}</button>{/if}
        </div>
      </div>
      {#if check}
        <p class="mb-4 text-[13px] {check.error ? 'text-amber-300' : check.available ? 'text-violet-300' : 'text-neutral-400'}">
          {#if check.error}{check.error}{:else if check.available}espcrypt {check.latest} is available.{:else if !check.latest}No release has been published yet.{:else}You have the latest version.{/if}
        </p>
      {/if}
      <label class="check items-start"><input type="checkbox" class="mt-0.5 shrink-0" checked={!settings.noAutoUpdate} onchange={(e) => { settings.noAutoUpdate = !e.currentTarget.checked; save() }} />
        <span><span class="font-medium">Check for updates automatically</span><span class="hint block">At start and every 6 hours. A new version is only installed when you click Update.</span></span></label>
    </section>
  </div>
{/if}
