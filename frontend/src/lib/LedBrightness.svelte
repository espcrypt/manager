<script>
  import { app, Go, run } from './store.svelte.js'
  import Icon from './Icon.svelte'

  const actions = [
    ['locked', 'Locked', '#ff0000'],
    ['unlocked', 'Unlocked', '#00ff00'],
    ['noPassphrase', 'No passphrase yet', '#ff6000'],
    ['unlocking', 'Unlocking', '#ff0000'],
    ['backupSync', 'Backup and sync', '#ff0000'],
    ['updating', 'Updating firmware', '#ff6000'],
    ['bootConfirm', 'Waiting for BOOT', '#ffffff'],
    ['wireless', 'Wireless only', '#0030ff'],
  ]
  const percent = (level) => Math.round((level * 100) / 255)
  const level = (value) => Math.round((value * 255) / 100)

  let led = $state(null)
  let values = $state({})
  let saving = $state(false)
  let board = $derived(app.status.connected ? app.status.port : '')

  function show(settings) {
    led = settings
    values = Object.fromEntries(actions.map(([id]) => [id, percent(settings.brightness?.[id] ?? settings.default ?? 0)]))
  }

  async function load(port) {
    led = null
    if (!port) return
    const settings = await Go.GetLEDSettings().catch(() => null)
    if (settings && port === board) show(settings)
  }

  $effect(() => { load(board) })

  async function save(levels, message) {
    saving = true
    const settings = await run(() => Go.SetLEDBrightness(levels), message)
    if (settings) show(settings)
    saving = false
  }
  const reset = () => save(Object.fromEntries(actions.map(([id]) => [id, led.default])), 'LED brightness reset')
</script>

{#if led?.adjustable}
  <section class="card">
    <div class="card-head">
      <div>
        <div class="card-title"><Icon name="bolt" /> espvault LED</div>
        <p class="card-desc">Brightness for each thing the LED shows. Saved on the connected espvault. 0% turns that light off; the BOOT prompt always stays faintly visible.</p>
      </div>
      <button class="btn btn-sm" disabled={saving} onclick={reset}><Icon name="refresh" /> Reset</button>
    </div>
    <div class="space-y-3">
      {#each actions as [id, label, color] (id)}
        <label class="flex items-center gap-3 text-[13px]">
          <span class="h-2.5 w-2.5 shrink-0 rounded-full" style="background: {color}"></span>
          <span class="w-40 shrink-0">{label}</span>
          <input type="range" min="0" max="100" class="min-w-0 flex-1 accent-violet-500" disabled={saving}
            bind:value={values[id]} onchange={() => save({ [id]: level(values[id]) })} />
          <span class="w-10 shrink-0 text-right font-mono text-neutral-400">{values[id]}%</span>
        </label>
      {/each}
    </div>
  </section>
{/if}
