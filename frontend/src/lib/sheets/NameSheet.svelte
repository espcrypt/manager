<script>
  import { app, Go, run, withVaultPIN, changed, go } from '../store.svelte.js'
  import Sheet from '../ui/Sheet.svelte'
  import Spinner from '../ui/Spinner.svelte'

  const type = app.sheet.type
  const text = {
    key: { title: 'New static key', name: 'Name (optional)', placeholder: 'e.g. OpenAI', action: 'Save', filter: 'keys' },
    ssh: { title: 'New SSH key', name: 'Name', placeholder: 'e.g. laptop or github', action: 'Generate', filter: 'ssh' },
    keyfile: { title: 'New keyfile', name: 'Name', placeholder: 'Name', action: 'Generate', filter: 'keyfiles' },
  }[type]
  let name = $state('')
  let value = $state('')
  let size = $state(64)
  let busy = $state(false)
  let ok = $derived(type === 'key' ? !!value.trim() : !!name.trim())
  const close = () => (app.sheet = null)

  async function save() {
    if (!ok || busy) return
    busy = true
    const done = type === 'key' ? await run(() => Go.AddStaticKey(name, value), 'Key saved')
      : type === 'ssh' ? await withVaultPIN(() => Go.GenerateSSHKey(name), 'SSH key created')
      : await run(() => Go.CreateKeyfile(name, +size), 'Keyfile created')
    busy = false
    if (!done) return
    close()
    go(text.filter)
    changed()
  }
</script>

<Sheet title={text.title} onclose={close} onsubmit={save}>
  <label class="field"><span>{text.name}</span><input class="input" bind:value={name} maxlength="64" placeholder={text.placeholder} /></label>
  {#if type === 'key'}
    <label class="field"><span>Value</span><input class="input" bind:value maxlength="4096" autocomplete="off" spellcheck="false" placeholder="Paste the key or token" /></label>
  {:else if type === 'keyfile'}
    <label class="field"><span>Size</span><select class="input" bind:value={size}><option value={64}>64 bytes (standard)</option><option value={256}>256 bytes</option><option value={1024}>1 KB</option></select></label>
  {/if}
  {#snippet footer()}
    <button type="button" class="btn" onclick={close}>Cancel</button>
    <button type="submit" class="btn btn-primary" disabled={!ok || busy}>{#if busy}<Spinner class="h-3.5 w-3.5" />{/if}{text.action}</button>
  {/snippet}
</Sheet>
