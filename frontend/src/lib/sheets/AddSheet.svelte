<script>
  import { app, askUnlock, boardState, go } from '../store.svelte.js'
  import { openVaultFile } from '../vaults.js'
  import { canSSH, newKeyfileFromFile } from '../actions.js'
  import Sheet from '../ui/Sheet.svelte'
  import Row from '../ui/Row.svelte'

  const close = () => (app.sheet = null)
  let phase = $derived(boardState())
  let unlocked = $derived(phase === 'unlocked')

  async function need(then) {
    if (boardState() === 'unlocked') return then()
    close()
    if (boardState() === 'locked') askUnlock('Unlock first to add something.')
    else go('security')
  }
  const open = (sheet) => need(() => (app.sheet = sheet))
</script>

<Sheet title="Add" onclose={close}>
  <div class="-mx-5 -mt-1 divide-y divide-line border-y border-line">
    {#if !unlocked || app.status.accounts}<Row icon="password" title="Account" sub="Password, username and one-time code together" onclick={() => open({ type: 'account' })} />{/if}
    {#if !unlocked || app.status.slots}<Row icon="clock" title="BOOT code" sub="Typed by the BOOT button on the board" onclick={() => open({ type: 'slot', kind: 'totp' })} />
    <Row icon="password" title="BOOT password" sub="Typed by the BOOT button on the board" onclick={() => open({ type: 'slot', kind: 'password' })} />{/if}
    <Row icon="code" title="Static key" sub="API key or token" onclick={() => open({ type: 'key' })} />
    <Row icon="disk" title="Vault" sub="New encrypted drive" onclick={() => open({ type: 'vault' })} />
    <Row icon="file" title="Encrypted file" sub="Encrypt loose files, without a vault" onclick={() => open({ type: 'files', mode: 'encrypt', paths: [], busy: false })} />
    {#if canSSH()}<Row icon="terminal" title="SSH key" sub="Made on the espvault" onclick={() => open({ type: 'ssh' })} />{/if}
  </div>
  <p class="hint pt-1">Already have one?</p>
  <div class="-mx-5 divide-y divide-line border-y border-line">
    {#if !unlocked || app.status.accounts}<Row icon="download" title="Import passwords and codes" sub="Proton Pass, iCloud, Chrome, Bitwarden, 1Password and more" onclick={() => need(() => (app.sheet = { type: 'password-import' }))} />{/if}
    <Row icon="folder" title="Open a vault file" onclick={() => { close(); openVaultFile() }} />
    <Row icon="file" title="Keyfile" sub="Generate or import a VeraCrypt keyfile" onclick={() => open({ type: 'keyfile' })} />
    <Row icon="upload" title="Import keyfile from a file" onclick={() => need(() => { close(); newKeyfileFromFile() })} />
  </div>
</Sheet>
