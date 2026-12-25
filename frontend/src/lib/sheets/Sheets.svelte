<script>
  import { app } from '../store.svelte.js'
  import AddSheet from './AddSheet.svelte'
  import SlotSheet from './SlotSheet.svelte'
  import ImportSheet from './ImportSheet.svelte'
  import VaultSheet from './VaultSheet.svelte'
  import ServerAddressSheet from './ServerAddressSheet.svelte'
  import MachineSshSheet from './MachineSshSheet.svelte'
  import RekeySheet from './RekeySheet.svelte'
  import NameSheet from './NameSheet.svelte'
  import ChooserSheet from './ChooserSheet.svelte'
  import RsaSheet from './RsaSheet.svelte'
  import PgpSheet from './PgpSheet.svelte'
  import CertSheet from './CertSheet.svelte'
  import PamSheet from './PamSheet.svelte'
  import FilesSheet from './FilesSheet.svelte'
  import ExpandSheet from './ExpandSheet.svelte'
  import SshSheet from './SshSheet.svelte'
  import AccountSheet from './AccountSheet.svelte'
  import ExtensionSheet from './ExtensionSheet.svelte'
  import PasswordImportSheet from './PasswordImportSheet.svelte'
</script>

{#if app.sheet?.type === 'add'}<AddSheet />
{:else if app.sheet?.type === 'slot'}<SlotSheet />
{:else if app.sheet?.type === 'import'}<ImportSheet />
{:else if app.sheet?.type === 'account'}<AccountSheet />
{:else if app.sheet?.type === 'password-import'}<PasswordImportSheet />
{:else if app.sheet?.type === 'extension'}<ExtensionSheet />
{:else if app.sheet?.type === 'vault'}<VaultSheet />
{:else if app.sheet?.type === 'server-address'}<ServerAddressSheet />
{:else if app.sheet?.type === 'machine-ssh'}<MachineSshSheet />
{:else if app.sheet?.type === 'rekey'}<RekeySheet />
{:else if app.sheet?.type === 'expand'}<ExpandSheet />
{:else if ['key', 'keyfile'].includes(app.sheet?.type)}<NameSheet />
{:else if ['ssh', 'ssh-import', 'ssh-server', 'git-sign', 'ssh-cert'].includes(app.sheet?.type)}<SshSheet />
{:else if app.sheet?.type === 'chooser'}<ChooserSheet />
{:else if ['rsa-generate', 'rsa-import'].includes(app.sheet?.type)}<RsaSheet />
{:else if ['pgp-sign', 'pgp-verify'].includes(app.sheet?.type)}<PgpSheet />
{:else if ['cert-new', 'cert-view', 'cert-import', 'p12', 'cert-verify'].includes(app.sheet?.type)}<CertSheet />
{:else if app.sheet?.type === 'pam'}<PamSheet />
{:else if app.sheet?.type === 'files'}{#key app.sheet.mode}<FilesSheet />{/key}
{/if}
