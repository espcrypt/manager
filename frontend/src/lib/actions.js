import { app, Go, run, ask, promptText, changed } from './store.svelte.js'

async function after(fn, message) {
  const result = await run(fn, message)
  changed()
  return result
}

export async function removeAccount(account) {
  if (!(await ask({ title: `Delete ${account.title}?`, danger: true, board: 'confirm', confirmText: 'Delete',
    message: 'The password and any one-time code are erased from the espvault. Make sure you can still sign in another way.' }))) return
  await after(() => Go.DeleteAccount(account.id), 'Deleted')
}

export async function removeSlot(slot) {
  if (!(await ask({ title: `Delete ${slot.label}?`, danger: true, board: 'confirm', confirmText: 'Delete',
    message: slot.kind === 'totp' ? 'The secret is erased from the espvault. Make sure you can still sign in to this account another way.' : 'The password is erased from the espvault.' }))) return
  await after(() => Go.DeleteTOTPSlot(slot.id), 'Deleted')
}

export async function renameObject(object, title) {
  const name = await promptText(title, object.label)
  if (name && name !== object.label) await after(() => Go.RenameDataObject(object.id, name))
}

export async function removeKey(key) {
  if (!(await ask({ title: `Delete ${key.label}?`, danger: true, board: 'confirm', confirmText: 'Delete', message: 'The value is erased from the espvault and cannot be read back.' }))) return
  await after(() => Go.DeleteStaticKey(key.id), 'Deleted')
}

export async function renameSSH(key) {
  const name = await promptText('Rename SSH key', key.label)
  if (name && name !== key.label) await after(() => Go.RenameSSHKey(key.deviceId, key.id, name))
}

export async function useForSSH(key, on) {
  if (!on && !(await ask({ title: 'Stop using for SSH', confirmText: 'Stop', message: `“${key.label}” stays in Keys & certificates; the SSH agent just no longer offers it.` }))) return
  await after(() => Go.UseKeyForSSH(key.id, on), on ? `“${key.label}” is now an SSH key` : 'No longer used for SSH')
}

export async function removeSSH(key) {
  if (!(await ask({ title: 'Delete SSH key', danger: true, confirmText: 'Delete', board: 'confirm',
    message: `“${key.label}” is erased from ${key.deviceLabel}. The private key exists nowhere else, so servers that only trust it will no longer let you in.` }))) return
  await after(() => Go.DeleteSSHKey(key.deviceId, key.id), 'SSH key deleted')
}

export async function renameRSA(key) {
  const name = await promptText('Rename key', key.label)
  if (name && name !== key.label) await after(() => Go.RenameRSAKey(key.id, name))
}

export async function removeRSA(key) {
  if (!(await ask({ title: 'Delete key', danger: true, confirmText: 'Delete forever', board: 'confirm',
    message: key.private ? `The private key of “${key.label}” is erased from the espvault. Unless you kept a copy, or it is in a backup, everything that only trusts this key stops working.` : `The public key “${key.label}” is erased from the espvault.` }))) return
  await after(() => Go.DeleteRSAKey(key.id), 'Key deleted')
}

export async function exportRSAPrivate(key, format) {
  if (!(await ask({ title: 'Export private key', danger: true, confirmText: 'Export private key', board: 'after',
    message: `The private key of “${key.label}” is saved to a file WITHOUT any protection: whoever gets that file can sign as you and use it everywhere this key is trusted. Only do this for a backup or a move, and keep the file on encrypted storage. You choose where to save it; then confirm on the espvault (press BOOT, then hold BOOT for 2 seconds).` }))) return
  run(() => Go.ExportRSAPrivateKey(key.id, format), 'Private key exported')
}

export async function exportKeyfile(object) {
  if (!(await ask({ title: 'Export keyfile', confirmText: 'Export…', message: 'The exported copy is not protected by your espvault. Keep it as an offline backup, preferably on encrypted storage.' }))) return
  run(() => Go.ExportDataObject(object.id, object.label), 'Exported')
}

export async function removeKeyfile(object, usedBy) {
  const named = (object.label.match(/^Vault:\s*(.+?)(\s*\(key \d of 2\))?$/i) ?? [])[1]
  let message = 'Anything protected with this keyfile can never be opened again without a backup.'
  if (usedBy.length) message = `This keyfile opens: ${usedBy.join(', ')}.\nWithout it (or a backup) these vaults can NEVER be opened again.`
  else if (named) message = `This keyfile was made for the vault “${named}”. That vault may be on another computer, but this keyfile can be its ONLY key.`
  if (!(await ask({ title: 'Delete keyfile', danger: true, confirmText: 'Delete forever', board: 'confirm', message }))) return
  await after(() => Go.DeleteDataObject(object.id), 'Deleted')
}

export async function renamePasskey(port, credential) {
  const old = credential.displayName || credential.userName
  const name = await promptText('Rename passkey', old, `The name shown for this passkey on ${credential.rpId}. Sites keep their own name for the account.`)
  if (name && name !== old) await after(() => Go.RenamePasskey(port, credential.id, name), 'Passkey renamed')
}

export async function removePasskey(port, credential) {
  if (!(await ask({ title: `Delete passkey for ${credential.rpId}?`, danger: true, board: 'confirm', confirmText: 'Delete',
    message: `${credential.userName || credential.displayName || 'This account'} on ${credential.rpId} can no longer sign in with this security key.` }))) return
  await after(() => Go.DeletePasskey(port, credential.id), 'Passkey deleted')
}

export async function newKeyfileFromFile() {
  const name = await promptText('Import a keyfile', '', 'Give it a name, then pick the file.', { confirmText: 'Choose file' })
  if (name !== null) await after(() => Go.ImportKeyfile(name), 'Keyfile imported')
}

export const canSSH = () => {
  const st = app.status
  return !st.connected || !st.firmware || st.firmware === 'espcrypt' || st.firmware === 'vaultkey' || st.passkey || st.ssh
}

export async function removeCertificate(key) {
  if (!(await ask({ title: 'Remove certificate', danger: true, confirmText: 'Remove', board: 'confirm',
    message: `The certificate of “${key.label}” is taken off the espvault. The key itself stays. Export the certificate first if you have no other copy.` }))) return
  await after(() => Go.RemoveCertificate(key.id), 'Certificate removed')
}
