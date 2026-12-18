import { app, Go, run, ask, promptText, changed } from './store.svelte.js'

async function after(fn, message) {
  const result = await run(fn, message)
  changed()
  return result
}

export async function removeSlot(slot) {
  if (!(await ask({ title: `Delete ${slot.label}?`, danger: true, confirmText: 'Delete',
    message: slot.kind === 'totp' ? 'The secret is erased from the espvault. Make sure you can still sign in to this account another way.' : 'The password is erased from the espvault.' }))) return
  await after(() => Go.DeleteTOTPSlot(slot.id), 'Deleted')
}

export async function renameObject(object, title) {
  const name = await promptText(title, object.label)
  if (name && name !== object.label) await after(() => Go.RenameDataObject(object.id, name))
}

export async function removeKey(key) {
  if (!(await ask({ title: `Delete ${key.label}?`, danger: true, confirmText: 'Delete', message: 'The value is erased from the espvault and cannot be read back.' }))) return
  await after(() => Go.DeleteStaticKey(key.id), 'Deleted')
}

export async function renameSSH(key) {
  const name = await promptText('Rename SSH key', key.label)
  if (name && name !== key.label) await after(() => Go.RenameSSHKey(key.deviceId, key.id, name))
}

export async function removeSSH(key) {
  if (!(await ask({ title: 'Delete SSH key', danger: true, confirmText: 'Delete', typeToConfirm: key.label,
    message: `“${key.label}” is erased from ${key.deviceLabel}. The private key exists nowhere else, so servers that only trust it will no longer let you in.` }))) return
  await after(() => Go.DeleteSSHKey(key.deviceId, key.id), 'SSH key deleted')
}

export async function renameRSA(key) {
  const name = await promptText('Rename RSA key', key.label)
  if (name && name !== key.label) await after(() => Go.RenameRSAKey(key.id, name))
}

export async function removeRSA(key) {
  if (!(await ask({ title: 'Delete RSA key', danger: true, confirmText: 'Delete forever', typeToConfirm: key.label,
    message: key.private ? `The private key of “${key.label}” is erased from the espvault. Unless you kept a copy, or it is in a backup, everything that only trusts this key stops working.` : `The public key “${key.label}” is erased from the espvault.` }))) return
  await after(() => Go.DeleteRSAKey(key.id), 'RSA key deleted')
}

export async function exportRSAPrivate(key, format) {
  if (!(await ask({ title: 'Export private key', danger: true, confirmText: 'Export private key', typeToConfirm: 'EXPORT',
    message: `The private key of “${key.label}” is saved to a file WITHOUT any protection: whoever gets that file can sign as you and use it everywhere this key is trusted. Only do this for a backup or a move, and keep the file on encrypted storage. You choose where to save it; then press BOOT on the espvault within 30 seconds.` }))) return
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
  if (!(await ask({ title: 'Delete keyfile', danger: true, confirmText: 'Delete forever', typeToConfirm: object.label, message }))) return
  await after(() => Go.DeleteDataObject(object.id), 'Deleted')
}

export async function removePasskey(port, credential) {
  if (!(await ask({ title: `Delete passkey for ${credential.rpId}?`, danger: true, confirmText: 'Delete',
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
