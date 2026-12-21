import { app, Go, run, ask, choose, promptText, withVaultPIN, toast, changed, go, isMachineFile } from './store.svelte.js'

async function during(id, work) {
  app.busy[id] = true
  try { await work() } finally { delete app.busy[id]; changed() }
}

export async function unlockVault(v) {
  let password = ''
  if (v.hasPassword) {
    password = await promptText(`Unlock ${v.name}`, '', 'This vault also has a password.', { secret: true, confirmText: 'Unlock' })
    if (password === null) return
  }
  await during(v.id, () => withVaultPIN(() => Go.UnlockVault(v.id, password), `${v.name} is open`, `Unlock your espvault to open ${v.name}.`).catch(() => {}))
}

export async function lockVault(v) {
  let inUse = false
  await during(v.id, () => run(() => Go.LockVault(v.id).catch((e) => {
    inUse = String(e?.message ?? e).startsWith('VAULT_IN_USE')
    throw inUse ? 'cancelled' : e
  }), `${v.name} is locked`))
  if (!inUse) return
  if (!(await ask({ title: `${v.name} is still in use`, danger: true, confirmText: 'Lock anyway',
    message: 'A program or a background service of your computer has it open. Save and close the files in this vault first; changes that are not saved yet are lost when you lock it anyway.' }))) return
  await during(v.id, () => run(() => Go.ForceLockVault(v.id), `${v.name} is locked`))
}

export async function lockAllVaults() {
  await run(() => Go.LockAllVaults(), 'All vaults locked')
  changed()
}

export async function renameVault(v) {
  const name = await promptText('Rename vault', v.name)
  if (name && name !== v.name) { await run(() => Go.RenameVault(v.id, name)); changed() }
}

export async function forgetVault(v) {
  if (!(await ask({ title: `Remove ${v.name} from the list?`, confirmText: 'Remove', message: 'The vault file and its keyfile are kept. Add it again with “Open vault file”.' }))) return
  await run(() => Go.ForgetVault(v.id), 'Removed from the list')
  changed()
}

export async function changeVaultPassword(v) {
  let old = ''
  if (v.hasPassword) {
    old = await promptText('Current password', '', `Enter the current password of ${v.name}.`, { secret: true, confirmText: 'Next' })
    if (old === null) return
  }
  const next = await promptText(v.hasPassword ? 'New password' : 'Add a password', '', 'Leave empty to remove the password; the keyfile still protects the vault.', { secret: true, confirmText: 'Next' })
  if (next === null) return
  if (next) {
    const again = await promptText('Repeat new password', '', '', { secret: true, confirmText: 'Change password' })
    if (again !== next) return run(() => Promise.reject('The passwords do not match'))
  }
  await during(v.id, () => withVaultPIN(() => Go.ChangeVaultPassword(v.id, old, next), next ? 'Password changed' : 'Password removed').catch(() => {}))
}

export async function openVaultPath(path) {
  if (isMachineFile(path)) { go('machines'); app.machineRequest = path; return }
  const list = (await Go.ListVaults()) ?? []
  const known = list.find((v) => v.path === path)
  if (known?.mounted) return Go.OpenPath(known.mountPoint)
  if (known) return unlockVault(known)
  return tryOpen(path, '', -1)
}

export async function openVaultFile() {
  const path = await run(() => Go.PickVaultFile(false, ''))
  if (path && path !== true) await openVaultPath(path)
}

export async function tryOpen(path, password, keyfileId) {
  app.busy.open = true
  const result = await withVaultPIN(() => Go.OpenVaultFile(path, password, keyfileId, !!password), null, 'Unlock your espvault to open the vault.').catch(() => undefined)
  delete app.busy.open
  changed()
  if (result?.choices?.length) { app.sheet = { type: 'chooser', path, password, choices: result.choices }; return }
  if (result?.vault) { toast(`${result.vault.name} is open`); return }
  if (!password && app.status.pin?.verified) {
    const again = await promptText('Does this vault have a password?', '', 'The keyfile alone did not open it. Enter its password to try again.', { secret: true, confirmText: 'Unlock' })
    if (again) await tryOpen(path, again, keyfileId)
  }
}

export async function openMachine(path, keyfileId = -1) {
  if (app.busy.machine) return
  app.busy.machine = true
  try {
    const result = await withVaultPIN(() => Go.OpenMachineFile(path, keyfileId), null, 'Unlock your espvault to open the machine.')
    if (result?.choices?.length) { app.sheet = { type: 'chooser', path, machine: true, choices: result.choices }; return }
    if (!result?.machine) return
    changed()
    const status = (await Go.VMOverview().catch(() => null))?.machines?.find((m) => m.id === result.machine.id)
    if (status?.running) { toast(`${result.machine.name} is running already`); return }
    await withVaultPIN(() => Go.StartMachine(result.machine.id), `${result.machine.name} is starting`, 'Unlock your espvault to start the machine.')
  } finally {
    delete app.busy.machine
    changed()
  }
}

export async function openMachineFile() {
  const path = await run(() => Go.PickMachineFile())
  if (typeof path === 'string') await openMachine(path)
}

export async function moveVaultToServer(v) {
  const servers = (await Go.ListServers().catch(() => [])) ?? []
  if (!servers.length) { toast('Add a server first'); go('servers'); return }
  const to = await choose(`Move ${v.name} to a server`, servers.map((s) => [s.id, s.name]),
    'The vault file is copied to the server and checked, then it opens from there: on one computer at a time, from every computer with this espvault. It must be locked first.', 'Move')
  if (!to) return
  const keep = await ask({ title: 'Keep the file on this computer too?', confirmText: 'Keep it', message: 'Choose Cancel to delete it here once it is safe on the server.' })
  await during(v.id, () => run(() => Go.MoveVaultToServer(v.id, to, keep), `${v.name} is on the server now`))
}
