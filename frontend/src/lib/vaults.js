import { app, Go, run, ask, choose, promptText, withVaultPIN, toast, changed, go, isMachineFile, fmtAgo, refreshStatus, deviceLabel } from './store.svelte.js'
import { loadServer, serverTitle } from './serverVaults.svelte.js'
import { tr } from './i18n.js'

async function during(id, work) {
  app.busy[id] = true
  try { await work() } finally { delete app.busy[id]; changed() }
}

export function otherBoards(list, open) {
  const found = new Map()
  for (const x of list) {
    const b = found.get(x.board) ?? { board: x.board, device: app.devices.find((d) => deviceLabel(d) === x.board), count: 0, open: [] }
    b.count++
    if (open(x)) b.open.push(x)
    found.set(x.board, b)
  }
  return [...found.values()]
}

export async function chooseBoard(d) {
  if (await run(() => Go.SetActiveVaultDevice(d.id))) await refreshStatus()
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

const failure = (e) => tr(String(e?.message ?? e))

// Deleting asks once more when a program or another computer still has it.
async function removeVault(id, name, work) {
  let blocked = ''
  const attempt = (force) => during(id, async () => {
    const left = await withVaultPIN(() => work(force).catch((e) => {
      blocked = force ? '' : (failure(e).match(/^(VAULT_IN_USE|SERVER_IN_USE)/) ?? [''])[0]
      throw blocked ? 'cancelled' : e
    }), null, `Unlock your espvault to delete ${name}.`).catch(() => undefined)
    if (left !== undefined) toast(typeof left === 'string' && left ? `${name} is deleted; ${left}` : `${name} is deleted`)
  })
  await attempt(false)
  if (!blocked) return
  const message = blocked === 'VAULT_IN_USE'
    ? 'A program on this computer still has files of this vault open.'
    : 'Another computer has this vault open. It loses the vault at once.'
  if (await ask({ title: `${name} is still in use`, danger: true, confirmText: 'Delete anyway', message })) await attempt(true)
}

export async function deleteVault(v) {
  if (!(await ask({ title: `Delete ${v.name}?`, danger: true, confirmText: 'Delete', message: `The vault file ${v.path} and its keyfile on your espvault are deleted. Everything inside is gone for good.` }))) return
  await removeVault(v.id, v.name, (force) => Go.DeleteVault(v.id, force))
}

// Server vaults: s is the server ({ id, name }), c the vault on it.
const busyKey = (s, c) => s.id + c.id
export const serverVaultBusy = (s, c) => !!app.busy[busyKey(s, c)] || !!(c.vaultId && app.busy[c.vaultId])
export const openElsewhere = (c) => !!c.owner && !c.owner.mine && !c.owner.here && !c.mounted

export async function openServerVault(s, c) {
  let take = false
  if (openElsewhere(c)) {
    const heard = fmtAgo(Math.floor(Date.now() / 1000) - c.owner.quiet)
    if (!(await ask({ title: `${c.name} is open on ${c.owner.pc || 'another computer'}`, danger: true, confirmText: 'Take over',
      message: `Only one computer can use a vault at a time. Take it over only if that computer crashed or is off: it loses the vault at once, and what it did not write yet is lost. Last heard from it: ${heard}.` }))) return
    take = true
  }
  let password = ''
  if (c.hasPassword) {
    password = await promptText(`Open ${c.name}`, '', 'This vault also has a password.', { secret: true, confirmText: 'Open' })
    if (password === null) return
  }
  await during(busyKey(s, c), () => withVaultPIN(() => Go.OpenServerContainer(s.id, c.id, take, password), `${c.name} is open`, `Unlock your espvault to open ${c.name}.`).catch(() => {}))
  loadServer(s.id)
}

export async function renameServerVault(s, c) {
  const name = (await promptText('Rename vault', c.name))?.trim()
  if (!name || name === c.name) return
  await during(busyKey(s, c), () => run(() => Go.RenameServerContainer(s.id, c.id, name)))
  loadServer(s.id)
}

export async function deleteServerVault(s, c) {
  const elsewhere = openElsewhere(c)
  if (!(await ask({ title: `Delete ${c.name}?`, danger: true, confirmText: elsewhere ? 'Delete anyway' : 'Delete',
    message: `${elsewhere ? `It is open on ${c.owner.pc || 'another computer'} now, which loses it at once. ` : ''}The vault is deleted from ${s.name} and its keyfile from your espvault. Everything inside is gone for good, on every computer.` }))) return
  await removeVault(busyKey(s, c), c.name, (force) => Go.DeleteServerContainer(s.id, c.id, force || elsewhere))
  loadServer(s.id)
}

export async function changeServerVaultPassword(s, c) {
  await changePassword(busyKey(s, c), c, (old, next) => Go.ChangeServerContainerPassword(s.id, c.id, old, next))
  loadServer(s.id)
}

export async function serverVaultHome(s, c) {
  const how = await choose(`Bring ${c.name} to this computer`, [['move', 'Move it: only on this computer afterwards'], ['copy', `Copy it: also stays on ${s.name}`]], 'The whole vault file is downloaded and checked.', 'Choose place…')
  if (!how) return
  const path = await run(() => Go.PickVaultFile(true, c.name))
  if (typeof path !== 'string') return
  await during(busyKey(s, c), () => withVaultPIN(() => Go.MoveVaultToComputer(s.id, c.id, path, how === 'copy'), `${c.name} is on this computer now`).catch(() => {}))
  loadServer(s.id)
}

export const expandVault = (v) => { app.sheet = { type: 'expand', id: v.id, name: v.name, path: v.path, size: v.size, hasPassword: v.hasPassword, mounted: v.mounted } }
export const newKeyfile = (v) => { app.sheet = { type: 'rekey', id: v.id, name: v.name, hasPassword: v.hasPassword, mounted: v.mounted } }

// The menu of a server vault, the same on every page.
export const serverVaultMenu = (s, c) => [
  ...(c.mounted ? [{ icon: 'folder', label: 'Open folder', run: () => run(() => Go.OpenPath(c.mountPoint)) }] : []),
  { icon: 'edit', label: 'Rename', run: () => renameServerVault(s, c) },
  { icon: 'password', label: c.hasPassword ? 'Change password' : 'Add password', run: () => changeServerVaultPassword(s, c) },
  { icon: 'key', label: 'New keyfile', run: () => { app.sheet = { type: 'rekey', id: c.id, server: { id: s.id }, name: c.name, hasPassword: c.hasPassword, mounted: c.mounted } } },
  { icon: 'download', label: 'Bring to this computer', run: () => serverVaultHome(s, c) },
  { icon: 'trash', label: 'Delete', danger: true, run: () => deleteServerVault(s, c) },
]

export async function renameVault(v) {
  const name = await promptText('Rename vault', v.name)
  if (name && name !== v.name) { await run(() => Go.RenameVault(v.id, name)); changed() }
}

export async function forgetVault(v) {
  if (!(await ask({ title: `Remove ${v.name} from the list?`, confirmText: 'Remove', message: 'The vault file and its keyfile are kept. Add it again with “Open file”.' }))) return
  await run(() => Go.ForgetVault(v.id), 'Removed from the list')
  changed()
}

export const changeVaultPassword = (v) => changePassword(v.id, v, (old, next) => Go.ChangeVaultPassword(v.id, old, next))

async function changePassword(id, v, work) {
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
  await during(id, () => withVaultPIN(() => work(old, next), next ? 'Password changed' : 'Password removed').catch(() => {}))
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
  const to = servers.length === 1 ? servers[0].id : await choose(`Which server for ${v.name}?`, servers.map((s) => [s.id, serverTitle(s)]), '', 'Next')
  if (!to) return
  const server = servers.find((s) => s.id === to)
  const how = await choose(`Put ${v.name} on ${server.name}`, [['move', 'Move it: only on the server afterwards'], ['copy', 'Copy it: also stays on this computer']],
    'The vault file is copied to the server and checked. It then opens live from there, on every computer with this espvault, one at a time.', 'Start')
  if (!how) return
  await during(v.id, () => run(() => Go.MoveVaultToServer(v.id, to, how === 'copy'), `${v.name} is on the server now`))
  loadServer(to)
}
