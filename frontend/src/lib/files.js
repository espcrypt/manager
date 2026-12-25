import { app, Go, run, ask, withVaultPIN, toast, go, boardState, fmtBytes, folderOf, deviceLabel } from './store.svelte.js'
import { tr } from './i18n.js'
import { showReceived } from './send.svelte.js'

export const web = !!window.espcryptWeb
const EXT = /\.ef32$/i
export const isSealed = (path) => EXT.test(path ?? '')
export const nameOf = (path) => (path ?? '').split(/[\\/]/).pop()
const plain = (path) => nameOf(path).replace(EXT, '')

// Just started by a double click: the espvault is still being connected.
async function connected() {
  for (let i = 0; i < 40 && ['boot', 'searching', 'reading'].includes(boardState()); i++) await new Promise((r) => setTimeout(r, 250))
}

// The sheet that is open takes more files; one that is busy keeps its own.
export function filesSheet(mode, paths = []) {
  const open = app.sheet
  if (open?.type === 'files' && open.mode === mode && !open.busy) open.paths = [...new Set([...open.paths, ...paths])]
  else app.sheet = { type: 'files', mode, paths: [...new Set(paths)], busy: false }
}

export const dropFiles = (paths) => {
  const sealed = paths.filter(isSealed)
  if (sealed.length < paths.length) filesSheet('encrypt', paths.filter((p) => !isSealed(p)))
  else if (sealed.length === 1) openSealed(sealed[0])
  else if (sealed.length) filesSheet('decrypt', sealed)
}

export async function takeFiles() {
  const p = await Go.TakePendingFiles().catch(() => null)
  const some = p && [p.encrypt, p.decrypt, p.open].some((l) => l?.length)
  if (!some) return
  if (app.sheet?.type !== 'files') go('files')
  if (p.encrypt?.length) filesSheet('encrypt', p.encrypt)
  else if (p.decrypt?.length) filesSheet('decrypt', p.decrypt)
  for (const path of p.open ?? []) await openSealed(path)
}

export async function openSealed(path) {
  if (app.busy[path]) return
  app.busy[path] = true
  try {
    await connected()
    const name = plain(path)
    const done = await withVaultPIN(() => Go.OpenSealedFile(path), null, `Unlock your espvault to open ${name}.`)
    if (!done) return
    if (done.received) showReceived(done.received)
    else if (done.folder) filesSheet('decrypt', [path])
    else toast(`${name} is open. Changes are saved encrypted`)
  } finally { delete app.busy[path] }
}

export async function openSealedFile() {
  const path = await run(() => Go.PickSealedFile())
  if (typeof path === 'string') await openSealed(path)
}

export async function closeSealed(f) {
  app.busy[f.path] = true
  try { await run(() => Go.CloseSealedFile(f.open.id), `${plain(f.name)} is closed`) } finally { delete app.busy[f.path] }
}

async function remove(f) {
  const name = plain(f.name)
  if (!(await ask({ title: `Delete ${name}?`, danger: true, confirmText: 'Delete', message: `The encrypted file ${f.path} is deleted for good, not to the recycle bin. If there is no other copy, what is in it is gone.` }))) return
  await run(() => Go.DeleteSealedFile(f.path), `${name} is deleted`)
}

const states = {
  open: 'Open · changes are saved encrypted', saving: 'Open · saving…', saved: 'Open · changes are saved', inuse: 'A program still has it open; close it there',
}

export function sealedRow(f) {
  const path = f.path
  const busy = !!app.busy[path]
  const elsewhere = f.board && !app.devices.some((d) => deviceLabel(d) === f.board) ? ` · encrypted with ${f.board}` : ''
  const lift = f.folder || web ? { label: 'Decrypt', run: () => filesSheet('decrypt', [path]) } : { label: 'Open', run: () => openSealed(path) }
  return {
    id: 's' + path, icon: f.open ? 'unlock' : f.folder ? 'folder' : 'file', title: plain(f.name), busy, opened: f.open,
    sub: f.open ? tr(f.open.message) || states[f.open.state] || states.open : f.missing ? `Not found in ${folderOf(path)}` : `${fmtBytes(f.size)} · ${folderOf(path)}${elsewhere}`,
    tone: f.missing || ['failed', 'inuse'].includes(f.open?.state) ? 'text-warn' : f.open ? 'text-ok' : '',
    button: f.open ? { label: 'Close', run: () => closeSealed(f) } : { ...lift, primary: true, disabled: f.missing || !app.status.connected },
    press: f.missing || busy ? null : lift.run,
    menu: [
      ...(f.missing ? [] : [
        ...(f.folder || web ? [] : [{ icon: 'unlock', label: 'Decrypt', run: () => filesSheet('decrypt', [path]) }]),
        ...(web ? [] : [{ icon: 'folder', label: 'Show in folder', run: () => run(() => Go.RevealPath(path)) }]),
      ]),
      { icon: 'x', label: 'Remove from list', run: () => run(() => Go.ForgetSealedFile(path)) },
      ...(f.missing ? [] : [{ icon: 'trash', label: 'Delete', danger: true, run: () => remove(f) }]),
    ],
  }
}
