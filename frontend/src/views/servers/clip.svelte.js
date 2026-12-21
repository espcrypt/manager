import { Go, run } from '../../lib/store.svelte.js'

export const mac = /Mac/.test(navigator.userAgent)

export const clip = $state({ op: '', place: '', paths: [], at: 0 })

export const joinPath = (dir, name) => (dir.endsWith('/') ? dir + name : dir + '/' + name)
export const parentPath = (dir) => {
  const i = dir.replace(/\/+$/, '').lastIndexOf('/')
  return i <= 0 ? '/' : dir.slice(0, i)
}
export const baseName = (p) => String(p).replace(/[\\/]+$/, '').split(/[\\/]/).pop()

export const conflict = $state({ open: null })

function chooseConflict(names) {
  return new Promise((resolve) => { conflict.open = { names, resolve } })
}

export async function transfer(req) {
  const names = await run(() => Go.TransferConflicts(req))
  if (names === undefined) return false
  let policy = ''
  if (Array.isArray(names) && names.length) {
    policy = await chooseConflict(names)
    if (!policy) return false
  }
  return (await run(() => Go.StartTransfer({ ...req, policy }))) !== undefined
}
