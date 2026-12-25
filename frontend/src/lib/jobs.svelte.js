// Work that takes a while, and the bar that shows it. Every call to the app that
// has a name below is a job; progress events belong to the job that causes them.
import * as raw from '../../wailsjs/go/app/App.js'

// What the bar says until the app itself reports more. An empty name stays
// hidden until then: those calls first open a window to choose a file, or their
// page shows what happens.
const names = {
  UnlockVault: 'Opening the vault…', LockVault: 'Locking the vault…', ForceLockVault: 'Locking the vault…', LockAllVaults: 'Locking your vaults…',
  CreateVault: 'Making the vault…', DeleteVault: 'Deleting the vault…', OpenVaultFile: 'Opening the vault…', RenameVault: 'Renaming the vault…',
  ChangeVaultPassword: 'Changing the vault password…', NewVaultKeyfile: 'Making a new keyfile…', ExpandVault: 'Making the vault larger…',
  OpenServerContainer: 'Opening the vault…', CreateServerContainer: 'Making the vault on the server…', DeleteServerContainer: 'Deleting the vault from the server…',
  RenameServerContainer: 'Renaming the vault…', ChangeServerContainerPassword: 'Changing the vault password…', NewServerContainerKeyfile: 'Making a new keyfile…',
  MoveVaultToServer: 'Copying the vault to the server…', MoveVaultToComputer: 'Copying the vault to this computer…',
  CreateServerVault: 'Making the shared folder…', OpenServerVault: 'Opening the shared folder…', CloseServerVault: 'Closing the shared folder…',
  DeleteServerVault: 'Deleting the shared folder…', RenameServerVault: 'Renaming the shared folder…',
  MeasureServer: 'Measuring the connection…', SetServerAddresses: 'Checking the addresses…', RemoveServer: 'Removing the server…', RenameServer: 'Renaming the server…',
  OpenServerFile: 'Getting the file from the server…', RenameServerEntry: 'Renaming…', MakeServerFolder: 'Making the folder…',
  CreateMachine: 'Making the machine…', CreateServerMachine: 'Making the machine on the server…', StartMachine: 'Starting the machine…', StartServerMachine: 'Starting the machine…',
  StopMachine: 'Stopping the machine…', StopServerMachine: 'Stopping the machine…', DeleteMachine: 'Deleting the machine…', DeleteServerMachine: 'Deleting the machine from the server…',
  UpdateMachine: 'Saving the machine…', UpdateServerMachine: 'Saving the machine…', UpgradeServerMachine: 'Making the disk safer…', OpenMachineFile: 'Opening the machine…',
  MoveMachineToServer: 'Copying the machine to the server…', MoveMachineToComputer: 'Copying the machine to this computer…', MakeMachinePortable: 'Copying the machine…',
  RedoMachineSetup: 'Preparing the setup…', RedoServerMachineSetup: 'Preparing the setup…', InstallQEMU: 'Installing QEMU…', VCInstall: 'Installing VeraCrypt…',
  SetupMachineSSH: '',
  NewSSHKey: 'Making the SSH key on your espvault…', GenerateSSHKey: 'Making the SSH key on your espvault…', DeleteSSHKey: 'Deleting the SSH key…', RenameSSHKey: 'Renaming…', UseKeyForSSH: 'Saving…',
  GenerateKey: 'Making the key on your espvault…', GenerateRSAKey: 'Making the key on your espvault…', DeleteRSAKey: 'Deleting the key…', RenameRSAKey: 'Renaming…',
  ImportPickedRSAKey: 'Storing the key on your espvault…', ImportRSAKeyText: 'Storing the key on your espvault…', ImportCertificateText: 'Storing the certificate…',
  CreateSelfSigned: 'Making the certificate…', RemoveCertificate: 'Removing the certificate…', SignSSHCertificate: 'Signing the certificate…', SignPGPMessage: 'Signing the message…',
  CreateKeyfile: 'Making the keyfile on your espvault…', DeleteDataObject: 'Deleting…', RenameDataObject: 'Renaming…',
  SaveAccount: 'Saving the account…', DeleteAccount: 'Deleting the account…', CommitPasswordImport: 'Storing the accounts on your espvault…',
  AddTOTPSlot: 'Saving on your espvault…', AddPasswordSlot: 'Saving on your espvault…', UpdateSlot: 'Saving on your espvault…', DeleteTOTPSlot: 'Deleting…',
  AddStaticKey: 'Saving on your espvault…', DeleteStaticKey: 'Deleting the key…', DeletePasskey: 'Deleting the passkey…', RenamePasskey: 'Renaming…',
  SyncMirrorNow: 'Comparing your espvaults…', SwapMirror: 'Swapping…', StartMirror: 'Starting the sync…', ResolveMirrorConflict: 'Syncing your espvaults…', BackupNow: 'Making a backup…', ServerBackups: 'Looking for backups on the server…', OpenServerBackup: 'Getting the backup from the server…', DecryptBackup: '', RestoreBackup: 'Restoring the backup…',
  EncryptFiles: 'Encrypting…', DecryptFiles: 'Decrypting…', OpenSealedFile: 'Opening the file…', CloseSealedFile: 'Saving and closing…', CloseAllSealedFiles: 'Saving and closing…',
  SendFiles: 'Encrypting…', SendText: '', SaveReceiveCode: '', OpenReceiveCode: '', MakeReceiveCode: 'Making the code on your espvault…', OpenReceivedText: 'Opening the message…', SaveReceived: 'Decrypting…', SignFirmware: '',
  SetWireless: 'Saving the Wi-Fi settings…', PairWireless: 'Pairing this computer…', UnpairWireless: 'Removing the computer…', SetLEDBrightness: '',
  FlashFirmware: 'Installing the firmware…', UpdateVaultFirmware: 'Updating the firmware…', UpdatePasskeyFirmware: 'Updating the firmware…', ESPChipInfo: 'Reading the chip…', ResetEspvault: '', InstallUpdate: 'Downloading the update…',
  BackupToFile: '', RestoreFromFile: '', SignPrograms: '', SignFileWithRSAKey: '', VerifyFileWithRSAKey: '',
}

// Every kind of progress event, and the calls that can cause it. One call often
// reports in two kinds (the server, then the vault): still one job, one bar.
const STORE = ['server', 'vault', 'vm']
const causes = { flash: /^FlashFirmware$/, vaultupdate: /^UpdateVaultFirmware$/, passkeyupdate: /^UpdatePasskeyFirmware$/, update: /^InstallUpdate$/, vcinstall: /^VCInstall$/, files: /^(EncryptFiles|DecryptFiles|OpenSealedFile|SendFiles|SaveReceived)$/ }
const stores = /Vault|Container|Machine|Server|Keyfile|QEMU/
const canCause = (name, task) => (STORE.includes(task) ? stores.test(name) && !causes.vaultupdate.test(name) : causes[task]?.test(name) ?? false)

// Work that goes the same way every time. How long each step took is remembered,
// so that the bar shows the real step and moves at the speed measured before.
// Anything that waits for a person or depends on a size is not in here.
const timed = new Set(['UnlockVault', 'OpenServerContainer', 'LockVault', 'ForceLockVault', 'StartMachine', 'StartServerMachine', 'OpenServerVault', 'CloseServerVault', 'MeasureServer'])
const KEEP = 'job-times'
let times = {}
try { times = JSON.parse(localStorage.getItem(KEEP)) ?? {} } catch {}
const stage = (text) => text.split(' ')[0].replace('…', '')

const SHOW_AFTER = 400
const DONE_FOR = 700
const QUIET = 15000
// The time left follows the speed of the last while, not of the whole job.
const RECENT = 8000
// These count in KB, so their speed means something.
const SIZED = ['server', 'vm']

export const jobs = $state({ list: [], sheets: [] })
export const shownJobs = (sheet = null) =>
  jobs.list.filter((j) => j.shown && (sheet === null ? !jobs.sheets.includes(j.sheet) : j.sheet === sheet))

let last = 0
const find = (id) => jobs.list.find((j) => j.id === id)
const drop = (id) => { jobs.list = jobs.list.filter((j) => j.id !== id) }

function begin(name, text, task = '') {
  const id = ++last
  const now = Date.now()
  jobs.list.push({
    id, name, task, text, done: 0, total: 0, left: 0, speed: 0, ended: false, shown: false, sheet: jobs.sheets.at(-1) ?? 0, marks: [], timer: 0,
    said: [text], steps: [{ stage: stage(text), at: now }], plan: timed.has(name) ? times[name] ?? null : null,
  })
  if (text) setTimeout(() => { const j = find(id); if (j) j.shown = true }, SHOW_AFTER)
  return id
}

function end(id, ok) {
  const j = find(id)
  if (!j || j.ended) return
  clearTimeout(j.timer)
  if (ok && timed.has(j.name)) remember(j)
  // What failed says so itself; a full bar would tell the opposite.
  if (!ok || !j.shown) return drop(id)
  Object.assign(j, { ended: true, done: 1, total: 1, left: 0, speed: 0 })
  setTimeout(() => drop(id), DONE_FOR)
}

function remember(j) {
  const now = Date.now()
  const took = j.steps.map((s, i) => ({ stage: s.stage, ms: (j.steps[i + 1]?.at ?? now) - s.at }))
  const before = times[j.name]
  const same = before?.length === took.length && before.every((s, i) => s.stage === took[i].stage)
  times[j.name] = took.map((s, i) => ({ stage: s.stage, ms: Math.round(same ? (before[i].ms + s.ms) / 2 : s.ms) }))
  try { localStorage.setItem(KEEP, JSON.stringify(times)) } catch {}
}

// How far a job is: { part: 0..1 or null when nobody can know, step, steps }.
export function reach(j, now) {
  if (j.ended) return { part: 1, step: 0, steps: 0 }
  const at = j.steps.length
  const known = j.plan && at <= j.plan.length && j.steps.every((s, i) => s.stage === j.plan[i].stage)
  const step = known && j.plan.length > 1 ? at : 0
  const steps = step ? j.plan.length : 0
  if (j.total > 0) return { part: Math.min(1, j.done / j.total), counted: true, step, steps }
  const all = known ? j.plan.reduce((n, s) => n + s.ms, 0) : 0
  if (!all) return { part: null, step, steps }
  const before = j.plan.slice(0, at - 1).reduce((n, s) => n + s.ms, 0)
  // Slower than the other times: wait before the end of this step, never past it.
  const mine = Math.min(j.plan[at - 1].ms * 0.95, Math.max(0, now - j.steps[at - 1].at))
  return { part: (before + mine) / all, step, steps }
}

function owner(p) {
  const able = jobs.list.filter((j) => !j.ended && (j.alone ? j.task === p.task : canCause(j.name, p.task)))
  // With two at once, the words tell whose it is.
  return able.findLast((j) => j.text === p.text) ?? able.findLast((j) => j.said.includes(p.text)) ?? able.at(-1)
}

export function onProgress(p) {
  let j = owner(p)
  if (!j) {
    // Something the app does by itself. Nobody tells when it is ready, so only
    // show it when it counts to an end.
    if (!(p.total > 0) || p.done >= p.total) return
    j = find(begin('', '', p.task))
    j.alone = true
  }
  if (p.text && p.text !== j.text) {
    Object.assign(j, { text: p.text, done: 0, total: 0, left: 0, speed: 0, marks: [] })
    j.said.push(p.text)
    const next = stage(p.text)
    if (j.steps.at(-1).stage !== next) j.steps.push({ stage: next, at: Date.now() })
  }
  if (p.total > 0) {
    const now = Date.now()
    if (p.total !== j.total) Object.assign(j, { marks: [], left: 0, speed: 0 })
    j.done = p.total === j.total ? Math.max(j.done, p.done) : p.done
    j.total = p.total
    if (!j.marks.length || now - j.marks.at(-1).at >= 500) j.marks.push({ at: now, done: j.done })
    while (j.marks.length > 2 && now - j.marks[1].at >= RECENT) j.marks.shift()
    const time = (now - j.marks[0].at) / 1000
    const moved = j.done - j.marks[0].done
    if (time > 2 && moved > 0) {
      j.left = (time * (j.total - j.done)) / moved
      j.speed = SIZED.includes(p.task) ? (moved * 1024) / time : 0
    }
  } else Object.assign(j, { done: 0, total: 0, left: 0, speed: 0, marks: [] })
  if (j.alone) {
    j.shown = !!j.text
    clearTimeout(j.timer)
    const { id } = j
    j.timer = setTimeout(() => end(id, false), QUIET)
    if (p.total > 0 && p.done >= p.total) end(id, true)
  } else if (!names[j.name] && j.text) j.shown = true
}

function tracked(name, call) {
  return async (...args) => {
    const id = begin(name, names[name])
    try {
      const result = await call(...args)
      end(id, true)
      return result
    } catch (e) {
      end(id, false)
      throw e
    }
  }
}

export const Go = Object.fromEntries(Object.entries(raw).map(([name, call]) => [name, name in names ? tracked(name, call) : call]))
