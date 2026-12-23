// Work that takes a while, and the bar that shows it. Every call to the app that
// has a name below is a job; progress events belong to the job that causes them.
import * as raw from '../../wailsjs/go/main/App.js'

// What the bar says until the app itself reports more. An empty name stays
// hidden until then: those calls first open a window to choose a file, or their
// page shows what happens.
const names = {
  UnlockVault: 'Opening the vault…', LockVault: 'Locking the vault…', ForceLockVault: 'Locking the vault…', LockAllVaults: 'Locking your vaults…',
  CreateVault: 'Making the vault…', DeleteVault: 'Deleting the vault…', OpenVaultFile: 'Opening the vault…', RenameVault: 'Renaming the vault…',
  ChangeVaultPassword: 'Changing the vault password…', NewVaultKeyfile: 'Making a new keyfile…',
  OpenServerContainer: 'Opening the vault…', CreateServerContainer: 'Making the vault on the server…', DeleteServerContainer: 'Deleting the vault from the server…',
  RenameServerContainer: 'Renaming the vault…', ChangeServerContainerPassword: 'Changing the vault password…', NewServerContainerKeyfile: 'Making a new keyfile…',
  MoveVaultToServer: 'Copying the vault to the server…', MoveVaultToComputer: 'Copying the vault to this computer…',
  CreateServerVault: 'Making the shared folder…', OpenServerVault: 'Opening the shared folder…', CloseServerVault: 'Closing the shared folder…',
  DeleteServerVault: 'Deleting the shared folder…', RenameServerVault: 'Renaming the shared folder…',
  MeasureServer: 'Measuring the connection…', MoveServer: 'Checking the new address…', RemoveServer: 'Removing the server…', RenameServer: 'Renaming the server…',
  OpenServerFile: 'Getting the file from the server…', RenameServerEntry: 'Renaming…', MakeServerFolder: 'Making the folder…',
  CreateMachine: 'Making the machine…', CreateServerMachine: 'Making the machine on the server…', StartMachine: 'Starting the machine…', StartServerMachine: 'Starting the machine…',
  StopMachine: 'Stopping the machine…', StopServerMachine: 'Stopping the machine…', DeleteMachine: 'Deleting the machine…', DeleteServerMachine: 'Deleting the machine from the server…',
  UpdateMachine: 'Saving the machine…', UpdateServerMachine: 'Saving the machine…', UpgradeServerMachine: 'Making the disk safer…', OpenMachineFile: 'Opening the machine…',
  MoveMachineToServer: 'Copying the machine to the server…', MoveMachineToComputer: 'Copying the machine to this computer…', MakeMachinePortable: 'Copying the machine…',
  RedoMachineSetup: 'Preparing the setup…', RedoServerMachineSetup: 'Preparing the setup…', PrepareUSBDevice: 'Preparing the USB device…', InstallQEMU: 'Installing QEMU…', VCInstall: 'Installing VeraCrypt…',
  SetupMachineSSH: '',
  NewSSHKey: 'Making the SSH key on your espvault…', GenerateSSHKey: 'Making the SSH key on your espvault…', DeleteSSHKey: 'Deleting the SSH key…', RenameSSHKey: 'Renaming…', UseKeyForSSH: 'Saving…',
  GenerateKey: 'Making the key on your espvault…', GenerateRSAKey: 'Making the key on your espvault…', DeleteRSAKey: 'Deleting the key…', RenameRSAKey: 'Renaming…',
  ImportPickedRSAKey: 'Storing the key on your espvault…', ImportRSAKeyText: 'Storing the key on your espvault…', ImportCertificateText: 'Storing the certificate…',
  CreateSelfSigned: 'Making the certificate…', RemoveCertificate: 'Removing the certificate…', SignSSHCertificate: 'Signing the certificate…', SignPGPMessage: 'Signing the message…',
  CreateKeyfile: 'Making the keyfile on your espvault…', DeleteDataObject: 'Deleting…', RenameDataObject: 'Renaming…',
  SaveAccount: 'Saving the account…', DeleteAccount: 'Deleting the account…', CommitPasswordImport: 'Storing the accounts on your espvault…',
  AddTOTPSlot: 'Saving on your espvault…', AddPasswordSlot: 'Saving on your espvault…', UpdateSlot: 'Saving on your espvault…', DeleteTOTPSlot: 'Deleting…',
  AddStaticKey: 'Saving on your espvault…', DeleteStaticKey: 'Deleting the key…', DeletePasskey: 'Deleting the passkey…', RenamePasskey: 'Renaming…',
  SyncMirrorNow: 'Comparing your espvaults…', SwapMirror: 'Swapping…', StartMirror: 'Starting the sync…', ResolveMirrorConflict: 'Syncing your espvaults…', BackupNow: 'Making a backup…', DecryptBackup: '', RestoreBackup: 'Restoring the backup…',
  SetWireless: 'Saving the Wi-Fi settings…', PairWireless: 'Pairing this computer…', UnpairWireless: 'Removing the computer…', SetLEDBrightness: '',
  FlashFirmware: 'Installing the firmware…', UpdateVaultFirmware: 'Updating the firmware…', UpdatePasskeyFirmware: 'Updating the firmware…', ESPChipInfo: 'Reading the chip…', InstallUpdate: 'Downloading the update…',
  BackupToFile: '', RestoreFromFile: '', SignPrograms: '', SignFileWithRSAKey: '', VerifyFileWithRSAKey: '',
}

const SHOW_AFTER = 400
const DONE_FOR = 700
const QUIET = 15000

export const jobs = $state({ list: [], sheets: [] })
export const shownJobs = (sheet = null) =>
  jobs.list.filter((j) => j.shown && (sheet === null ? !jobs.sheets.includes(j.sheet) : j.sheet === sheet))

let last = 0
const find = (id) => jobs.list.find((j) => j.id === id)
const drop = (id) => { jobs.list = jobs.list.filter((j) => j.id !== id) }

function begin(text, task = '') {
  const id = ++last
  jobs.list.push({ id, task, text, done: 0, total: 0, left: 0, ended: false, shown: false, sheet: jobs.sheets.at(-1) ?? 0, from: null, timer: 0 })
  if (text) setTimeout(() => { const j = find(id); if (j) j.shown = true }, SHOW_AFTER)
  return id
}

function end(id, ok) {
  const j = find(id)
  if (!j || j.ended) return
  clearTimeout(j.timer)
  // What failed says so itself; a full bar would tell the opposite.
  if (!ok || !j.shown) return drop(id)
  Object.assign(j, { ended: true, done: 1, total: 1, left: 0 })
  setTimeout(() => drop(id), DONE_FOR)
}

export function onProgress(p) {
  const active = jobs.list.filter((j) => !j.ended)
  let j = active.findLast((x) => x.task === p.task) ?? active.findLast((x) => !x.task)
  if (!j) {
    // Something the app does by itself: nobody tells when it is ready.
    const id = begin('', p.task)
    j = find(id)
    j.alone = true
  }
  j.task = p.task
  if (p.text && p.text !== j.text) Object.assign(j, { text: p.text, done: 0, total: 0, left: 0, from: null })
  if (p.total > 0) {
    const now = Date.now()
    if (p.total !== j.total) j.from = { at: now, done: p.done }
    j.done = p.total === j.total ? Math.max(j.done, p.done) : p.done
    j.total = p.total
    const time = (now - j.from.at) / 1000
    const moved = j.done - j.from.done
    if (time > 3 && moved > 0) j.left = (time * (j.total - j.done)) / moved
  } else Object.assign(j, { done: 0, total: 0, left: 0, from: null })
  if (j.text) j.shown = true
  if (j.alone) {
    clearTimeout(j.timer)
    const { id } = j
    j.timer = setTimeout(() => end(id, false), QUIET)
    if (p.total > 0 && p.done >= p.total) end(id, true)
  }
}

function tracked(name, call) {
  return async (...args) => {
    const id = begin(names[name])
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
