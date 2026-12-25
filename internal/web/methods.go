package web

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"reflect"
	"runtime/debug"

	"espcrypt/internal/app"
)

// methods is what a browser can call: the methods the pages use, and nothing
// else. A new method of App is not reachable before it is added here.
func methods(a *app.App) map[string]reflect.Value {
	out := map[string]reflect.Value{}
	for name, f := range map[string]any{
		"AddKeyToServer":                a.AddKeyToServer,
		"AddPasswordSlot":               a.AddPasswordSlot,
		"AddStaticKey":                  a.AddStaticKey,
		"AddTOTPSlot":                   a.AddTOTPSlot,
		"AppVersion":                    a.AppVersion,
		"BackupNow":                     a.BackupNow,
		"SetBackupServer":               a.SetBackupServer,
		"ServerBackups":                 a.ServerBackups,
		"OpenServerBackup":              a.OpenServerBackup,
		"BackupToFile":                  a.BackupToFile,
		"CancelPasswordImport":          a.CancelPasswordImport,
		"CancelTransfer":                a.CancelTransfer,
		"ChangePIN":                     a.ChangePIN,
		"ChangePasskeyPIN":              a.ChangePasskeyPIN,
		"ChangeServerContainerPassword": a.ChangeServerContainerPassword,
		"ChangeVaultPassword":           a.ChangeVaultPassword,
		"CheckForUpdate":                a.CheckForUpdate,
		"CheckLeakedPasswords":          a.CheckLeakedPasswords,
		"CheckPasswords":                a.CheckPasswords,
		"CheckProgram":                  a.CheckProgram,
		"CheckServer":                   a.CheckServer,
		"ChooseBackupFolder":            a.ChooseBackupFolder,
		"ChooseDownloadFolder":          a.ChooseDownloadFolder,
		"ChooseDriveFolder":             a.ChooseDriveFolder,
		"ChooseISO":                     a.ChooseISO,
		"ChooseServerKey":               a.ChooseServerKey,
		"ChooseUploads":                 a.ChooseUploads,
		"ClearLogs":                     a.ClearLogs,
		"ClearTransfers":                a.ClearTransfers,
		"CloseBackup":                   a.CloseBackup,
		"CloseAllSealedFiles":           a.CloseAllSealedFiles,
		"CloseSealedFile":               a.CloseSealedFile,
		"EncryptFiles":                  a.EncryptFiles,
		"DecryptFiles":                  a.DecryptFiles,
		"DeleteSealedFile":              a.DeleteSealedFile,
		"ForgetSealedFile":              a.ForgetSealedFile,
		"Language":                      a.Language,
		"ListSealedFiles":               a.ListSealedFiles,
		"LookAtFiles":                   a.LookAtFiles,
		"ListReceiveCodes":              a.ListReceiveCodes,
		"MakeReceiveCode":               a.MakeReceiveCode,
		"SaveReceiveCode":               a.SaveReceiveCode,
		"OpenReceiveCode":               a.OpenReceiveCode,
		"ForgetReceiveCode":             a.ForgetReceiveCode,
		"CheckReceiveCode":              a.CheckReceiveCode,
		"SendFiles":                     a.SendFiles,
		"SendText":                      a.SendText,
		"OpenReceivedText":              a.OpenReceivedText,
		"PickSaveFolder":                a.PickSaveFolder,
		"SaveReceived":                  a.SaveReceived,
		"FirmwareSigningKeys":           a.FirmwareSigningKeys,
		"SignFirmware":                  a.SignFirmware,
		"OpenSealedFile":                a.OpenSealedFile,
		"PickFilesToSeal":               a.PickFilesToSeal,
		"PickSealedFile":                a.PickSealedFile,
		"StopFiles":                     a.StopFiles,
		"TakePendingFiles":              a.TakePendingFiles,
		"CloseServerFile":               a.CloseServerFile,
		"CloseServerSetup":              a.CloseServerSetup,
		"CloseServerVault":              a.CloseServerVault,
		"CodeSigningKeys":               a.CodeSigningKeys,
		"CommitPasswordImport":          a.CommitPasswordImport,
		"ConfirmOnBoard":                a.ConfirmOnBoard,
		"ConnectVaultDevice":            a.ConnectVaultDevice,
		"CopyAccountField":              a.CopyAccountField,
		"CopySlot":                      a.CopySlot,
		"CopyStaticKey":                 a.CopyStaticKey,
		"CopyText":                      a.CopyText,
		"CreateCSR":                     a.CreateCSR,
		"CreateKeyfile":                 a.CreateKeyfile,
		"CreateMachine":                 a.CreateMachine,
		"CreateSelfSigned":              a.CreateSelfSigned,
		"CreateServerContainer":         a.CreateServerContainer,
		"CreateServerMachine":           a.CreateServerMachine,
		"CreateVault":                   a.CreateVault,
		"DecryptBackup":                 a.DecryptBackup,
		"DeleteAccount":                 a.DeleteAccount,
		"DeleteDataObject":              a.DeleteDataObject,
		"DeleteMachine":                 a.DeleteMachine,
		"DeletePasskey":                 a.DeletePasskey,
		"DeleteRSAKey":                  a.DeleteRSAKey,
		"DeleteSSHKey":                  a.DeleteSSHKey,
		"DeleteServerContainer":         a.DeleteServerContainer,
		"DeleteServerMachine":           a.DeleteServerMachine,
		"DeleteServerVault":             a.DeleteServerVault,
		"DeleteStaticKey":               a.DeleteStaticKey,
		"DeleteTOTPSlot":                a.DeleteTOTPSlot,
		"DeleteVault":                   a.DeleteVault,
		"DescribeRSAKeyText":            a.DescribeRSAKeyText,
		"Disconnect":                    a.Disconnect,
		"ESPChipInfo":                   a.ESPChipInfo,
		"EnableChipKey":                 a.EnableChipKey,
		"EnableSecureBoot":              a.EnableSecureBoot,
		"ExportCertificate":             a.ExportCertificate,
		"ExportDataObject":              a.ExportDataObject,
		"ExportPGPPublicKey":            a.ExportPGPPublicKey,
		"ExportPKCS12":                  a.ExportPKCS12,
		"ExportRSAPrivateKey":           a.ExportRSAPrivateKey,
		"ExportRSAPublicKey":            a.ExportRSAPublicKey,
		"ExportSSHPublicKey":            a.ExportSSHPublicKey,
		"FlashFirmware":                 a.FlashFirmware,
		"ForceLockVault":                a.ForceLockVault,
		"ForgetPickedRSAKey":            a.ForgetPickedRSAKey,
		"ForgetVault":                   a.ForgetVault,
		"ExpandVault":                   a.ExpandVault,
		"ForgetAllQuickUnlock":          a.ForgetAllQuickUnlock,
		"ForgetQuickUnlock":             a.ForgetQuickUnlock,
		"FreeSpaceGB":                   a.FreeSpaceGB,
		"GenerateKey":                   a.GenerateKey,
		"GeneratePassword":              a.GeneratePassword,
		"GetAccount":                    a.GetAccount,
		"GetAutoBackup":                 a.GetAutoBackup,
		"GetLEDSettings":                a.GetLEDSettings,
		"GetLogs":                       a.GetLogs,
		"GetMirrorStatus":               a.GetMirrorStatus,
		"GetRestoreBudget":              a.GetRestoreBudget,
		"GetStatus":                     a.GetStatus,
		"GetUnlocking":                  a.GetUnlocking,
		"GetWireless":                   a.GetWireless,
		"GetWirelessSearch":             a.GetWirelessSearch,
		"GitSigningStatus":              a.GitSigningStatus,
		"HardenState":                   a.HardenState,
		"Health":                        a.Health,
		"ImportCertificate":             a.ImportCertificate,
		"ImportCertificateText":         a.ImportCertificateText,
		"ImportKeyfile":                 a.ImportKeyfile,
		"ImportPickedRSAKey":            a.ImportPickedRSAKey,
		"ImportRSAKeyText":              a.ImportRSAKeyText,
		"InitializeVaultStorage":        a.InitializeVaultStorage,
		"InstallQEMU":                   a.InstallQEMU,
		"InstallUpdate":                 a.InstallUpdate,
		"IssueCertificate":              a.IssueCertificate,
		"ListAccounts":                  a.ListAccounts,
		"ListDataObjects":               a.ListDataObjects,
		"ListFirmwareReleases":          a.ListFirmwareReleases,
		"ListPasskeyDevices":            a.ListPasskeyDevices,
		"ListPasskeys":                  a.ListPasskeys,
		"ListRSAKeys":                   a.ListRSAKeys,
		"ListSSHKeys":                   a.ListSSHKeys,
		"ListSerialPorts":               a.ListSerialPorts,
		"ListServerFolder":              a.ListServerFolder,
		"ListServers":                   a.ListServers,
		"ListStaticKeys":                a.ListStaticKeys,
		"ListTOTPSlots":                 a.ListTOTPSlots,
		"ListTransfers":                 a.ListTransfers,
		"ListUSBDevices":                a.ListUSBDevices,
		"ListVaultDevices":              a.ListVaultDevices,
		"ListVaults":                    a.ListVaults,
		"LiveTraffic":                   a.LiveTraffic,
		"LockAllVaults":                 a.LockAllVaults,
		"LockVault":                     a.LockVault,
		"Login":                         a.Login,
		"Logout":                        a.Logout,
		"MakeMachinePortable":           a.MakeMachinePortable,
		"MakeServerFolder":              a.MakeServerFolder,
		"MeasureServer":                 a.MeasureServer,
		"MoveMachineToComputer":         a.MoveMachineToComputer,
		"MoveMachineToServer":           a.MoveMachineToServer,
		"MoveVaultToComputer":           a.MoveVaultToComputer,
		"MoveVaultToServer":             a.MoveVaultToServer,
		"NewSSHKey":                     a.NewSSHKey,
		"NewServerContainerKeyfile":     a.NewServerContainerKeyfile,
		"NewVaultKeyfile":               a.NewVaultKeyfile,
		"OpenBackup":                    a.OpenBackup,
		"OpenMachineFile":               a.OpenMachineFile,
		"OpenMachineScreen":             a.OpenMachineScreen,
		"OpenServerContainer":           a.OpenServerContainer,
		"OpenServerFile":                a.OpenServerFile,
		"OpenServerVault":               a.OpenServerVault,
		"OpenVaultFile":                 a.OpenVaultFile,
		"PGPPublicKey":                  a.PGPPublicKey,
		"PairWireless":                  a.PairWireless,
		"PamRegister":                   a.PamRegister,
		"PamStatus":                     a.PamStatus,
		"PickFirmwareFile":              a.PickFirmwareFile,
		"PickMachineFile":               a.PickMachineFile,
		"PickRSAKeyFile":                a.PickRSAKeyFile,
		"PickVaultFile":                 a.PickVaultFile,
		"ProbeServer":                   a.ProbeServer,
		"QuickUnlock":                   a.QuickUnlock,
		"QuickUnlockStatus":             a.QuickUnlockStatus,
		"RedoMachineSetup":              a.RedoMachineSetup,
		"RedoServerMachineSetup":        a.RedoServerMachineSetup,
		"RemoveCertificate":             a.RemoveCertificate,
		"RemoveServer":                  a.RemoveServer,
		"RenameDataObject":              a.RenameDataObject,
		"RenamePasskey":                 a.RenamePasskey,
		"RenameRSAKey":                  a.RenameRSAKey,
		"RenameSSHKey":                  a.RenameSSHKey,
		"RenameServer":                  a.RenameServer,
		"RenameServerContainer":         a.RenameServerContainer,
		"RenameServerEntry":             a.RenameServerEntry,
		"RenameServerVault":             a.RenameServerVault,
		"RenameVault":                   a.RenameVault,
		"ResetEspvault":                 a.ResetEspvault,
		"ResetPasskeyDevice":            a.ResetPasskeyDevice,
		"ResolveMirrorConflict":         a.ResolveMirrorConflict,
		"RestoreBackup":                 a.RestoreBackup,
		"RetryServerSetup":              a.RetryServerSetup,
		"RevealVault":                   a.RevealVault,
		"SSHKeyTypes":                   a.SSHKeyTypes,
		"SaveAccount":                   a.SaveAccount,
		"SaveSSHCertificate":            a.SaveSSHCertificate,
		"SaveServerFile":                a.SaveServerFile,
		"SaveSettings":                  a.SaveSettings,
		"SelectPasswordImportFile":      a.SelectPasswordImportFile,
		"SelectTOTPImportFile":          a.SelectTOTPImportFile,
		"ServerBoardKeys":               a.ServerBoardKeys,
		"ServerContents":                a.ServerContents,
		"ServerHome":                    a.ServerHome,
		"ServerMachines":                a.ServerMachines,
		"ServerOpenFiles":               a.ServerOpenFiles,
		"ServerSetupState":              a.ServerSetupState,
		"ServerVaultKey":                a.ServerVaultKey,
		"ServerVaults":                  a.ServerVaults,
		"SetActiveVaultDevice":          a.SetActiveVaultDevice,
		"SetAgentEnvironment":           a.SetAgentEnvironment,
		"SetAutoBackup":                 a.SetAutoBackup,
		"SetBoardConfirm":               a.SetBoardConfirm,
		"SetLEDBrightness":              a.SetLEDBrightness,
		"SetPasskeyPIN":                 a.SetPasskeyPIN,
		"SetPasskeyTouch":               a.SetPasskeyTouch,
		"SetSSHConfig":                  a.SetSSHConfig,
		"SetServerAddresses":            a.SetServerAddresses,
		"SetWireless":                   a.SetWireless,
		"SetupGitSigning":               a.SetupGitSigning,
		"SetupMachineSSH":               a.SetupMachineSSH,
		"SetupVaultPIN":                 a.SetupVaultPIN,
		"ShowBackupFolder":              a.ShowBackupFolder,
		"SignCSRFile":                   a.SignCSRFile,
		"SignFileWithRSAKey":            a.SignFileWithRSAKey,
		"SignPGPMessage":                a.SignPGPMessage,
		"SignPrograms":                  a.SignPrograms,
		"SignSSHCertificate":            a.SignSSHCertificate,
		"StartAgent":                    a.StartAgent,
		"StartMachine":                  a.StartMachine,
		"StartMirror":                   a.StartMirror,
		"StartServerMachine":            a.StartServerMachine,
		"StartServerSetup":              a.StartServerSetup,
		"StartTransfer":                 a.StartTransfer,
		"StopAgent":                     a.StopAgent,
		"StopGitSigning":                a.StopGitSigning,
		"StopMachine":                   a.StopMachine,
		"StopMachineSSH":                a.StopMachineSSH,
		"StopMirror":                    a.StopMirror,
		"StopServerMachine":             a.StopServerMachine,
		"SwapMirror":                    a.SwapMirror,
		"SyncMirrorNow":                 a.SyncMirrorNow,
		"TimestampURL":                  a.TimestampURL,
		"TransferConflicts":             a.TransferConflicts,
		"TurnOffPassphrase":             a.TurnOffPassphrase,
		"TurnOnPassphrase":              a.TurnOnPassphrase,
		"UnlockVault":                   a.UnlockVault,
		"UnlockVaultDevice":             a.UnlockVaultDevice,
		"UnpairWireless":                a.UnpairWireless,
		"UpdateMachine":                 a.UpdateMachine,
		"UpdateServerMachine":           a.UpdateServerMachine,
		"UpdateSlot":                    a.UpdateSlot,
		"UpdateVaultFirmware":           a.UpdateVaultFirmware,
		"UpgradeServerMachine":          a.UpgradeServerMachine,
		"UseKeyForSSH":                  a.UseKeyForSSH,
		"VCInfo":                        a.VCInfo,
		"VCInstall":                     a.VCInstall,
		"VMKeyfiles":                    a.VMKeyfiles,
		"VMOverview":                    a.VMOverview,
		"VerifyCertificateFile":         a.VerifyCertificateFile,
		"VerifyFileWithRSAKey":          a.VerifyFileWithRSAKey,
		"VerifyPGPMessage":              a.VerifyPGPMessage,
		"WinkPasskeyDevice":             a.WinkPasskeyDevice,
		// The keys of paired boards stay here: no page shows them.
		"GetSettings": func() app.Settings {
			s := a.GetSettings()
			s.Wireless, s.SSHKeys = nil, nil
			return s
		},
		// Only a folder, or a server file that is open: this starts whatever
		// program belongs to the path.
		"OpenPath": func(p string) error {
			if st, err := os.Stat(p); err != nil || !st.IsDir() {
				known := false
				for _, f := range a.ServerOpenFiles() {
					known = known || f.Local == p
				}
				if !known {
					return errors.New("that folder is not there")
				}
			}
			a.OpenPath(p)
			return nil
		},
	} {
		out[name] = reflect.ValueOf(f)
	}
	return out
}

var errorType = reflect.TypeOf((*error)(nil)).Elem()

// call does what the bridge of Wails does: JSON in, JSON out.
func call(f reflect.Value, raw []byte) (result any, err error) {
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("something went wrong: %v", r)
			fmt.Fprintf(os.Stderr, "%v\n%s", r, debug.Stack())
		}
	}()
	var args []json.RawMessage
	if len(raw) > 0 {
		if err := json.Unmarshal(raw, &args); err != nil {
			return nil, errors.New("invalid request")
		}
	}
	t := f.Type()
	if len(args) != t.NumIn() {
		return nil, fmt.Errorf("expected %d arguments, got %d", t.NumIn(), len(args))
	}
	in := make([]reflect.Value, len(args))
	for i := range args {
		v := reflect.New(t.In(i))
		if err := json.Unmarshal(args[i], v.Interface()); err != nil {
			return nil, errors.New("invalid argument")
		}
		in[i] = v.Elem()
	}
	for _, v := range f.Call(in) {
		if v.Type() == errorType {
			if !v.IsNil() {
				return nil, v.Interface().(error)
			}
		} else {
			result = v.Interface()
		}
	}
	return result, nil
}
