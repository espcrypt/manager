import {main} from '../models';
import {vault} from '../models';
import {espcrypt} from '../models';
import {passkey} from '../models';
import {esp} from '../models';
import {veracrypt} from '../models';

export function AgentStatus():Promise<main.AgentStatus>;

export function AppVersion():Promise<string>;

export function AddTOTPSlot(arg1:string,arg2:string,arg3:string,arg4:number,arg5:number,arg6:number,arg7:number):Promise<void>;

export function AddPasswordSlot(arg1:string,arg2:string,arg3:boolean,arg4:number,arg5:number):Promise<void>;

export function CopySlot(arg1:number):Promise<void>;

export function BackupToFile(arg1:string):Promise<string>;

export function ChangePIN(arg1:string,arg2:string):Promise<void>;

export function ChangePasskeyPIN(arg1:string,arg2:string,arg3:string):Promise<void>;

export function ChangeVaultPassword(arg1:string,arg2:string,arg3:string):Promise<void>;

export function CheckForUpdate():Promise<main.UpdateInfo>;

export function ClearLogs():Promise<void>;

export function ConnectVaultDevice(arg1:string):Promise<void>;

export function CopyText(arg1:string):Promise<void>;

export function CreateKeyfile(arg1:string,arg2:number):Promise<number>;

export function CreateVault(arg1:vault.CreateRequest):Promise<vault.View>;

export function DeleteDataObject(arg1:number):Promise<void>;

export function DeletePasskey(arg1:string,arg2:string):Promise<void>;

export function DeleteSSHKey(arg1:string,arg2:number):Promise<void>;

export function DeleteTOTPSlot(arg1:number):Promise<void>;

export function Disconnect():Promise<void>;

export function DisconnectVaultDevice(arg1:string):Promise<void>;

export function ESPChipInfo(arg1:main.ESPOptions):Promise<main.ChipInfo>;

export function ExportDataObject(arg1:number,arg2:string):Promise<string>;

export function FlashFirmware(arg1:main.FlashRequest):Promise<void>;

export function ForgetVault(arg1:string):Promise<void>;

export function GenerateSSHKey(arg1:string):Promise<main.SSHKeyView>;

export function GetLogs():Promise<Array<main.LogEntry>>;

export function GetMirrorStatus():Promise<main.MirrorStatus>;

export function GetSettings():Promise<main.Settings>;

export function GetStatus():Promise<main.Status>;

export function GetWireless(arg1:string):Promise<main.WirelessInfo>;

export function ImportKeyfile(arg1:string):Promise<number>;

export function InitializeVaultStorage():Promise<void>;

export function InstallUpdate():Promise<void>;

export function ListFirmwareReleases():Promise<Array<main.FirmwareRelease>>;

export function ListDataObjects():Promise<Array<espcrypt.DataObject>>;

export function ListPasskeyDevices():Promise<Array<main.PasskeyDeviceInfo>>;

export function ListPasskeys(arg1:string):Promise<Array<passkey.Credential>>;

export function ListSSHKeys():Promise<Array<main.SSHKeyView>>;

export function ListTOTPSlots():Promise<Array<main.TOTPSlot>>;

export function ListSerialPorts():Promise<Array<esp.PortInfo>>;

export function ListVaultDevices():Promise<Array<main.VaultDeviceInfo>>;

export function ListVaults():Promise<Array<vault.View>>;

export function LockAllVaults():Promise<void>;

export function LockVault(arg1:string):Promise<void>;

export function LockVaultDevice(arg1:string):Promise<void>;

export function Login(arg1:string):Promise<void>;

export function Logout():Promise<void>;

export function NotificationsStatus():Promise<string>;

export function OpenPath(arg1:string):Promise<void>;

export function OpenVaultFile(arg1:string,arg2:string,arg3:number,arg4:boolean):Promise<vault.OpenResult>;

export function PairWireless(arg1:string):Promise<void>;

export function PickFirmwareFile():Promise<string>;

export function PickVaultFile(arg1:boolean,arg2:string):Promise<string>;

export function QuitApp():Promise<void>;

export function RenameDataObject(arg1:number,arg2:string):Promise<void>;

export function RenameSSHKey(arg1:string,arg2:number,arg3:string):Promise<void>;

export function RenameVault(arg1:string,arg2:string):Promise<void>;

export function ResetPasskeyDevice(arg1:string):Promise<void>;

export function ResolveMirrorConflict(arg1:string):Promise<void>;

export function RestoreFromFile(arg1:string):Promise<string>;

export function RevealPath(arg1:string):Promise<void>;

export function RevealVault(arg1:string):Promise<void>;

export function SaveSettings(arg1:main.Settings):Promise<void>;

export function SetActiveVaultDevice(arg1:string):Promise<void>;

export function SelectTOTPImportFile():Promise<Array<main.TOTPImportItem>>;

export function SetKeyMode(arg1:number):Promise<void>;

export function SetPasskeyPIN(arg1:string,arg2:string):Promise<void>;

export function SetPasskeyTouch(arg1:string,arg2:string):Promise<void>;

export function SetSSHConfig(arg1:boolean):Promise<void>;

export function SetSecondVaultDevice(arg1:string):Promise<void>;

export function SetWireless(arg1:string,arg2:main.WirelessConfig):Promise<void>;

export function SetupVaultPIN(arg1:string):Promise<void>;

export function ShowWindow(arg1:string):Promise<void>;

export function StartAgent():Promise<void>;

export function StartMirror(arg1:string,arg2:string):Promise<void>;

export function StopAgent():Promise<void>;

export function StopMirror():Promise<void>;

export function SwapMirror():Promise<void>;

export function SyncMirrorNow():Promise<main.MirrorStatus>;

export function TakePendingVaultOpen():Promise<string>;

export function TestNotification():Promise<void>;

export function UpdateSlot(arg1:number,arg2:string,arg3:string,arg4:boolean,arg5:number,arg6:number):Promise<void>;

export function UnlockVault(arg1:string,arg2:string):Promise<vault.View>;

export function UnlockVaultDevice(arg1:string,arg2:string):Promise<void>;

export function UnpairWireless(arg1:string,arg2:string):Promise<void>;

export function UpdateVaultFirmware(arg1:string):Promise<void>;
export function UpdatePasskeyFirmware(arg1:string):Promise<void>;

export function VCInfo():Promise<veracrypt.Info>;

export function VCInstall():Promise<void>;

export function WinkPasskeyDevice(arg1:string):Promise<void>;
