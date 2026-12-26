$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
trap { [Console]::Error.WriteLine($_.Exception.GetBaseException().Message); exit 1 }
function Check($status) {
  if ($status -eq 'Success') { return }
  if ($status -eq 'UserCanceled' -or $status -eq 'UserPrefersPassword') { exit 3 }
  throw "Windows Hello answered $status"
}
Add-Type -AssemblyName System.Runtime.WindowsRuntime
$asTask = ([System.WindowsRuntimeSystemExtensions].GetMethods() | Where-Object { $_.Name -eq 'AsTask' -and $_.GetParameters().Count -eq 1 -and $_.GetParameters()[0].ParameterType.Name -eq 'IAsyncOperation`1' })[0]
function Await($operation, $type) { $task = $asTask.MakeGenericMethod($type).Invoke($null, @($operation)); $task.Wait() | Out-Null; $task.Result }
[Windows.Security.Credentials.KeyCredentialManager, Windows.Security.Credentials, ContentType = WindowsRuntime] | Out-Null
$manager = [Windows.Security.Credentials.KeyCredentialManager]
if ($env:ESPCRYPT_MODE -eq 'available') { if (Await ($manager::IsSupportedAsync()) ([bool])) { exit 0 } else { exit 1 } }
$name = 'espcrypt-quick-unlock'
$result = Await ($manager::OpenAsync($name)) ([Windows.Security.Credentials.KeyCredentialRetrievalResult])
if ($result.Status -eq 'NotFound') {
  $result = Await ($manager::RequestCreateAsync($name, [Windows.Security.Credentials.KeyCredentialCreationOption]::FailIfExists)) ([Windows.Security.Credentials.KeyCredentialRetrievalResult])
}
Check $result.Status
# PowerShell cannot pass on a buffer that WinRT made, so both ways go through .NET bytes.
$buffers = [System.Runtime.InteropServices.WindowsRuntime.WindowsRuntimeBufferExtensions]
$challenge = $buffers.GetMethod('AsBuffer', [type[]]@([byte[]])).Invoke($null, @(, [Convert]::FromBase64String($env:ESPCRYPT_CHALLENGE)))
$signed = Await ($result.Credential.RequestSignAsync($challenge)) ([Windows.Security.Credentials.KeyCredentialOperationResult])
Check $signed.Status
$toArray = $buffers.GetMethods() | Where-Object { $_.Name -eq 'ToArray' -and $_.GetParameters().Count -eq 1 }
[Convert]::ToBase64String([byte[]]$toArray.Invoke($null, @($signed.Result)))
