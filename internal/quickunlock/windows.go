//go:build windows

package quickunlock

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"strings"
	"sync"
	"syscall"
	"time"
	"unicode/utf16"
)

const Name = "Windows Hello"

const script = `
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
trap { [Console]::Error.WriteLine($_.Exception.GetBaseException().Message); exit 1 }
function Check($status) {
  if ($status -eq 'Success') { return }
  if ($status -eq 'UserCanceled' -or $status -eq 'UserPrefersPassword') { exit 3 }
  throw "Windows Hello answered $status"
}
Add-Type -AssemblyName System.Runtime.WindowsRuntime
$asTask = ([System.WindowsRuntimeSystemExtensions].GetMethods() | Where-Object { $_.Name -eq 'AsTask' -and $_.GetParameters().Count -eq 1 -and $_.GetParameters()[0].ParameterType.Name -eq 'IAsyncOperation` + "`" + `1' })[0]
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
`

type sealed struct {
	Challenge []byte `json:"challenge"`
	Nonce     []byte `json:"nonce"`
	Box       []byte `json:"box"`
}

// encoded is the script for -EncodedCommand. Fed through stdin, PowerShell reads
// it as typed input: it drops a multi-line block and all that follows it, and
// still exits with 0.
var encoded = func() string {
	units := utf16.Encode([]rune(script))
	raw := make([]byte, 0, 2*len(units))
	for _, u := range units {
		raw = append(raw, byte(u), byte(u>>8))
	}
	return base64.StdEncoding.EncodeToString(raw)
}()

func powershell(env ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, "powershell.exe", "-NoProfile", "-NonInteractive", "-EncodedCommand", encoded)
	cmd.Env = append(os.Environ(), env...)
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	out, err := cmd.Output()
	var exit *exec.ExitError
	if errors.As(err, &exit) && exit.ExitCode() == 3 {
		return "", ErrCancelled
	}
	if ctx.Err() != nil {
		return "", errors.New("Windows Hello was not answered in time")
	}
	if err != nil {
		if exit != nil {
			if reason := strings.TrimSpace(string(exit.Stderr)); reason != "" {
				return "", errors.New(reason)
			}
		}
		return "", errors.New("Windows Hello is not available")
	}
	return strings.TrimSpace(string(out)), nil
}

var availableOnce = sync.OnceValue(func() bool {
	_, err := powershell("ESPCRYPT_MODE=available")
	return err == nil
})

func Available() bool { return availableOnce() }

func cipherFor(challenge []byte) (cipher.AEAD, error) {
	text, err := powershell("ESPCRYPT_MODE=sign", "ESPCRYPT_CHALLENGE="+base64.StdEncoding.EncodeToString(challenge))
	if err != nil {
		return nil, err
	}
	signature, err := base64.StdEncoding.DecodeString(text)
	if err != nil || len(signature) < 64 {
		return nil, errors.New("Windows Hello gave no usable signature")
	}
	key := sha256.Sum256(signature)
	block, err := aes.NewCipher(key[:])
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

func seal(path string, secret []byte) error {
	value := sealed{Challenge: make([]byte, 32), Nonce: make([]byte, 12)}
	if _, err := rand.Read(value.Challenge); err != nil {
		return err
	}
	if _, err := rand.Read(value.Nonce); err != nil {
		return err
	}
	aead, err := cipherFor(value.Challenge)
	if err != nil {
		return err
	}
	value.Box = aead.Seal(nil, value.Nonce, secret, nil)
	data, err := json.Marshal(value)
	if err != nil {
		return err
	}
	return os.WriteFile(path, data, 0o600)
}

func open(path, _ string) ([]byte, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var value sealed
	if err := json.Unmarshal(data, &value); err != nil || len(value.Nonce) != 12 {
		return nil, errors.New("the saved passphrase is damaged")
	}
	aead, err := cipherFor(value.Challenge)
	if err != nil {
		return nil, err
	}
	secret, err := aead.Open(nil, value.Nonce, value.Box, nil)
	if err != nil {
		// Windows Hello was set up again since, so its key is another one.
		_ = os.Remove(path)
		return nil, errors.New("Windows Hello has changed on this computer; type the passphrase once")
	}
	return secret, nil
}
