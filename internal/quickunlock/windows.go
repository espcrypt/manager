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
)

const Name = "Windows Hello"

const script = `
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.Runtime.WindowsRuntime
$asTask = ([System.WindowsRuntimeSystemExtensions].GetMethods() | Where-Object { $_.Name -eq 'AsTask' -and $_.GetParameters().Count -eq 1 -and $_.GetParameters()[0].ParameterType.Name -eq 'IAsyncOperation` + "`" + `1' })[0]
function Await($operation, $type) { $task = $asTask.MakeGenericMethod($type).Invoke($null, @($operation)); $task.Wait() | Out-Null; $task.Result }
[Windows.Security.Credentials.KeyCredentialManager, Windows.Security.Credentials, ContentType = WindowsRuntime] | Out-Null
[Windows.Security.Cryptography.CryptographicBuffer, Windows.Security.Cryptography, ContentType = WindowsRuntime] | Out-Null
$manager = [Windows.Security.Credentials.KeyCredentialManager]
if ($env:ESPCRYPT_MODE -eq 'available') { if (Await ($manager::IsSupportedAsync()) ([bool])) { exit 0 } else { exit 1 } }
$name = 'espcrypt-quick-unlock'
$result = Await ($manager::OpenAsync($name)) ([Windows.Security.Credentials.KeyCredentialRetrievalResult])
if ($result.Status -eq 'NotFound') {
  $result = Await ($manager::RequestCreateAsync($name, [Windows.Security.Credentials.KeyCredentialCreationOption]::FailIfExists)) ([Windows.Security.Credentials.KeyCredentialRetrievalResult])
}
if ($result.Status -ne 'Success') { exit 3 }
$challenge = [Windows.Security.Cryptography.CryptographicBuffer]::DecodeFromBase64String($env:ESPCRYPT_CHALLENGE)
$signed = Await ($result.Credential.RequestSignAsync($challenge)) ([Windows.Security.Credentials.KeyCredentialOperationResult])
if ($signed.Status -ne 'Success') { exit 3 }
[Windows.Security.Cryptography.CryptographicBuffer]::EncodeToBase64String($signed.Result)
`

type sealed struct {
	Challenge []byte `json:"challenge"`
	Nonce     []byte `json:"nonce"`
	Box       []byte `json:"box"`
}

func powershell(env ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, "powershell.exe", "-NoProfile", "-NonInteractive", "-Command", "-")
	cmd.Env = append(os.Environ(), env...)
	cmd.Stdin = strings.NewReader(script)
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	out, err := cmd.Output()
	var exit *exec.ExitError
	if errors.As(err, &exit) && exit.ExitCode() == 3 {
		return "", ErrCancelled
	}
	if err != nil {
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
	return aead.Open(nil, value.Nonce, value.Box, nil)
}
