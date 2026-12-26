# The installer of the app for Windows. scripts/build-windows.ps1 makes it:
#   makensis -DVERSION=1.2.3 -DEXE=<espcrypt-app.exe> -DOUT=<the installer> installer.nsi
Unicode true

!define NAME "espcrypt"
!define EXE_NAME "espcrypt-app.exe" # espcrypt.exe is the command line
# Up to version 0.0.102 the app was called this.
!define OLD_NAME "ESP Crypt"
!define OLD_FOLDER "$LOCALAPPDATA\Programs\${OLD_NAME}"
!define UNINSTALL "Software\Microsoft\Windows\CurrentVersion\Uninstall"
!define CLASSES "Software\Classes"
!define ASIDE "$INSTDIR\${EXE_NAME}.old"

!include "MUI2.nsh"
!include "FileFunc.nsh"
!include "LogicLib.nsh"
!include "WinVer.nsh"
!include "x64.nsh"

Name "${NAME}"
OutFile "${OUT}"
InstallDir "$LOCALAPPDATA\Programs\${NAME}"
RequestExecutionLevel user
ManifestDPIAware true
SetCompressor /SOLID lzma
ShowInstDetails show

VIProductVersion "${VERSION}.0"
VIFileVersion "${VERSION}.0"
VIAddVersionKey "CompanyName" "Jeffrey Reij"
VIAddVersionKey "FileDescription" "${NAME} Installer"
VIAddVersionKey "ProductVersion" "${VERSION}"
VIAddVersionKey "FileVersion" "${VERSION}"
VIAddVersionKey "LegalCopyright" "${U+00A9} 2026 Jeffrey Reij"
VIAddVersionKey "ProductName" "${NAME}"

!define MUI_ICON "icon.ico"
!define MUI_UNICON "icon.ico"
!define MUI_FINISHPAGE_NOAUTOCLOSE
!define MUI_ABORTWARNING
!insertmacro MUI_PAGE_WELCOME
!insertmacro MUI_PAGE_DIRECTORY
!insertmacro MUI_PAGE_INSTFILES
!insertmacro MUI_PAGE_FINISH
!insertmacro MUI_UNPAGE_INSTFILES
!insertmacro MUI_LANGUAGE "English"

!macro closeRunningApp
    # A browser starts the app again for the extension as soon as it is closed,
    # and a program that runs cannot be replaced. It can be renamed: without its
    # name there is nothing to start until the new one is in place.
    Delete "${ASIDE}"
    Rename "$INSTDIR\${EXE_NAME}" "${ASIDE}"

    nsExec::Exec 'taskkill /IM "${EXE_NAME}"'
    Pop $0
    nsExec::Exec 'taskkill /IM "${OLD_NAME}.exe"'
    Pop $0
    Sleep 2500
    # End the app itself first, and give the processes that hold open vaults the
    # time to save and lock them.
    nsExec::Exec `powershell.exe -NoProfile -NonInteractive -Command "$$a = Get-CimInstance Win32_Process | Where-Object { $$_.Name -in '${EXE_NAME}', '${OLD_NAME}.exe' }; $$a | Where-Object { $$_.CommandLine -notmatch '--espcrypt-' } | ForEach-Object { Stop-Process -Id $$_.ProcessId -Force -ErrorAction SilentlyContinue }; $$k = @($$a | Where-Object { $$_.CommandLine -match '--espcrypt-vault-' } | ForEach-Object { $$_.ProcessId }); if ($$k.Count) { Wait-Process -Id $$k -Timeout 90 -ErrorAction SilentlyContinue }"`
    Pop $0
    nsExec::Exec 'taskkill /F /IM "${EXE_NAME}"'
    Pop $0
    nsExec::Exec 'taskkill /F /IM "${OLD_NAME}.exe"'
    Pop $0
    Sleep 800
!macroend

# Takes away the app under its old name, only the files its installer made. The
# settings are not here; the app moves those itself.
!macro removeOldName
    StrCpy $R9 ""
    ${If} ${FileExists} "${OLD_FOLDER}\${OLD_NAME}.exe"
        StrCpy $R9 "update"
        Delete "${OLD_FOLDER}\${OLD_NAME}.exe"
        ${If} $INSTDIR != "${OLD_FOLDER}"
            Delete "${OLD_FOLDER}\uninstall.exe"
            Delete "${OLD_FOLDER}\vaulticon.ico"
            Delete "${OLD_FOLDER}\vmicon.ico"
            RMDir "${OLD_FOLDER}" # only when nothing else is in it
        ${EndIf}
    ${EndIf}
    Delete "$SMPROGRAMS\${OLD_NAME}.lnk"
    Delete "$DESKTOP\${OLD_NAME}.lnk"
    DeleteRegKey HKCU "${UNINSTALL}\Jeffrey Reij${OLD_NAME}"
!macroend

# Earlier versions showed their pages with WebView2, which kept a folder of its
# own.
!macro removeWebView
    RMDir /r "$APPDATA\${EXE_NAME}"
    RMDir /r "$APPDATA\${OLD_NAME}.exe"
!macroend

!macro fileType EXT CLASS TEXT ICON
    File "${ICON}"
    ReadRegStr $R0 HKCU "${CLASSES}\.${EXT}" ""
    ${If} $R0 != "${CLASS}" # else this is an update
        WriteRegStr HKCU "${CLASSES}\.${EXT}" "${CLASS}_backup" "$R0"
    ${EndIf}
    WriteRegStr HKCU "${CLASSES}\.${EXT}" "" "${CLASS}"
    WriteRegStr HKCU "${CLASSES}\${CLASS}" "" "${TEXT}"
    WriteRegStr HKCU "${CLASSES}\${CLASS}\DefaultIcon" "" "$INSTDIR\${ICON}"
    WriteRegStr HKCU "${CLASSES}\${CLASS}\shell" "" "open"
    WriteRegStr HKCU "${CLASSES}\${CLASS}\shell\open" "" "Open with ${NAME}"
    WriteRegStr HKCU "${CLASSES}\${CLASS}\shell\open\command" "" '"$INSTDIR\${EXE_NAME}" "%1"'
!macroend

!macro noFileType EXT CLASS ICON
    ReadRegStr $R0 HKCU "${CLASSES}\.${EXT}" "${CLASS}_backup"
    ${If} $R0 == ""
    ${OrIf} $R0 == "${CLASS}"
        DeleteRegValue HKCU "${CLASSES}\.${EXT}" ""
    ${Else}
        WriteRegStr HKCU "${CLASSES}\.${EXT}" "" "$R0"
    ${EndIf}
    DeleteRegValue HKCU "${CLASSES}\.${EXT}" "${CLASS}_backup"
    DeleteRegKey /ifempty HKCU "${CLASSES}\.${EXT}"
    DeleteRegKey HKCU "${CLASSES}\${CLASS}"
    Delete "$INSTDIR\${ICON}"
!macroend

# Lets Explorer show the right icons at once.
!macro tellExplorer
    System::Call 'shell32::SHChangeNotify(i 0x08000000, i 0, p 0, p 0)'
!macroend

!macro stopWith CODE TEXT
    SetErrorLevel ${CODE}
    MessageBox MB_OK "${TEXT}" /SD IDOK
    Quit
!macroend

Function .onInit
    SetRegView 64
    ${IfNot} ${AtLeastWin10}
        !insertmacro stopWith 64 "espcrypt needs Windows 10 or later."
    ${EndIf}
    # Windows 11 on ARM also runs programs for x64.
    ${IfNot} ${IsNativeAMD64}
        ${IfNot} ${IsNativeARM64}
        ${OrIfNot} ${AtLeastBuild} 22000
            !insertmacro stopWith 65 "espcrypt needs a 64-bit version of Windows; on ARM Windows 11."
        ${EndIf}
    ${EndIf}
FunctionEnd

Function un.onInit
    SetRegView 64
FunctionEnd

Section
    !insertmacro closeRunningApp

    SetOutPath $INSTDIR
    ClearErrors
    File "/oname=${EXE_NAME}" "${EXE}"
    ${If} ${Errors}
        # Otherwise it would say that all is well with the old version in place.
        Delete "$INSTDIR\${EXE_NAME}"
        Rename "${ASIDE}" "$INSTDIR\${EXE_NAME}"
        Abort "espcrypt could not be replaced, because it is still in use. Close your browser and try again."
    ${EndIf}
    Delete "${ASIDE}"

    !insertmacro removeOldName
    !insertmacro removeWebView

    CreateShortcut "$SMPROGRAMS\${NAME}.lnk" "$INSTDIR\${EXE_NAME}"
    CreateShortcut "$DESKTOP\${NAME}.lnk" "$INSTDIR\${EXE_NAME}"

    !insertmacro fileType "hc32" "espcrypt vault" "Encrypted vault protected by custom ESP32 firmware" "vaulticon.ico"
    !insertmacro fileType "vm32" "espcrypt machine" "Encrypted virtual machine protected by custom ESP32 firmware" "vmicon.ico"
    !insertmacro fileType "ef32" "espcrypt file" "File encrypted with an ESP32" "fileicon.ico"
    !insertmacro tellExplorer

    WriteUninstaller "$INSTDIR\uninstall.exe"
    WriteRegStr HKCU "${UNINSTALL}\${NAME}" "Publisher" "Jeffrey Reij"
    WriteRegStr HKCU "${UNINSTALL}\${NAME}" "DisplayName" "${NAME}"
    WriteRegStr HKCU "${UNINSTALL}\${NAME}" "DisplayVersion" "${VERSION}"
    WriteRegStr HKCU "${UNINSTALL}\${NAME}" "DisplayIcon" "$INSTDIR\${EXE_NAME}"
    WriteRegStr HKCU "${UNINSTALL}\${NAME}" "UninstallString" '"$INSTDIR\uninstall.exe"'
    WriteRegStr HKCU "${UNINSTALL}\${NAME}" "QuietUninstallString" '"$INSTDIR\uninstall.exe" /S'
    ${GetSize} "$INSTDIR" "/S=0K" $0 $1 $2
    IntFmt $0 "0x%08X" $0
    WriteRegDWORD HKCU "${UNINSTALL}\${NAME}" "EstimatedSize" "$0"

    # The old version starts itself again after an update, under its old name.
    # Through Explorer, because it waits for everything this installer starts.
    ${If} ${Silent}
    ${AndIf} $R9 == "update"
        Exec '"$WINDIR\explorer.exe" "$INSTDIR\${EXE_NAME}"'
    ${EndIf}
SectionEnd

Section "Uninstall"
    !insertmacro closeRunningApp

    # The part that shows vaults as a drive is a service. Only an administrator
    # can take that away, so Windows asks for permission.
    ReadRegStr $0 HKLM "SYSTEM\CurrentControlSet\Services\espcrypt-disks" "ImagePath"
    ${If} $0 != ""
        Rename "${ASIDE}" "$INSTDIR\espcrypt-remove.exe"
        ExecShellWait "runas" "$INSTDIR\espcrypt-remove.exe" "--espcrypt-disk-remove" SW_HIDE
        Delete "$INSTDIR\espcrypt-remove.exe"
    ${EndIf}

    !insertmacro noFileType "hc32" "espcrypt vault" "vaulticon.ico"
    !insertmacro noFileType "vm32" "espcrypt machine" "vmicon.ico"
    !insertmacro noFileType "ef32" "espcrypt file" "fileicon.ico"
    # What espcrypt itself put in the registry: the menu of the right mouse
    # button, the start with Windows, and where browsers find it.
    DeleteRegKey HKCU "${CLASSES}\*\shell\espcrypt"
    DeleteRegKey HKCU "${CLASSES}\Directory\shell\espcrypt"
    DeleteRegKey HKCU "${CLASSES}\SystemFileAssociations\.ef32\shell\espcrypt"
    DeleteRegValue HKCU "Software\Microsoft\Windows\CurrentVersion\Run" "espcrypt"
    DeleteRegKey HKCU "Software\Google\Chrome\NativeMessagingHosts\com.espcrypt.manager"
    DeleteRegKey HKCU "Software\Microsoft\Edge\NativeMessagingHosts\com.espcrypt.manager"
    DeleteRegKey HKCU "Software\BraveSoftware\Brave-Browser\NativeMessagingHosts\com.espcrypt.manager"
    DeleteRegKey HKCU "Software\Chromium\NativeMessagingHosts\com.espcrypt.manager"
    DeleteRegKey HKCU "Software\Mozilla\NativeMessagingHosts\com.espcrypt.manager"
    !insertmacro tellExplorer
    !insertmacro removeWebView

    Delete "$SMPROGRAMS\${NAME}.lnk"
    Delete "$DESKTOP\${NAME}.lnk"
    Delete "${ASIDE}"
    Delete "$INSTDIR\${EXE_NAME}"
    Delete "$INSTDIR\uninstall.exe"
    RMDir "$INSTDIR" # only what the installer put there: somebody can have picked a folder with more in it
    DeleteRegKey HKCU "${UNINSTALL}\${NAME}"
SectionEnd
