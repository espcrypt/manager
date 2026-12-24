Unicode true

!define REQUEST_EXECUTION_LEVEL "user"
!define WAILS_INSTALL_SCOPE "user"
!define UNINST_KEY_NAME "espcrypt"
!define PRODUCT_EXECUTABLE "espcrypt-app.exe" # espcrypt.exe is the command line
# Up to version 0.0.102 the app was called this.
!define OLD_NAME "ESP Crypt"
!define OLD_FOLDER "$LOCALAPPDATA\Programs\${OLD_NAME}"
!include "wails_tools.nsh"

VIProductVersion "${INFO_PRODUCTVERSION}.0"
VIFileVersion    "${INFO_PRODUCTVERSION}.0"

VIAddVersionKey "CompanyName"     "${INFO_COMPANYNAME}"
VIAddVersionKey "FileDescription" "${INFO_PRODUCTNAME} Installer"
VIAddVersionKey "ProductVersion"  "${INFO_PRODUCTVERSION}"
VIAddVersionKey "FileVersion"     "${INFO_PRODUCTVERSION}"
VIAddVersionKey "LegalCopyright"  "${INFO_COPYRIGHT}"
VIAddVersionKey "ProductName"     "${INFO_PRODUCTNAME}"

ManifestDPIAware true

!include "MUI.nsh"

!define MUI_ICON "..\icon.ico"
!define MUI_UNICON "..\icon.ico"
!define MUI_FINISHPAGE_NOAUTOCLOSE # Wait on the INSTFILES page so the user can take a look into the details of the installation steps
!define MUI_ABORTWARNING # This will warn the user if they exit from the installer.

!insertmacro MUI_PAGE_WELCOME # Welcome to the installer page.
!insertmacro MUI_PAGE_DIRECTORY # In which folder install page.
!insertmacro MUI_PAGE_INSTFILES # Installing page.
!insertmacro MUI_PAGE_FINISH # Finished installation page.

!insertmacro MUI_UNPAGE_INSTFILES # Uinstalling page

!insertmacro MUI_LANGUAGE "English" # Set the Language of the installer

Name "${INFO_PRODUCTNAME}"
!define INSTALL_FOLDER "espcrypt"
OutFile "..\..\bin\${INFO_PROJECTNAME}-${ARCH}-installer.exe" # Name of the installer's file.
!ifdef WAILS_INSTALL_SCOPE
  !if "${WAILS_INSTALL_SCOPE}" == "user"
    InstallDir "$LOCALAPPDATA\Programs\${INSTALL_FOLDER}"
  !else
    InstallDir "$PROGRAMFILES64\${INFO_COMPANYNAME}\${INSTALL_FOLDER}"
  !endif
!else
  InstallDir "$PROGRAMFILES64\${INFO_COMPANYNAME}\${INSTALL_FOLDER}"
!endif # Default installing folder ($PROGRAMFILES is Program Files folder).
ShowInstDetails show # This will always show the installation details.

!define OLD_COPY "$INSTDIR\${PRODUCT_EXECUTABLE}.old"

!macro closeRunningApp
    # A browser starts the app again for the extension as soon as it is closed,
    # and a program that runs cannot be replaced. It can be renamed: without its
    # name there is nothing to start until the new one is in place.
    Delete "${OLD_COPY}"
    Rename "$INSTDIR\${PRODUCT_EXECUTABLE}" "${OLD_COPY}"

    nsExec::Exec 'taskkill /IM "${PRODUCT_EXECUTABLE}"'
    Pop $0
    nsExec::Exec 'taskkill /IM "${OLD_NAME}.exe"'
    Pop $0
    Sleep 2500
    # End the app itself first, and give the processes that hold open vaults the
    # time to save and lock them.
    nsExec::Exec `powershell.exe -NoProfile -NonInteractive -Command "$$a = Get-CimInstance Win32_Process | Where-Object { $$_.Name -in '${PRODUCT_EXECUTABLE}', '${OLD_NAME}.exe' }; $$a | Where-Object { $$_.CommandLine -notmatch '--espcrypt-' } | ForEach-Object { Stop-Process -Id $$_.ProcessId -Force -ErrorAction SilentlyContinue }; $$k = @($$a | Where-Object { $$_.CommandLine -match '--espcrypt-vault-keeper' } | ForEach-Object { $$_.ProcessId }); if ($$k.Count) { Wait-Process -Id $$k -Timeout 90 -ErrorAction SilentlyContinue }"`
    Pop $0
    nsExec::Exec 'taskkill /F /IM "${PRODUCT_EXECUTABLE}"'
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
    RMDir /r "$APPDATA\${OLD_NAME}.exe" # WebView2 cache
    SetRegView 64
    DeleteRegKey HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\Jeffrey Reij${OLD_NAME}"
!macroend

Function .onInit
   !insertmacro wails.checkArchitecture
FunctionEnd

Section
    !insertmacro wails.setShellContext

    !insertmacro wails.webview2runtime

    !insertmacro closeRunningApp

    SetOutPath $INSTDIR

    ClearErrors
    !insertmacro wails.files
    ${If} ${Errors}
        # Otherwise it would say that all is well with the old version in place.
        Delete "$INSTDIR\${PRODUCT_EXECUTABLE}"
        Rename "${OLD_COPY}" "$INSTDIR\${PRODUCT_EXECUTABLE}"
        Abort "espcrypt could not be replaced, because it is still in use. Close your browser and try again."
    ${EndIf}
    Delete "${OLD_COPY}"

    !insertmacro removeOldName

    CreateShortcut "$SMPROGRAMS\${INFO_PRODUCTNAME}.lnk" "$INSTDIR\${PRODUCT_EXECUTABLE}"
    CreateShortCut "$DESKTOP\${INFO_PRODUCTNAME}.lnk" "$INSTDIR\${PRODUCT_EXECUTABLE}"

    !insertmacro wails.associateFiles
    !insertmacro wails.associateCustomProtocols

    !insertmacro wails.writeUninstaller

    # The old version starts itself again after an update, under its old name.
    # Through Explorer, because it waits for everything this installer starts.
    ${If} ${Silent}
    ${AndIf} $R9 == "update"
        Exec '"$WINDIR\explorer.exe" "$INSTDIR\${PRODUCT_EXECUTABLE}"'
    ${EndIf}
SectionEnd

Section "uninstall"
    !insertmacro wails.setShellContext

    !insertmacro closeRunningApp

    RMDir /r "$AppData\${PRODUCT_EXECUTABLE}" # Remove the WebView2 DataPath

    RMDir /r $INSTDIR

    Delete "$SMPROGRAMS\${INFO_PRODUCTNAME}.lnk"
    Delete "$DESKTOP\${INFO_PRODUCTNAME}.lnk"

    !insertmacro wails.unassociateFiles
    # The entries that espcrypt itself puts in the menu of the right mouse button.
    DeleteRegKey HKCU "Software\Classes\*\shell\espcrypt"
    DeleteRegKey HKCU "Software\Classes\Directory\shell\espcrypt"
    DeleteRegKey HKCU "Software\Classes\SystemFileAssociations\.ef32\shell\espcrypt"
    !insertmacro wails.unassociateCustomProtocols

    !insertmacro wails.deleteUninstaller
SectionEnd
