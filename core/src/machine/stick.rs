//! The files that a Windows machine finds on a stick while it is installed.

use super::Vm;
use anyhow::Result;
use include_dir::{Dir, include_dir};
use std::collections::BTreeMap;
use std::path::Path;

/// The network driver for Windows on ARM, which has none of its own for QEMU.
static NETKVM: Dir = include_dir!("$CARGO_MANIFEST_DIR/src/machine/netkvm-arm64");

const NETWORK_BY_HAND: &str = r#"@echo off
powershell -NoProfile -Command "Start-Process pnputil -Verb RunAs -ArgumentList '/add-driver','%~dp0netkvm\netkvm.inf','/install'"
"#;

const HEAD: &str = r#"<?xml version="1.0" encoding="utf-8"?>
<unattend xmlns="urn:schemas-microsoft-com:unattend">
"#;

const COMPONENT: &str = r#"processorArchitecture="ARCH" publicKeyToken="31bf3856ad364e35" language="neutral" versionScope="nonSxS" xmlns:wcm="http://schemas.microsoft.com/WMIConfig/2002/State""#;

const SKIP_CHECKS: &str = r#"  <settings pass="windowsPE">
    <component name="Microsoft-Windows-Setup" COMPONENT>
      <RunSynchronous>
        <RunSynchronousCommand wcm:action="add"><Order>1</Order><Path>reg add HKLM\SYSTEM\Setup\LabConfig /v BypassTPMCheck /t REG_DWORD /d 1 /f</Path></RunSynchronousCommand>
        <RunSynchronousCommand wcm:action="add"><Order>2</Order><Path>reg add HKLM\SYSTEM\Setup\LabConfig /v BypassSecureBootCheck /t REG_DWORD /d 1 /f</Path></RunSynchronousCommand>
        <RunSynchronousCommand wcm:action="add"><Order>3</Order><Path>reg add HKLM\SYSTEM\Setup\LabConfig /v BypassRAMCheck /t REG_DWORD /d 1 /f</Path></RunSynchronousCommand>
        <RunSynchronousCommand wcm:action="add"><Order>4</Order><Path>reg add HKLM\SYSTEM\Setup\LabConfig /v BypassCPUCheck /t REG_DWORD /d 1 /f</Path></RunSynchronousCommand>
      </RunSynchronous>
    </component>
  </settings>
"#;

const ADD_NETWORK: &str = r#"  <settings pass="specialize">
    <component name="Microsoft-Windows-Deployment" COMPONENT>
      <RunSynchronous>
        <RunSynchronousCommand wcm:action="add"><Order>1</Order><Path>reg add HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\OOBE /v BypassNRO /t REG_DWORD /d 1 /f</Path></RunSynchronousCommand>
        <RunSynchronousCommand wcm:action="add"><Order>2</Order><Path>cmd /c (for %i in (C D E F G H I J K) do if exist %i:\netkvm\netkvm.inf pnputil /add-driver %i:\netkvm\netkvm.inf /install &gt; %windir%\Temp\espcrypt-net.log) &amp; exit 0</Path></RunSynchronousCommand>
      </RunSynchronous>
    </component>
  </settings>
"#;

const WITHOUT_INTERNET: &str = r#"  <settings pass="oobeSystem">
    <component name="Microsoft-Windows-Shell-Setup" COMPONENT>
      <OOBE>
        <HideOnlineAccountScreens>true</HideOnlineAccountScreens>
        <HideWirelessSetupInOOBE>true</HideWirelessSetupInOOBE>
      </OOBE>
    </component>
  </settings>
"#;

fn dos(s: &str) -> Vec<u8> {
    s.replace('\n', "\r\n").into_bytes()
}

pub type Files = BTreeMap<String, Vec<u8>>;

pub fn windows_stick(vm: &Vm, disc_first: bool) -> Files {
    let mut files = Files::new();
    let arm = vm.arm();
    if !vm.windows() || !(arm || disc_first) {
        return files;
    }
    let mut passes = String::from(if vm.bypass { SKIP_CHECKS } else { "" });
    if arm {
        passes += ADD_NETWORK;
        if vm.network == "none" {
            passes += WITHOUT_INTERNET;
        }
        files.extend(NETKVM.files().map(|f| (format!("netkvm/{}", f.path().display()), f.contents().to_vec())));
        files.insert("Internet.cmd".into(), dos(NETWORK_BY_HAND));
    }
    if disc_first && !passes.is_empty() {
        let all = format!("{HEAD}{passes}</unattend>\n").replace("COMPONENT", COMPONENT);
        files.insert("autounattend.xml".into(), dos(&all.replace("ARCH", if arm { "arm64" } else { "amd64" })));
    }
    files
}

pub fn write_stick(dir: &Path, files: &Files) -> Result<()> {
    if dir.exists() {
        std::fs::remove_dir_all(dir)?;
    }
    for (name, data) in files {
        let path = dir.join(name);
        std::fs::create_dir_all(path.parent().unwrap_or(dir))?;
        std::fs::write(path, data)?;
    }
    Ok(())
}
