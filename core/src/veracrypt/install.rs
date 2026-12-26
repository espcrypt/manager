use super::*;
use crate::firmware::GitHubRelease;
use crate::linuxsys::{OsRelease, PackageManager, admin};
use anyhow::Context;
use std::time::Duration;

/// What is being done, and how far a download is.
pub type Step<'a> = &'a dyn Fn(&str, u64, u64);

const RELEASES: &str = "https://github.com/veracrypt/VeraCrypt/releases/download/";
const LINUX_KEY: &str = "https://www.idrix.fr/VeraCrypt/VeraCrypt_PGP_public_key.asc";
const LINUX_KEY_FINGERPRINT: &str = "5069A233D55A0EEB174A5FC3821ACD02680D16DE";

fn latest_asset(repo: &str, fits: impl Fn(&str) -> bool) -> Result<String> {
    let url = format!("https://api.github.com/repos/{repo}/releases?per_page=8");
    let rels: Vec<GitHubRelease> = crate::http::get_json(&url, Duration::from_secs(30))?;
    let found = rels.into_iter().flat_map(|r| r.assets).find(|a| fits(&a.name));
    found.map(|a| a.url).ok_or_else(|| anyhow!("no suitable installer found"))
}

fn file_name(url: &str) -> &str {
    url.rsplit('/').next().unwrap_or(url)
}

fn download(ctx: &Ctx, url: &str, dir: &Path, step: Step) -> Result<PathBuf> {
    let known = ["https://github.com/veracrypt/", "https://github.com/macos-fuse-t/"];
    if !known.iter().any(|k| url.starts_with(k)) && url != LINUX_KEY {
        bail!("unexpected download URL");
    }
    let path = dir.join(file_name(url));
    let to = fs::File::create(&path)?;
    crate::http::stream(url, Duration::from_secs(3600), to, |done, total| {
        step(file_name(url), done, total);
        ctx.check()
    })
    .with_context(|| format!("download {}", file_name(url)))?;
    Ok(path)
}

/// Installs VeraCrypt after checking who signed it.
pub fn install(ctx: &Ctx, step: Step) -> Result<()> {
    let dir = tempfile::Builder::new().prefix("phm-vc-").tempdir()?;
    let out = if cfg!(windows) {
        install_windows(ctx, dir.path(), step)
    } else if cfg!(target_os = "macos") {
        install_mac(ctx, dir.path(), step)
    } else {
        install_linux(ctx, dir.path(), step)
    };
    cleanup_stale_mounts();
    forget_detected();
    out
}

fn powershell(ctx: &Ctx, script: String) -> Result<String> {
    run(ctx, "powershell", None, &["-NoProfile".into(), "-NonInteractive".into(), "-Command".into(), script])
}

fn install_windows(ctx: &Ctx, dir: &Path, step: Step) -> Result<()> {
    let arch = if cfg!(target_arch = "aarch64") { "arm64" } else { "x64" };
    step("Looking up the latest VeraCrypt version…", 0, 0);
    let start = format!("VeraCrypt_Setup_{arch}_");
    let url = latest_asset("veracrypt/VeraCrypt", |n| n.starts_with(&start) && n.ends_with(".msi"))
        .unwrap_or_else(|_| format!("{RELEASES}VeraCrypt_1.26.29/{start}1.26.29.msi"));
    let msi = download(ctx, &url, dir, step)?.to_string_lossy().replace('\'', "''");
    step("Checking digital signature…", 0, 0);
    let ask = format!("$s=Get-AuthenticodeSignature -LiteralPath '{msi}'; \"$($s.Status)|$($s.SignerCertificate.Subject)\"");
    let sig = powershell(ctx, ask).unwrap_or_default();
    if !sig.starts_with("Valid|") || !sig.to_uppercase().contains("IDRIX") {
        bail!("installer signature invalid ({sig}); installation aborted");
    }
    step("Installing (confirm the Windows security prompt)…", 0, 0);
    let ps = format!("$p=Start-Process msiexec.exe -ArgumentList @('/i','\"{msi}\"','/qn','/norestart','ACCEPTLICENSE=YES') -Verb RunAs -Wait -PassThru; exit $p.ExitCode");
    if let Err(e) = powershell(ctx, ps) {
        let text = format!("{e:#}");
        if text.contains("canceled") || text.contains("cancelled") {
            bail!("installation cancelled");
        }
        bail!("installation failed: {text}");
    }
    forget_detected();
    if !detect().installed {
        return Err(not_found("VeraCrypt was not found; a restart may be required"));
    }
    Ok(())
}

#[cfg(not(target_os = "macos"))]
fn install_mac(_: &Ctx, _: &Path, _: Step) -> Result<()> {
    bail!("operating system not supported")
}

#[cfg(target_os = "macos")]
fn install_mac(ctx: &Ctx, dir: &Path, step: Step) -> Result<()> {
    let quote = |s: &str| format!("'{}'", s.replace('\'', r"'\''"));
    let tool = |name: &str, args: &[&str]| run(ctx, name, None, &args.iter().map(|a| a.to_string()).collect::<Vec<_>>());
    if leftovers::any_open(ctx) {
        bail!("a vault is still open; lock every vault first and try again");
    }
    step("Looking up the latest VeraCrypt (FUSE-T)…", 0, 0);
    let vc_url = latest_asset("veracrypt/VeraCrypt", |n| n.starts_with("VeraCrypt_FUSE-T_") && n.ends_with(".dmg"))
        .unwrap_or_else(|_| format!("{RELEASES}VeraCrypt_1.26.31/VeraCrypt_FUSE-T_1.26.31.dmg"));
    let fuse_name = "fuse-t-macos-installer-";
    let fuse_url = latest_asset("macos-fuse-t/fuse-t", |n| n.starts_with("fuse-t-macos-installer") && n.ends_with(".pkg"))
        .unwrap_or_else(|_| format!("https://github.com/macos-fuse-t/fuse-t/releases/download/1.2.9/{fuse_name}1.2.9.pkg"));
    let fuse_new = file_name(&fuse_url).trim_start_matches(fuse_name).trim_end_matches(".pkg").to_string();
    let there = ["/Library/Application Support/fuse-t", "/usr/local/lib/libfuse-t.dylib", "/Library/Filesystems/fuse-t.fs"]
        .iter()
        .any(|p| Path::new(p).exists())
        || proc::find("go-nfsv4").is_some();
    let fuse = if !there || older(&leftovers::fuse_t_version(), &fuse_new) { Some(download(ctx, &fuse_url, dir, step)?) } else { None };
    let dmg = download(ctx, &vc_url, dir, step)?;
    let mnt = dir.join("mnt");
    fs::create_dir_all(&mnt)?;
    let at = mnt.to_string_lossy().into_owned();
    step("Attaching installer disk…", 0, 0);
    tool("hdiutil", &["attach", "-nobrowse", "-readonly", "-noautoopen", "-mountpoint", &at, &dmg.to_string_lossy()])
        .context("attaching dmg failed")?;
    struct Detach(String);
    impl Drop for Detach {
        fn drop(&mut self) {
            let _ = proc::run(&Ctx::new(), command("hdiutil").args(["detach", "-force", &self.0]), None);
        }
    }
    let _detach = Detach(at);
    let pkg = Some(mnt.join("VeraCrypt_Installer.pkg")).filter(|p| p.exists()).or_else(|| {
        fs::read_dir(&mnt).ok()?.flatten().map(|e| e.path()).find(|p| p.extension().is_some_and(|x| x == "pkg"))
    });
    let pkg = pkg.ok_or_else(|| anyhow!("installer package not found in dmg"))?;
    step("Checking signatures…", 0, 0);
    let mut check = vec![(&pkg, "Mounir Joseph IDRASSI (HLTN5GLG99)")];
    check.extend(fuse.as_ref().map(|f| (f, "alex fishman (6DY7Z4SVDZ)")));
    for (p, signer) in check {
        let out = proc::run(ctx, command("spctl").args(["-a", "-vv", "-t", "install"]).arg(p), None)?.both();
        if !out.contains(": accepted") || !out.contains("Notarized Developer ID") || !out.contains(signer) {
            bail!("signature of {} invalid ({out}); installation aborted", file_name(&p.to_string_lossy()));
        }
    }
    if let Some(f) = &fuse {
        step("Installing FUSE-T (enter your Mac password)…", 0, 0);
        let line = format!("/usr/sbin/installer -pkg {} -target /", quote(&f.to_string_lossy()));
        let script = format!("do shell script \"{}\" with administrator privileges", line.replace('\\', "\\\\").replace('"', "\\\""));
        if let Err(e) = tool("osascript", &["-e", &script]) {
            if format!("{e:#}").contains("-128") {
                bail!("installation cancelled");
            }
            bail!("installing FUSE-T failed: {e:#}");
        }
    }
    step("Installing VeraCrypt…", 0, 0);
    let expanded = dir.join("expanded");
    tool("pkgutil", &["--expand-full", &pkg.to_string_lossy(), &expanded.to_string_lossy()]).context("unpacking VeraCrypt failed")?;
    fn app_in(dir: &Path) -> Option<PathBuf> {
        let dirs: Vec<PathBuf> = fs::read_dir(dir).ok()?.flatten().filter(|e| e.file_type().is_ok_and(|t| t.is_dir())).map(|e| e.path()).collect();
        dirs.iter().find(|d| d.ends_with("VeraCrypt.app")).cloned().or_else(|| dirs.iter().find_map(|d| app_in(d)))
    }
    let app = app_in(&expanded).ok_or_else(|| anyhow!("VeraCrypt.app not found in the package"))?;
    let apps = dirs::home_dir().unwrap_or_default().join("Applications");
    fs::create_dir_all(&apps)?;
    let dst = apps.join("VeraCrypt.app");
    let old = apps.join(format!("VeraCrypt.app.old-{}", crate::util::unix_now()));
    let had = dst.exists();
    if had {
        fs::rename(&dst, &old).context("replacing VeraCrypt failed")?;
    }
    if let Err(e) = tool("ditto", &[&app.to_string_lossy(), &dst.to_string_lossy()]) {
        if had {
            let _ = fs::remove_dir_all(&dst);
            let _ = fs::rename(&old, &dst);
        }
        return Err(e.context("copying VeraCrypt failed"));
    }
    if had {
        let _ = fs::remove_dir_all(&old);
    }
    cleanup_leftovers(ctx);
    forget_detected();
    if !detect().installed {
        return Err(not_found("VeraCrypt was not found"));
    }
    Ok(())
}

fn linux_packages(r: &OsRelease) -> Vec<String> {
    let (deb, rpm) = match std::env::consts::ARCH {
        "x86_64" => ("amd64", "x86_64"),
        "aarch64" => ("arm64", ""),
        _ => return Vec::new(),
    };
    let major = r.version.split('.').next().unwrap_or("");
    let mut out = Vec::new();
    match r.id.as_str() {
        "ubuntu" => out.push(format!("Ubuntu-{}-{deb}.deb", r.version)),
        "debian" => out.push(format!("Debian-{major}-{deb}.deb")),
        "fedora" if !rpm.is_empty() => out.push(format!("Fedora-{major}-{rpm}.rpm")),
        id if id.starts_with("opensuse") && !rpm.is_empty() => out.push(format!("openSUSE-15-{rpm}.rpm")),
        _ => {}
    }
    if r.is("ubuntu") {
        out.push(format!("Ubuntu-24.04-{deb}.deb"));
    }
    if r.is("debian") {
        out.extend([format!("Debian-12-{deb}.deb"), format!("Debian-13-{deb}.deb")]);
    }
    if (r.is("fedora") || r.is("rhel")) && !rpm.is_empty() {
        out.push(format!("CentOS-8-{rpm}.rpm"));
    }
    out
}

fn install_linux(ctx: &Ctx, dir: &Path, step: Step) -> Result<()> {
    let r = OsRelease::read();
    let pm = PackageManager::detect()?;
    let exfat = || proc::find("mkfs.exfat").is_some();
    if detect().installed {
        if exfat() {
            return Ok(());
        }
        step("Installing exFAT tools…", 0, 0);
        return pm.install(ctx, &["exfatprogs"]);
    }
    if r.is("arch") {
        step("Installing VeraCrypt from the Arch repository…", 0, 0);
        return pm.install(ctx, &["veracrypt", "exfatprogs"]);
    }
    let names = linux_packages(&r);
    let here = format!("{} {} ({})", r.id, r.version, std::env::consts::ARCH);
    if names.is_empty() {
        bail!("no VeraCrypt package for {here}; get it from https://veracrypt.io/en/Downloads.html");
    }
    step("Looking up the latest VeraCrypt version…", 0, 0);
    let fits = |suffix: &String| latest_asset("veracrypt/VeraCrypt", |a| a.starts_with("veracrypt-console-") && a.ends_with(&format!("-{suffix}"))).ok();
    let url = names.iter().find_map(fits).ok_or_else(|| anyhow!("no VeraCrypt console package for {here}"))?;
    let pkg = download(ctx, &url, dir, step)?;
    let sig = download(ctx, &format!("{url}.sig"), dir, step)?;
    let key = download(ctx, LINUX_KEY, dir, step)?;
    step("Checking the signature…", 0, 0);
    verify_pgp(ctx, dir, &key, &sig, &pkg)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(dir, fs::Permissions::from_mode(0o755));
        let _ = fs::set_permissions(&pkg, fs::Permissions::from_mode(0o644));
    }
    step(&format!("Installing {}…", file_name(&url)), 0, 0);
    let p = pkg.to_string_lossy();
    match pm.name {
        _ if p.ends_with(".deb") => admin(ctx, &[("DEBIAN_FRONTEND", "noninteractive")], "apt-get", &["install", "-y", "-q", &p]),
        "dnf" => admin(ctx, &[], "dnf", &["install", "-y", "-q", &p]),
        "zypper" => admin(ctx, &[], "zypper", &["--non-interactive", "--no-gpg-checks", "install", &p]),
        _ => admin(ctx, &[], "rpm", &["-U", "--replacepkgs", &p]),
    }?;
    if !exfat() {
        step("Installing exFAT tools…", 0, 0);
        let _ = pm.install(ctx, &["exfatprogs"]);
    }
    forget_detected();
    if !detect().installed {
        return Err(not_found("veracrypt was not found"));
    }
    Ok(())
}

fn verify_pgp(ctx: &Ctx, dir: &Path, key: &Path, sig: &Path, file: &Path) -> Result<()> {
    let gpg = proc::find("gpg").or_else(|| proc::find("gpg2"));
    let gpg = gpg.ok_or_else(|| anyhow!("gpg is needed to check the VeraCrypt signature (install gnupg)"))?;
    let home = dir.join("gnupg");
    fs::create_dir_all(&home)?;
    #[cfg(unix)]
    fs::set_permissions(&home, std::os::unix::fs::PermissionsExt::from_mode(0o700))?;
    let gpg = |args: &[&std::ffi::OsStr]| proc::run(ctx, command(&gpg).env("GNUPGHOME", &home).args(args), None);
    let import = gpg(&["--batch".as_ref(), "--quiet".as_ref(), "--import".as_ref(), key.as_ref()])?;
    if !import.ok() {
        bail!("importing the VeraCrypt key failed: {}", import.both());
    }
    let o = gpg(&["--batch".as_ref(), "--status-fd".as_ref(), "1".as_ref(), "--verify".as_ref(), sig.as_ref(), file.as_ref()])?;
    let good = |l: &str| {
        let f: Vec<&str> = l.split_whitespace().collect();
        let mine = |s: &&str| s.eq_ignore_ascii_case(LINUX_KEY_FINGERPRINT);
        f.len() >= 3 && f[0] == "[GNUPG:]" && f[1] == "VALIDSIG" && (mine(&f[2]) || f.last().is_some_and(mine))
    };
    if o.out.lines().any(good) {
        return Ok(());
    }
    bail!("VeraCrypt signature invalid or not made by the VeraCrypt team key; installation aborted")
}
