fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-changed=app.manifest");
    println!("cargo:rerun-if-changed=../build/windows/icon.ico");
    println!("cargo:rerun-if-env-changed=ESPCRYPT_VERSION");
    #[cfg(windows)]
    if std::env::var("CARGO_CFG_WINDOWS").is_ok() {
        let version = std::env::var("ESPCRYPT_VERSION").unwrap_or_else(|_| "0.0.0".into());
        let mut parts = version.split('.').map(|p| p.parse::<u64>().unwrap_or(0));
        let number = (0..4).fold(0, |n, _| n << 16 | parts.next().unwrap_or(0));
        let mut r = winresource::WindowsResource::new();
        r.set_icon("../build/windows/icon.ico").set_manifest_file("app.manifest");
        r.set_version_info(winresource::VersionInfo::FILEVERSION, number).set_version_info(winresource::VersionInfo::PRODUCTVERSION, number);
        for (k, v) in [("ProductName", "espcrypt"), ("FileDescription", "espcrypt"), ("CompanyName", "Jeffrey Reij"), ("LegalCopyright", "© 2026 Jeffrey Reij"), ("FileVersion", &version), ("ProductVersion", &version)] {
            r.set(k, v);
        }
        r.compile().expect("the icon and manifest could not be added");
    }
}
