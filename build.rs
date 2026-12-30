use std::env;
use std::fs;
use std::path::PathBuf;

fn main() {
    println!("cargo:rerun-if-changed=index.html");
    println!("cargo:rerun-if-changed=icon.ico");
    println!("cargo:rerun-if-changed=admin.manifest");
    println!("cargo:rerun-if-changed=build.rs");

    // --- 1) Встроить index.html в бинарник ---
    let out_dir = PathBuf::from(env::var("OUT_DIR").unwrap());
    let html = fs::read_to_string("index.html").expect("index.html not found");
    let escaped = html
        .replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('\n', "\\n")
        .replace('\r', "");
    fs::write(
        out_dir.join("index_html.rs"),
        format!("pub const INDEX_HTML: &str = \"{}\";", escaped),
    )
    .expect("write index_html.rs");

    // --- 2) Windows-ресурсы: иконка + manifest + version info ---
    #[cfg(target_os = "windows")]
    {
        let mut res = winresource::WindowsResource::new();

        // Иконка
        if std::path::Path::new("icon.ico").exists() {
            res.set_icon("icon.ico");
        }

        // Manifest (UAC requireAdministrator)
        // Переименуйте admin.manifest.txt -> admin.manifest (winresource требует .manifest)
        if std::path::Path::new("admin.manifest").exists() {
            res.set_manifest_file("admin.manifest");
        }

        // Version info — строки как в version_info.txt
        res.set("CompanyName", "Personal");
        res.set("FileDescription", "AutoStart Manager");
        res.set("FileVersion", "1.0.0.0");
        res.set("InternalName", "AutoStartManager");
        res.set("OriginalFilename", "AutoStartManager.exe");
        res.set("ProductName", "AutoStartManager");
        res.set("ProductVersion", "1.0.0.0");

        // FixedFileInfo (то, что было в ffi=FixedFileInfo)
        res.set_version_info(winresource::VersionInfo::FILEVERSION, 0x0001_0000_0000_0000); // 1.0.0.0
        res.set_version_info(winresource::VersionInfo::PRODUCTVERSION, 0x0001_0000_0000_0000);
        res.set_version_info(winresource::VersionInfo::FILEOS, 0x0004_0004); // OS=0x40004
        res.set_version_info(winresource::VersionInfo::FILETYPE, 0x0000_0001); // app
        res.set_version_info(winresource::VersionInfo::FILEFLAGS, 0x0000_0000);
        res.set_version_info(winresource::VersionInfo::FILEFLAGSMASK, 0x0000_003f);

        res.compile().expect("Не удалось скомпилировать Windows-ресурсы");
    }
}