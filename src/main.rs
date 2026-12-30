// AutoStartManager — Rust-порт (расширенный)
#![windows_subsystem = "windows"]

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::fs;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use tao::{
    dpi::LogicalSize,
    event::{Event, WindowEvent},
    event_loop::{ControlFlow, EventLoop},
    window::WindowBuilder,
};
use winreg::enums::*;
use winreg::RegKey;
use wry::{WebContext, WebView, WebViewBuilder};

mod index_html {
    include!(concat!(env!("OUT_DIR"), "/index_html.rs"));
}
use index_html::INDEX_HTML;

// ==================== ГДЕ ЧТО ЛЕЖИТ ====================

// HKCU/HKLM\Software\Microsoft\Windows\CurrentVersion\Run
const REG_LOCAL: &str = r"Software\Microsoft\Windows\CurrentVersion\Run";
const REG_ALL: &str = r"Software\Microsoft\Windows\CurrentVersion\Run";

// HKCU/HKLM\Software\Microsoft\Windows\CurrentVersion\RunOnce
const RUNONCE_LOCAL: &str = r"Software\Microsoft\Windows\CurrentVersion\RunOnce";
const RUNONCE_ALL: &str = r"Software\Microsoft\Windows\CurrentVersion\RunOnce";

// HKLM\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run[Once]
const REG_ALL_32: &str = r"Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run";
const RUNONCE_ALL_32: &str = r"Software\WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnce";

// HKCU/HKLM\...\Explorer\StartupApproved\Run | Run32 | StartupFolder
const APPROVED_RUN_LOCAL: &str =
    r"Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run";
const APPROVED_RUN_ALL: &str =
    r"Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run";

const APPROVED_RUN32_LOCAL: &str =
    r"Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run32";
const APPROVED_RUN32_ALL: &str =
    r"Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run32";

const APPROVED_FOLDER_LOCAL: &str =
    r"Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\StartupFolder";
const APPROVED_FOLDER_ALL: &str =
    r"Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\StartupFolder";

// HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache
const TASKCACHE_TREE: &str =
    r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache\Tree";
const TASKCACHE_TASKS: &str =
    r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache\Tasks";

// HKCU\Software\Classes\Local Settings\...\AppModel\SystemAppData\<Pkg>\<App>\Startup
const UWP_STARTUP_ROOT: &str =
    r"Software\Classes\Local Settings\Software\Microsoft\Windows\CurrentVersion\AppModel\SystemAppData";

const ENABLED_BYTES: [u8; 12] = [0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
const DISABLED_BYTES: [u8; 12] = [0x03, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];

// ==================== Модели данных ====================
#[derive(Serialize, Deserialize, Clone, Debug)]
struct Entry {
    name: String,
    path: String,
    args: String,
    scope: String,
    #[serde(rename = "type")]
    kind: String, // registry | registry32 | folder | task | uwp
    enabled: bool,
}

#[derive(Deserialize, Debug)]
struct EntryPayload {
    name: Option<String>,
    path: Option<String>,
    args: Option<String>,
    scope: Option<String>,
    #[serde(rename = "type")]
    kind: Option<String>,
    enabled: Option<bool>,
}

// ==================== Утилиты ====================
fn is_admin() -> bool {
    unsafe { windows_sys::Win32::UI::Shell::IsUserAnAdmin() != 0 }
}

fn folder_local() -> PathBuf {
    let appdata = std::env::var("APPDATA").unwrap_or_default();
    PathBuf::from(appdata).join(r"Microsoft\Windows\Start Menu\Programs\Startup")
}

fn folder_all() -> PathBuf {
    let programdata = std::env::var("ProgramData").unwrap_or_default();
    PathBuf::from(programdata).join(r"Microsoft\Windows\Start Menu\Programs\Startup")
}

/// Очищает строку от битых/непечатных символов (□, ■, \uFFFD, control).
fn sanitize_text(s: &str) -> String {
    s.chars()
        .filter(|c| !c.is_control() && *c != '\u{FFFD}' && *c != '\u{25A1}' && *c != '\u{25A0}')
        .collect()
}

fn split_path_args(value: &str) -> (String, String) {
    let v = value.trim();
    if v.is_empty() {
        return (String::new(), String::new());
    }
    if v.starts_with('"') {
        if let Some(end) = v[1..].find('"') {
            let end = end + 1;
            return (
                sanitize_text(&v[1..end]),
                sanitize_text(v[end + 1..].trim()),
            );
        }
    }
    if let Some(idx) = v.to_lowercase().find(".exe") {
        let end = idx + 4;
        return (
            sanitize_text(&v[..end]),
            sanitize_text(v[end..].trim()),
        );
    }
    (sanitize_text(v), String::new())
}

fn is_clean_path(s: &str) -> bool {
    if s.is_empty() || s.len() < 4 {
        return false;
    }
    for c in s.chars() {
        if c == '\u{FFFD}' || c == '\u{25A1}' || c == '\u{25A0}' || c.is_control() {
            return false;
        }
    }
    s.contains('\\') || s.contains('/') || s.contains(":\\")
}

// ==================== StartupApproved ====================
fn read_approved_hive(hive: winreg::HKEY, path: &str) -> HashMap<String, bool> {
    let mut result = HashMap::new();
    let root = RegKey::predef(hive);
    if let Ok(key) = root.open_subkey_with_flags(path, KEY_READ) {
        for item in key.enum_values() {
            if let Ok((name, value)) = item {
                let enabled = match value.bytes.first().copied() {
                    Some(0) | Some(2) | Some(6) => true,
                    Some(1) | Some(3) | Some(7) => false,
                    _ => true,
                };
                result.insert(name, enabled);
            }
        }
    }
    result
}

fn set_approved_raw(hive: winreg::HKEY, path: &str, name: &str, enabled: bool) -> Result<(), String> {
    let root = RegKey::predef(hive);
    let (key, _) = root
        .create_subkey(path)
        .map_err(|e| format!("Не удалось открыть ключ StartupApproved: {}", e))?;
    let data: &[u8] = if enabled { &ENABLED_BYTES } else { &DISABLED_BYTES };
    key.set_raw_value(
        name,
        &winreg::RegValue {
            bytes: data.to_vec(),
            vtype: REG_BINARY,
        },
    )
    .map_err(|e| format!("Требуются права администратора для изменения состояния автозагрузки: {}", e))
}

fn delete_approved_raw(hive: winreg::HKEY, path: &str, name: &str) {
    let root = RegKey::predef(hive);
    if let Ok(key) = root.open_subkey_with_flags(path, KEY_SET_VALUE) {
        let _ = key.delete_value(name);
    }
}

fn approved_path_for(scope: &str, kind: &str) -> (winreg::HKEY, &'static str) {
    let hive = if scope == "local" {
        HKEY_CURRENT_USER
    } else {
        HKEY_LOCAL_MACHINE
    };
    match kind {
        "folder" => (
            hive,
            if scope == "local" {
                APPROVED_FOLDER_LOCAL
            } else {
                APPROVED_FOLDER_ALL
            },
        ),
        "registry32" => (
            hive,
            if scope == "local" {
                APPROVED_RUN32_LOCAL
            } else {
                APPROVED_RUN32_ALL
            },
        ),
        _ => (
            hive,
            if scope == "local" {
                APPROVED_RUN_LOCAL
            } else {
                APPROVED_RUN_ALL
            },
        ),
    }
}

// ==================== Чтение Run / RunOnce / WOW6432Node ====================
fn read_key_entries(
    hive: winreg::HKEY,
    path: &str,
    scope: &str,
    kind: &str,
    approved: &HashMap<String, bool>,
) -> Vec<Entry> {
    let mut result = Vec::new();
    let root = RegKey::predef(hive);
    if let Ok(key) = root.open_subkey_with_flags(path, KEY_READ) {
        for item in key.enum_values() {
            if let Ok((name, value)) = item {
                let raw: String = value.to_string();
                let (p, args) = split_path_args(&raw);
                let enabled = *approved.get(&name).unwrap_or(&true);
                result.push(Entry {
                    name: sanitize_text(&name),
                    path: p,
                    args,
                    scope: scope.to_string(),
                    kind: kind.to_string(),
                    enabled,
                });
            }
        }
    }
    result
}

fn read_registry(scope: &str) -> Vec<Entry> {
    let mut result = Vec::new();
    let local = scope == "local";

    let approved_run = if local {
        read_approved_hive(HKEY_CURRENT_USER, APPROVED_RUN_LOCAL)
    } else {
        read_approved_hive(HKEY_LOCAL_MACHINE, APPROVED_RUN_ALL)
    };

    if local {
        result.extend(read_key_entries(
            HKEY_CURRENT_USER, REG_LOCAL, scope, "registry", &approved_run,
        ));
        result.extend(read_key_entries(
            HKEY_CURRENT_USER, RUNONCE_LOCAL, scope, "registry", &approved_run,
        ));
    } else {
        result.extend(read_key_entries(
            HKEY_LOCAL_MACHINE, REG_ALL, scope, "registry", &approved_run,
        ));
        result.extend(read_key_entries(
            HKEY_LOCAL_MACHINE, RUNONCE_ALL, scope, "registry", &approved_run,
        ));

        let approved_run32 = read_approved_hive(HKEY_LOCAL_MACHINE, APPROVED_RUN32_ALL);
        result.extend(read_key_entries(
            HKEY_LOCAL_MACHINE, REG_ALL_32, scope, "registry32", &approved_run32,
        ));
        result.extend(read_key_entries(
            HKEY_LOCAL_MACHINE, RUNONCE_ALL_32, scope, "registry32", &approved_run32,
        ));
    }

    result
}

// ==================== Папка автозагрузки ====================
fn read_folder(scope: &str) -> Vec<Entry> {
    let mut result = Vec::new();
    let folder = if scope == "local" { folder_local() } else { folder_all() };
    let approved = if scope == "local" {
        read_approved_hive(HKEY_CURRENT_USER, APPROVED_FOLDER_LOCAL)
    } else {
        read_approved_hive(HKEY_LOCAL_MACHINE, APPROVED_FOLDER_ALL)
    };

    if let Ok(rd) = fs::read_dir(&folder) {
        for entry in rd.flatten() {
            let p = entry.path();
            if p.is_file() {
                let name = sanitize_text(
                    p.file_name().and_then(|n| n.to_str()).unwrap_or(""),
                );
                let enabled = *approved
                    .get(&name)
                    .or_else(|| {
                        let stem = p.file_stem().and_then(|s| s.to_str()).unwrap_or("");
                        approved.get(stem)
                    })
                    .unwrap_or(&true);
                result.push(Entry {
                    name,
                    path: sanitize_text(&p.to_string_lossy()),
                    args: String::new(),
                    scope: scope.to_string(),
                    kind: "folder".to_string(),
                    enabled,
                });
            }
        }
    }
    result
}

// ==================== Планировщик заданий ====================
fn read_scheduled_tasks(scope: &str) -> Vec<Entry> {
    let mut result = Vec::new();
    let root = RegKey::predef(HKEY_LOCAL_MACHINE);
    let tasks_key = match root.open_subkey_with_flags(TASKCACHE_TASKS, KEY_READ) {
        Ok(k) => k,
        Err(_) => return result,
    };
    let tree_key = match root.open_subkey_with_flags(TASKCACHE_TREE, KEY_READ) {
        Ok(k) => k,
        Err(_) => return result,
    };

    fn walk_tree(key: &RegKey, prefix: &str, out: &mut Vec<(String, String)>) {
        for sub in key.enum_keys().flatten() {
            if let Ok(subkey) = key.open_subkey_with_flags(&sub, KEY_READ) {
                let full = if prefix.is_empty() {
                    sub.clone()
                } else {
                    format!("{}\\{}", prefix, sub)
                };
                if let Ok(id) = subkey.get_value::<String, _>("Id") {
                    out.push((full.clone(), id));
                }
                walk_tree(&subkey, &full, out);
            }
        }
    }

    let mut items = Vec::new();
    walk_tree(&tree_key, "", &mut items);

    for (task_path, guid) in items {
        if let Ok(task_key) = tasks_key.open_subkey_with_flags(&guid, KEY_READ) {
            let has_logon_or_boot = match task_key.get_raw_value("Triggers") {
                Ok(raw) => triggers_has_logon_or_boot(&raw.bytes),
                Err(_) => false,
            };
            if !has_logon_or_boot {
                continue;
            }
            let name = sanitize_text(
                task_path
                    .rsplit('\\')
                    .next()
                    .unwrap_or(&task_path),
            );
            let exe_path = match task_key.get_raw_value("Actions") {
                Ok(raw) => extract_exe_from_actions(&raw.bytes),
                Err(_) => String::new(),
            };
            result.push(Entry {
                name,
                path: exe_path,
                args: String::new(),
                scope: scope.to_string(),
                kind: "task".to_string(),
                enabled: true,
            });
        }
    }

    result
}

fn triggers_has_logon_or_boot(bytes: &[u8]) -> bool {
    if bytes.len() < 4 {
        return false;
    }
    let mut i = 0;
    while i + 8 <= bytes.len() {
        let ty = u32::from_le_bytes([bytes[i], bytes[i + 1], bytes[i + 2], bytes[i + 3]]);
        if ty == 0 || ty == 1 {
            return true;
        }
        i += 1;
    }
    false
}

fn extract_exe_from_actions(bytes: &[u8]) -> String {
    let mut utf16: Vec<u16> = Vec::with_capacity(bytes.len() / 2);
    let mut i = 0;
    while i + 1 < bytes.len() {
        utf16.push(u16::from_le_bytes([bytes[i], bytes[i + 1]]));
        i += 2;
    }
    let s = String::from_utf16_lossy(&utf16);

    for part in s.split('\0') {
        let t = part.trim();
        let lower = t.to_lowercase();
        if lower.ends_with(".exe") && is_clean_path(t) {
            return sanitize_text(t);
        }
    }
    for part in s.split('\0') {
        let t = part.trim();
        if is_clean_path(t) {
            return sanitize_text(t);
        }
    }
    String::new()
}

// ==================== UWP / Store apps ====================
fn read_uwp_apps(scope: &str) -> Vec<Entry> {
    let mut result = Vec::new();
    if scope != "local" {
        return result;
    }
    let root = RegKey::predef(HKEY_CURRENT_USER);
    let base = match root.open_subkey_with_flags(UWP_STARTUP_ROOT, KEY_READ) {
        Ok(k) => k,
        Err(_) => return result,
    };
    for pkg in base.enum_keys().flatten() {
        let pkg_key = match base.open_subkey_with_flags(&pkg, KEY_READ) {
            Ok(k) => k,
            Err(_) => continue,
        };
        for app in pkg_key.enum_keys().flatten() {
            let app_key = match pkg_key.open_subkey_with_flags(&app, KEY_READ) {
                Ok(k) => k,
                Err(_) => continue,
            };
            if let Ok(startup_key) = app_key.open_subkey_with_flags("Startup", KEY_READ) {
                let enabled = match startup_key.get_raw_value("") {
                    Ok(raw) => match raw.bytes.first().copied() {
                        Some(0) | Some(2) | Some(6) => true,
                        Some(1) | Some(3) | Some(7) => false,
                        _ => true,
                    },
                    Err(_) => true,
                };
                result.push(Entry {
                    name: sanitize_text(&format!("{}!{}", pkg, app)),
                    path: sanitize_text(&format!("shell:AppsFolder\\{}!{}", pkg, app)),
                    args: String::new(),
                    scope: scope.to_string(),
                    kind: "uwp".to_string(),
                    enabled,
                });
            }
        }
    }
    result
}

// ==================== Агрегация ====================
fn read_all(scope: &str) -> Vec<Entry> {
    let mut v = read_registry(scope);
    v.extend(read_folder(scope));
    v.extend(read_scheduled_tasks(scope));
    v.extend(read_uwp_apps(scope));
    v
}

// ==================== Запись / удаление ====================
fn write_registry(scope: &str, name: &str, path: &str, args: &str) -> Result<(), String> {
    let (hive, key_path) = if scope == "local" {
        (HKEY_CURRENT_USER, REG_LOCAL)
    } else {
        (HKEY_LOCAL_MACHINE, REG_ALL)
    };
    let root = RegKey::predef(hive);
    let key = root
        .open_subkey_with_flags(key_path, KEY_SET_VALUE)
        .map_err(|e| {
            format!(
                "Требуются права администратора для изменения автозагрузки всех пользователей: {}",
                e
            )
        })?;
    let full = if args.is_empty() {
        format!("\"{}\"", path)
    } else {
        format!("\"{}\" {}", path, args)
    };
    key.set_value(name, &full)
        .map_err(|e| format!("Ошибка записи в реестр: {}", e))
}

fn delete_registry(scope: &str, name: &str) -> Result<(), String> {
    let (hive, key_path) = if scope == "local" {
        (HKEY_CURRENT_USER, REG_LOCAL)
    } else {
        (HKEY_LOCAL_MACHINE, REG_ALL)
    };
    let root = RegKey::predef(hive);
    let key = root
        .open_subkey_with_flags(key_path, KEY_SET_VALUE)
        .map_err(|e| format!("Требуются права администратора: {}", e))?;
    let _ = key.delete_value(name);
    Ok(())
}

// ==================== API ====================
fn handle_api(action: &str, payload: Value) -> Value {
    match action {
        "get_entries" => {
            let scope = match &payload {
                Value::String(s) => s.as_str(),
                Value::Object(_) => payload
                    .get("scope")
                    .and_then(|v| v.as_str())
                    .unwrap_or("local"),
                _ => "local",
            };
            json!(read_all(scope))
        }
        "add_entry" => {
            let p: EntryPayload = match serde_json::from_value(payload) {
                Ok(p) => p,
                Err(e) => return json!({"error": format!("Неверные данные: {}", e)}),
            };
            let scope = p.scope.unwrap_or_else(|| "local".to_string());
            let name = p.name.unwrap_or_default().trim().to_string();
            let path = p.path.unwrap_or_default().trim().to_string();
            let args = p.args.unwrap_or_default().trim().to_string();
            let kind = p.kind.unwrap_or_else(|| "registry".to_string());
            let enabled = p.enabled.unwrap_or(true);
            if name.is_empty() || path.is_empty() {
                return json!({"error": "Заполните имя и путь"});
            }
            match kind.as_str() {
                "folder" => {
                    let folder = if scope == "local" {
                        folder_local()
                    } else {
                        folder_all()
                    };
                    if let Err(e) = fs::create_dir_all(&folder) {
                        return json!({"error": e.to_string()});
                    }
                    let bat = folder.join(format!("{}.bat", name));
                    let content = format!("start \"\" \"{}\" {}\n", path, args);
                    if let Err(e) = fs::write(&bat, content) {
                        return json!({"error": e.to_string()});
                    }
                    json!({"ok": true})
                }
                "task" | "uwp" | "registry32" => {
                    json!({"error": "Этот тип записи нельзя добавить через это приложение"})
                }
                _ => match write_registry(&scope, &name, &path, &args) {
                    Ok(_) => {
                        let (hive, appr_path) = approved_path_for(&scope, "registry");
                        if let Err(e) = set_approved_raw(hive, appr_path, &name, enabled) {
                            return json!({"error": e});
                        }
                        json!({"ok": true})
                    }
                    Err(e) => json!({"error": e}),
                },
            }
        }
        "delete_entry" => {
            let p: EntryPayload = serde_json::from_value(payload).unwrap_or(EntryPayload {
                name: None,
                path: None,
                args: None,
                scope: None,
                kind: None,
                enabled: None,
            });
            let scope = p.scope.unwrap_or_else(|| "local".to_string());
            let name = p.name.unwrap_or_default();
            let path = p.path.unwrap_or_default();
            let kind = p.kind.unwrap_or_else(|| "registry".to_string());
            match kind.as_str() {
                "folder" => {
                    let _ = fs::remove_file(&path);
                }
                "task" | "uwp" | "registry32" => {
                    return json!({"error": "Удаление этого типа записи недоступно"});
                }
                _ => {
                    if let Err(e) = delete_registry(&scope, &name) {
                        return json!({"error": e});
                    }
                    let (hive, appr_path) = approved_path_for(&scope, "registry");
                    delete_approved_raw(hive, appr_path, &name);
                }
            }
            json!({"ok": true})
        }
        "toggle_entry" => {
            let p: EntryPayload = serde_json::from_value(payload).unwrap_or(EntryPayload {
                name: None,
                path: None,
                args: None,
                scope: None,
                kind: None,
                enabled: None,
            });
            let scope = p.scope.unwrap_or_else(|| "local".to_string());
            let name = p.name.unwrap_or_default();
            let kind = p.kind.unwrap_or_else(|| "registry".to_string());
            let enabled = p.enabled.unwrap_or(true);
            match kind.as_str() {
                "folder" => {
                    let (hive, appr_path) = approved_path_for(&scope, "folder");
                    match set_approved_raw(hive, appr_path, &name, enabled) {
                        Ok(_) => json!({"ok": true}),
                        Err(e) => json!({"error": e}),
                    }
                }
                "task" | "uwp" | "registry32" => {
                    json!({"error": "Переключение этого типа записи недоступно"})
                }
                _ => {
                    let (hive, appr_path) = approved_path_for(&scope, "registry");
                    match set_approved_raw(hive, appr_path, &name, enabled) {
                        Ok(_) => json!({"ok": true}),
                        Err(e) => json!({"error": e}),
                    }
                }
            }
        }
        "is_admin" => json!({"is_admin": is_admin()}),
        "pick_file" => {
            let result = rfd::FileDialog::new()
                .add_filter("EXE", &["exe"])
                .add_filter("All files", &["*"])
                .pick_file();
            json!({"path": result.map(|p| p.to_string_lossy().to_string()).unwrap_or_default()})
        }
        "pick_import_file" => {
            let downloads = dirs_home().join("Downloads");
            let start_dir = if downloads.exists() { downloads } else { dirs_home() };

            let result = rfd::FileDialog::new()
                .set_directory(&start_dir)
                .add_filter("JSON", &["json"])
                .add_filter("All files", &["*"])
                .pick_file();

            let path_str = match result {
            Some(p) => {
                // Проверяем, что это существующий файл, а не папка
                if p.is_file() {
                    p.to_string_lossy().to_string()
                } else {
                    return json!({"error": "Выбрана папка, а не файл JSON"});
                }
            }
            None => String::new(),
            };
            json!({"path": path_str})
        }
"read_file" => {
    let path = match &payload {
        Value::String(s) => s.as_str(),
        Value::Object(_) => payload.get("path").and_then(|v| v.as_str()).unwrap_or(""),
        _ => "",
    };
    if path.is_empty() {
        return json!({"error": "Путь к файлу не указан"});
    }
    let p = std::path::Path::new(path);
    if !p.is_file() {
        return json!({"error": format!("Файл не найден или является папкой: {}", path)});
    }
    match fs::read_to_string(p) {
        Ok(content) => json!({"content": content}),
        Err(e) => json!({"error": e.to_string()}),
    }
}
        "save_file" => {
            let content = payload.get("content").and_then(|v| v.as_str()).unwrap_or("");
            let default_name = payload
                .get("default_name")
                .and_then(|v| v.as_str())
                .unwrap_or("autostart.json");
            let downloads = dirs_home().join("Downloads");
            let result = rfd::FileDialog::new()
                .set_directory(&downloads)
                .set_file_name(default_name)
                .add_filter("JSON", &["json"])
                .add_filter("All files", &["*"])
                .save_file();
            match result {
                None => json!({"cancelled": true}),
                Some(path) => match fs::write(&path, content) {
                    Ok(_) => json!({"ok": true, "path": path.to_string_lossy().to_string()}),
                    Err(e) => json!({"error": e.to_string()}),
                },
            }
        }
        _ => json!({"error": format!("Unknown action: {}", action)}),
    }
}

fn dirs_home() -> PathBuf {
    std::env::var("USERPROFILE")
        .map(PathBuf::from)
        .unwrap_or_else(|_| PathBuf::from("."))
}

// ==================== Точка входа ====================
fn main() {
    let event_loop = EventLoop::new();

    let icon = {
        let img = image::load_from_memory(include_bytes!("../icon.png"))
            .expect("icon.png")
            .into_rgba8();
        let (w, h) = img.dimensions();
        tao::window::Icon::from_rgba(img.into_raw(), w, h).ok()
    };

    let mut builder = WindowBuilder::new()
        .with_title("Управление автозагрузкой")
        .with_inner_size(LogicalSize::new(1200.0, 800.0))
        .with_min_inner_size(LogicalSize::new(800.0, 600.0));

    if let Some(ic) = icon {
        builder = builder.with_window_icon(Some(ic));
    }

    let window = builder.build(&event_loop).expect("Не удалось создать окно");

    // Каталог данных WebView2 в LocalAppData (доступен для записи без прав администратора)
    let data_dir = dirs_home()
        .join("AppData")
        .join("Local")
        .join("AutoStartManager")
        .join("WebView2");
    let _ = fs::create_dir_all(&data_dir);

    // WebContext должен жить дольше WebView
    let mut web_context = WebContext::new(Some(data_dir));

    let webview_holder: Arc<Mutex<Option<WebView>>> = Arc::new(Mutex::new(None));
    let wv_clone = webview_holder.clone();

    let ipc_handler = move |req: wry::http::Request<String>| {
        let body = req.body().to_string();
        let parsed: Value = match serde_json::from_str(&body) {
            Ok(v) => v,
            Err(_) => return,
        };
        let req_id = parsed.get("reqId").and_then(|v| v.as_u64()).unwrap_or(0);
        let action = parsed.get("action").and_then(|v| v.as_str()).unwrap_or("");
        let payload = parsed.get("payload").cloned().unwrap_or(Value::Null);

        let response = handle_api(action, payload);
        let json_str = serde_json::to_string(&response).unwrap_or_else(|_| "null".into());
        let js_str = serde_json::to_string(&json_str).unwrap_or_else(|_| "\"null\"".into());

        let js = format!("window.__API_RESOLVE__({}, {})", req_id, js_str);
        if let Some(wv) = wv_clone.lock().unwrap().as_ref() {
            let _ = wv.evaluate_script(&js);
        }
    };

    let webview = WebViewBuilder::with_web_context(&mut web_context)
        .with_html(INDEX_HTML)
        .with_ipc_handler(ipc_handler)
        .with_devtools(true)
        .with_initialization_script(r#"
            window.addEventListener('DOMContentLoaded', () => {
                setTimeout(() => window.dispatchEvent(new Event('pywebviewready')), 50);
            });
        "#)
        .build(&window)
        .expect("Не удалось создать WebView");

    *webview_holder.lock().unwrap() = Some(webview);

    event_loop.run(move |event, _, control_flow| {
        *control_flow = ControlFlow::Wait;
        match event {
            Event::WindowEvent {
                event: WindowEvent::CloseRequested,
                ..
            } => {
                *control_flow = ControlFlow::Exit;
            }
            _ => {}
        }
    });
}