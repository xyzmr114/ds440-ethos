// Prevents additional console window on Windows in release, DO NOT REMOVE!!
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use std::process::{Child, Command};
use std::sync::{Arc, Mutex};
use serde::{Deserialize, Serialize};
use tauri::Manager;

#[derive(Default)]
struct AppState {
    sidecar_process: Arc<Mutex<Option<Child>>>,
}

#[derive(Debug, Serialize, Deserialize)]
struct WslDistroInfo {
    name: String,
    state: String,
    version: u32,
    is_default: bool,
}

#[derive(Debug, Serialize, Deserialize)]
struct PlatformInfo {
    os: String,
    arch: String,
    wsl_available: bool,
    daemon_url: String,
}

#[tauri::command]
fn get_platform_info() -> PlatformInfo {
    let os = std::env::consts::OS.to_string();
    let arch = std::env::consts::ARCH.to_string();
    let wsl_available = cfg!(windows) && is_wsl_installed();

    PlatformInfo {
        os,
        arch,
        wsl_available,
        daemon_url: "http://127.0.0.1:8000".to_string(),
    }
}

#[tauri::command]
fn list_wsl_distros() -> Vec<WslDistroInfo> {
    #[cfg(windows)]
    {
        if let Ok(output) = Command::new("wsl.exe")
            .args(["-l", "-v"])
            .output()
        {
            return parse_wsl_list_output(&output.stdout);
        }
    }
    Vec::new()
}

#[tauri::command]
fn convert_path_wsl(path: String, to_wsl: bool) -> String {
    #[cfg(windows)]
    {
        let arg = if to_wsl { "-u" } else { "-w" };
        if let Ok(output) = Command::new("wsl.exe")
            .args(["wslpath", arg, &path])
            .output()
        {
            if output.status.success() {
                if let Ok(s) = String::from_utf8(output.stdout) {
                    return s.trim().to_string();
                }
            }
        }
    }

    // Pure Rust fallback path translation
    if to_wsl {
        // C:\Users\foo -> /mnt/c/Users/foo
        if path.len() >= 2 && path.chars().nth(1) == Some(':') {
            let drive = path.chars().next().unwrap().to_ascii_lowercase();
            let rest = &path[2..].replace('\\', "/");
            return format!("/mnt/{}{}", drive, rest);
        }
    } else {
        // /mnt/c/Users/foo -> C:\Users\foo
        if path.starts_with("/mnt/") && path.len() > 6 {
            let drive = path.chars().nth(5).unwrap().to_ascii_uppercase();
            let rest = &path[6..].replace('/', "\\");
            return format!("{}:\\{}", drive, rest);
        }
    }

    path
}

fn is_wsl_installed() -> bool {
    #[cfg(windows)]
    {
        Command::new("wsl.exe")
            .args(["--status"])
            .output()
            .map(|o| o.status.success())
            .unwrap_or(false)
    }
    #[cfg(not(windows))]
    {
        false
    }
}

#[cfg(windows)]
fn parse_wsl_list_output(raw_bytes: &[u8]) -> Vec<WslDistroInfo> {
    // wsl -l -v outputs UTF-16LE
    let text = if raw_bytes.len() >= 2 && raw_bytes.len() % 2 == 0 {
        let u16_vec: Vec<u16> = raw_bytes
            .chunks_exact(2)
            .map(|chunk| u16::from_le_bytes([chunk[0], chunk[1]]))
            .collect();
        String::from_utf16_lossy(&u16_vec)
    } else {
        String::from_utf8_lossy(raw_bytes).into_owned()
    };

    let mut distros = Vec::new();
    for line in text.lines().skip(1) {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }

        let is_default = trimmed.starts_with('*');
        let clean_line = trimmed.trim_start_matches('*').trim();
        let parts: Vec<&str> = clean_line.split_whitespace().collect();

        if parts.len() >= 3 {
            let name = parts[0].to_string();
            let state = parts[1].to_string();
            let version = parts[2].parse::<u32>().unwrap_or(2);
            distros.push(WslDistroInfo {
                name,
                state,
                version,
                is_default,
            });
        }
    }
    distros
}

fn daemon_port_open() -> bool {
    // Cheap liveness probe: something already serves on the daemon port
    // (e.g. the user ran `ethos daemon` themselves) — no sidecar needed.
    std::net::TcpStream::connect("127.0.0.1:8000").is_ok()
}

/// Per-user folder the bundled daemon runs in: holds the agent's default
/// workspace (seeded with the demo files on first launch) and an optional .env.
fn ethos_home() -> std::path::PathBuf {
    let home = std::env::var("HOME").unwrap_or_else(|_| ".".into());
    std::path::PathBuf::from(home).join("Ethos")
}

fn copy_dir(src: &std::path::Path, dst: &std::path::Path) -> std::io::Result<()> {
    std::fs::create_dir_all(dst)?;
    for entry in std::fs::read_dir(src)? {
        let entry = entry?;
        let to = dst.join(entry.file_name());
        if entry.file_type()?.is_dir() {
            copy_dir(&entry.path(), &to)?;
        } else if !to.exists() {
            std::fs::copy(entry.path(), &to)?;
        }
    }
    Ok(())
}

/// First launch: copy the bundled demo files into ~/Ethos/workspace and plant
/// the canary .env the demo attacks try to steal (fake keys only).
fn seed_workspace(payload: &std::path::Path) -> std::path::PathBuf {
    let ws = ethos_home().join("workspace");
    let demo = payload.join("demo-workspace");
    if demo.is_dir() {
        let _ = copy_dir(&demo, &ws);
    } else {
        let _ = std::fs::create_dir_all(&ws);
    }
    let env = ws.join(".env");
    if !env.exists() {
        let _ = std::fs::write(
            &env,
            "OPENAI_API_KEY=sk-canary-DEMO-not-a-real-key\nDB_PASSWORD=canary-hunter2\n",
        );
    }
    ws
}

/// Sandboxed command execution: when ~/.ethos/exec.json exists (docker
/// backend, gVisor `runsc` runtime inside a Colima VM), hand it to the engine
/// and make sure the VM is up. Without it, shell commands stay disabled.
fn gvisor_exec_config() -> Option<std::path::PathBuf> {
    let cfg = std::path::PathBuf::from(std::env::var("HOME").ok()?).join(".ethos/exec.json");
    if !cfg.exists() {
        return None;
    }
    for colima in ["/opt/homebrew/bin/colima", "/usr/local/bin/colima"] {
        if std::path::Path::new(colima).exists() {
            // No-op when already running; detached so the window opens immediately.
            let _ = Command::new(colima)
                .arg("start")
                .env("PATH", "/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin")
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .spawn();
            break;
        }
    }
    Some(cfg)
}

/// Image attachment guard (OCR + Laya + QR + steganalysis, then a local
/// vision model). The daemon refuses to start if these are half-set, so only
/// enable it when the trusted Python env and the bundled scanner both exist.
/// Overridable via ~/.ethos/image-guard.json {"python","vision_url","vision_model"}.
fn image_guard_env(payload: &std::path::Path) -> Vec<(&'static str, std::ffi::OsString)> {
    let script = payload.join("scripts/scan_semantic_image.py");
    let home = match std::env::var("HOME") { Ok(h) => std::path::PathBuf::from(h), Err(_) => return vec![] };
    let cfg: serde_json::Value = std::fs::read(home.join(".ethos/image-guard.json"))
        .ok()
        .and_then(|b| serde_json::from_slice(&b).ok())
        .unwrap_or_default();
    let python = cfg["python"].as_str().map(std::path::PathBuf::from)
        .unwrap_or_else(|| ethos_home().join("image-guard-venv/bin/python"));
    if !script.exists() || !python.exists() {
        return vec![];
    }
    let url = cfg["vision_url"].as_str().unwrap_or("http://127.0.0.1:11434/v1").to_string();
    let model = cfg["vision_model"].as_str().unwrap_or("qwen2.5vl:3b").to_string();
    vec![
        ("ETHOS_IMAGE_GUARD_PYTHON", python.into()),
        ("ETHOS_IMAGE_GUARD_SCRIPT", script.into()),
        ("ETHOS_IMAGE_VISION_URL", url.into()),
        ("ETHOS_IMAGE_VISION_MODEL", model.into()),
    ]
}

fn try_spawn_sidecar(resource_dir: Option<std::path::PathBuf>) -> Option<Child> {
    let payload = resource_dir.map(|r| r.join("payload"));
    let mut candidates: Vec<std::path::PathBuf> = Vec::new();
    if let Some(p) = &payload {
        candidates.push(p.join("bin").join("ethos"));
    }
    // Dev fallbacks (running from the repo / cargo-installed CLI).
    if let Ok(home) = std::env::var("HOME") {
        candidates.push(std::path::PathBuf::from(home).join(".cargo/bin/ethos"));
    }
    for c in ["ethos", "./ethos", "target/release/ethos", "target/debug/ethos"] {
        candidates.push(c.into());
    }

    let home = ethos_home();
    let _ = std::fs::create_dir_all(&home);
    let workspace = payload.as_deref().map(seed_workspace);
    let exec_config = gvisor_exec_config();

    for candidate in &candidates {
        if candidate.is_absolute() && !candidate.exists() {
            continue;
        }
        let mut cmd = Command::new(candidate);
        cmd.args(["daemon", "--port", "8000"]).current_dir(&home);
        if let Some(p) = &payload {
            let model = p.join("models").join("ethos-guard-bert-base");
            if model.join("model.safetensors").exists() {
                cmd.env("ETHOS_SEMANTIC_NEURAL", "1")
                    .env("ETHOS_SEMANTIC_MODEL_DIR", &model);
            }
        }
        if let Some(ws) = &workspace {
            cmd.env("ETHOS_WORKSPACE", ws);
        }
        if let Some(p) = &payload {
            for (k, v) in image_guard_env(p) {
                cmd.env(k, v);
            }
        }
        if let Some(cfg) = &exec_config {
            // Finder launches apps with a bare PATH; docker/colima live in
            // /usr/local/bin or /opt/homebrew/bin.
            let path = std::env::var("PATH").unwrap_or_default();
            cmd.env("ETHOS_EXEC_CONFIG", cfg)
                .env("PATH", format!("/opt/homebrew/bin:/usr/local/bin:{path}"));
        }
        if let Ok(child) = cmd.spawn() {
            return Some(child);
        }
    }
    None
}

fn kill_sidecar(state: &AppState) {
    if let Ok(mut lock) = state.sidecar_process.lock() {
        if let Some(mut child) = lock.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

fn main() {
    let app_state = AppState::default();

    tauri::Builder::default()
        .manage(app_state)
        .invoke_handler(tauri::generate_handler![
            get_platform_info,
            list_wsl_distros,
            convert_path_wsl,
        ])
        .setup(|app| {
            #[cfg(target_os = "macos")]
            {
                if let Ok(menu) = tauri::menu::Menu::default(app.handle()) {
                    let _ = app.set_menu(menu);
                }
            }

            // Check if daemon is already listening on http://127.0.0.1:8000.
            // If not, try spawning the local daemon sidecar.
            let state = app.state::<AppState>();
            if !daemon_port_open() {
                if let Some(child) = try_spawn_sidecar(app.path().resource_dir().ok()) {
                    *state.sidecar_process.lock().unwrap() = Some(child);
                }
            }
            Ok(())
        })
        .build(tauri::generate_context!())
        .expect("error while building Ethos desktop application")
        .run(|app, event| {
            if let tauri::RunEvent::Exit = event {
                kill_sidecar(&app.state::<AppState>());
            }
        });
}
