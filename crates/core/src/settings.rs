use crate::Result;
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct AppSettings {
    pub theme: String,
    pub ui_scale: f32,
    pub default_workspace: String,
    pub auto_open_captured_rlc: bool,
    pub capture_output_dir: String,
    pub capture_hotkey: String,
    pub preferred_backend: String,
    pub max_frame_commands: u64,
    pub max_tracked_objects: u64,
    pub capture_resource_digests: bool,
    pub default_host_exe: String,
    pub default_host_args: String,
    pub default_host_workdir: String,
    pub default_guest_exe: String,
    pub static_code_mib: usize,
    pub max_disasm_insns: usize,
    pub mcp_binary_path: String,
    pub mcp_capture_path: String,
    pub mcp_frame_id: Option<u64>,
    pub mcp_protocol_version: String,
    pub mcp_max_page_limit: usize,
    pub mcp_host_target: String,
}

impl Default for AppSettings {
    fn default() -> Self {
        let capture_dir = default_capture_dir();
        let mcp_bin = detect_cli_binary();
        Self {
            theme: "shaderlab-dark".into(),
            ui_scale: 1.0,
            default_workspace: "static".into(),
            auto_open_captured_rlc: true,
            capture_output_dir: capture_dir.to_string_lossy().into_owned(),
            capture_hotkey: "F11".into(),
            preferred_backend: "auto".into(),
            max_frame_commands: 100_000,
            max_tracked_objects: 250_000,
            capture_resource_digests: false,
            default_host_exe: String::new(),
            default_host_args: String::new(),
            default_host_workdir: String::new(),
            default_guest_exe: r"C:\Users\ysssw\Downloads\file\game_scarlett_master.exe".into(),
            static_code_mib: 128,
            max_disasm_insns: 512,
            mcp_binary_path: mcp_bin,
            mcp_capture_path: String::new(),
            mcp_frame_id: Some(1),
            mcp_protocol_version: "2025-11-25".into(),
            mcp_max_page_limit: 20,
            mcp_host_target: "claude-desktop".into(),
        }
    }
}

pub fn default_capture_dir() -> PathBuf {
    let base = std::env::var_os("LOCALAPPDATA")
        .map(PathBuf::from)
        .unwrap_or_else(std::env::temp_dir);
    base.join("RenderLab").join("captures")
}

pub fn settings_path() -> PathBuf {
    let base = std::env::var_os("LOCALAPPDATA")
        .map(PathBuf::from)
        .unwrap_or_else(std::env::temp_dir);
    base.join("RenderLab").join("settings.json")
}

pub fn load() -> AppSettings {
    let path = settings_path();
    let Ok(raw) = std::fs::read_to_string(path) else {
        return AppSettings::default();
    };
    serde_json::from_str(&raw).unwrap_or_default()
}

pub fn save(settings: &AppSettings) -> Result<PathBuf> {
    let path = settings_path();
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let json = serde_json::to_string_pretty(settings)?;
    std::fs::write(&path, json)?;
    Ok(path)
}

pub fn hotkey_vk(label: &str) -> u16 {
    match label.trim().to_ascii_uppercase().as_str() {
        "F8" => 0x77,
        "F9" => 0x78,
        "F10" => 0x79,
        "F11" => 0x7A,
        "F12" => 0x7B,
        "PRINTSCREEN" | "PRINT_SCREEN" | "SNAPSHOT" => 0x2C,
        "INSERT" => 0x2D,
        "PAUSE" => 0x13,
        _ => 0x7A,
    }
}

pub fn detect_cli_binary() -> String {
    if let Ok(exe) = std::env::current_exe()
        && let Some(dir) = exe.parent()
    {
        let sibling = dir.join(if cfg!(windows) {
            "renderlab.exe"
        } else {
            "renderlab"
        });
        if sibling.exists() {
            return sibling.to_string_lossy().into_owned();
        }
    }
    "renderlab".into()
}

pub fn mcp_snippet(settings: &AppSettings, override_capture: Option<&Path>) -> String {
    let bin = if settings.mcp_binary_path.trim().is_empty() {
        detect_cli_binary()
    } else {
        settings.mcp_binary_path.trim().to_owned()
    };
    let capture = override_capture
        .map(|p| p.to_string_lossy().into_owned())
        .filter(|s| !s.is_empty())
        .or_else(|| {
            let trimmed = settings.mcp_capture_path.trim();
            (!trimmed.is_empty()).then(|| trimmed.to_owned())
        })
        .unwrap_or_else(|| "C:/path/to/capture.rlc".into());

    let mut args = vec!["mcp".to_owned(), capture];
    if let Some(frame) = settings.mcp_frame_id {
        args.push("--frame".into());
        args.push(frame.to_string());
    }

    let obj = match settings.mcp_host_target.as_str() {
        "vscode" => serde_json::json!({
            "servers": {
                "renderlab": {
                    "type": "stdio",
                    "command": bin,
                    "args": args
                }
            }
        }),
        _ => serde_json::json!({
            "mcpServers": {
                "renderlab": {
                    "command": bin,
                    "args": args
                }
            }
        }),
    };
    serde_json::to_string_pretty(&obj).unwrap_or_default()
}
