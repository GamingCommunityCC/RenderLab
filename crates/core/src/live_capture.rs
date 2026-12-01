use crate::{Error, Result, binary};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

pub const CAPTURE_HOOK_DLL_NAME: &str = "renderlab_capture.dll";
pub const VK_LAYER_NAME: &str = "VK_LAYER_RENDERLAB_capture";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CaptureSessionControl {
    pub session_id: String,
    pub pid: u32,
    pub host_executable: String,
    pub guest_executable: Option<String>,
    pub guest_sha256: Option<String>,
    pub output_path: String,
    pub output_dir: String,
    pub hotkey_vk: u16,
    pub trigger_seq: u64,
    pub stop_requested: bool,
    pub max_commands: u64,
    pub max_tracked_objects: u64,
    pub backend_mode: String,
    pub is_attach: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct CaptureSessionStatus {
    pub pid: u32,
    pub session_id: String,
    pub state: String,
    pub active_backend: String,
    pub detected_apis: Vec<String>,
    pub adapter: Option<String>,
    pub present_count: u64,
    pub last_capture_seq: u64,
    pub last_capture_path: Option<String>,
    pub last_frame_commands: u64,
    pub last_error: Option<String>,
    pub omitted: Vec<String>,
    pub alive: bool,
    pub mode: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProcessInfo {
    pub pid: u32,
    pub name: String,
    pub exe_path: String,
    pub arch: String,
    pub detected_apis: Vec<String>,
    pub has_renderlab_hook: bool,
    pub attach_supported: bool,
    pub attach_reason: String,
    pub launch_recommended: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SessionLaunchRequest {
    pub host_exe: String,
    pub args: String,
    pub working_dir: String,
    pub guest_exe: Option<String>,
    pub output_dir: String,
    pub backend_mode: String,
    pub hotkey: String,
    pub max_commands: u64,
    pub max_tracked_objects: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SessionAttachRequest {
    pub pid: u32,
    pub guest_exe: Option<String>,
    pub output_dir: String,
    pub backend_mode: String,
    pub hotkey: String,
    pub max_commands: u64,
    pub max_tracked_objects: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StartedSession {
    pub pid: u32,
    pub session_id: String,
    pub host_exe: String,
    pub guest_exe: Option<String>,
    pub guest_sha256: Option<String>,
    pub detected_host_apis: Vec<String>,
    pub backend_mode: String,
    pub output_dir: String,
    pub mode: String,
    pub message: String,
}

pub fn sessions_root() -> PathBuf {
    let base = std::env::var_os("LOCALAPPDATA")
        .map(PathBuf::from)
        .unwrap_or_else(std::env::temp_dir);
    base.join("RenderLab").join("sessions")
}

pub fn session_dir_for_pid(pid: u32) -> PathBuf {
    sessions_root().join(format!("pid_{pid}"))
}

pub fn control_path_for_pid(pid: u32) -> PathBuf {
    session_dir_for_pid(pid).join("control.json")
}

pub fn status_path_for_pid(pid: u32) -> PathBuf {
    session_dir_for_pid(pid).join("status.json")
}

pub fn trigger_event_name(pid: u32) -> String {
    format!("Local\\RenderLabTrigger_{pid}")
}

pub fn find_capture_hook_dll() -> Result<PathBuf> {
    if let Ok(explicit) = std::env::var("RENDERLAB_CAPTURE_DLL") {
        let p = PathBuf::from(explicit);
        if p.is_file() {
            return Ok(p);
        }
    }
    let mut candidates = Vec::new();
    if let Ok(exe) = std::env::current_exe()
        && let Some(dir) = exe.parent()
    {
        candidates.push(dir.join(CAPTURE_HOOK_DLL_NAME));
        if let Some(parent) = dir.parent() {
            candidates.push(parent.join("release").join(CAPTURE_HOOK_DLL_NAME));
            candidates.push(parent.join("debug").join(CAPTURE_HOOK_DLL_NAME));
            if let Some(gp) = parent.parent() {
                candidates.push(
                    gp.join("target")
                        .join("release")
                        .join(CAPTURE_HOOK_DLL_NAME),
                );
                candidates.push(gp.join("target").join("debug").join(CAPTURE_HOOK_DLL_NAME));
            }
        }
    }
    if let Ok(cwd) = std::env::current_dir() {
        candidates.push(
            cwd.join("target")
                .join("release")
                .join(CAPTURE_HOOK_DLL_NAME),
        );
        candidates.push(cwd.join("target").join("debug").join(CAPTURE_HOOK_DLL_NAME));
    }
    candidates
        .into_iter()
        .find(|p| p.is_file())
        .ok_or_else(|| {
            Error::Invalid(format!(
                "Could not locate {CAPTURE_HOOK_DLL_NAME}. Build workspace including `renderlab-capture` (e.g. `cargo build --workspace --release`)."
            ))
        })
}

pub fn write_vk_layer_manifest(layer_dir: &Path, dll_path: &Path) -> Result<PathBuf> {
    std::fs::create_dir_all(layer_dir)?;
    let manifest = serde_json::json!({
        "file_format_version": "1.2.0",
        "layer": {
            "name": VK_LAYER_NAME,
            "type": "GLOBAL",
            "library_path": dll_path.to_string_lossy(),
            "api_version": "1.3.290",
            "implementation_version": "1",
            "description": "RenderLab bounded live capture Vulkan explicit layer",
            "functions": {
                "vkNegotiateLoaderLayerInterfaceVersion": "vkNegotiateLoaderLayerInterfaceVersion",
                "vkGetInstanceProcAddr": "vkGetInstanceProcAddr",
                "vkGetDeviceProcAddr": "vkGetDeviceProcAddr"
            }
        }
    });
    let path = layer_dir.join("VkLayer_renderlab.json");
    std::fs::write(&path, serde_json::to_string_pretty(&manifest)?)?;
    Ok(path)
}

pub fn write_control_atomic(control: &CaptureSessionControl) -> Result<()> {
    let dir = session_dir_for_pid(control.pid);
    std::fs::create_dir_all(&dir)?;
    let tmp = dir.join("control.json.tmp");
    let dst = dir.join("control.json");
    std::fs::write(&tmp, serde_json::to_string_pretty(control)?)?;
    std::fs::rename(&tmp, &dst)?;
    Ok(())
}

pub fn read_control(pid: u32) -> Option<CaptureSessionControl> {
    let raw = std::fs::read_to_string(control_path_for_pid(pid)).ok()?;
    serde_json::from_str(&raw).ok()
}

pub fn read_status_raw(pid: u32) -> Option<CaptureSessionStatus> {
    let raw = std::fs::read_to_string(status_path_for_pid(pid)).ok()?;
    serde_json::from_str(&raw).ok()
}

pub fn parse_windows_args(raw: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut in_quotes = false;
    for ch in raw.chars() {
        match ch {
            '"' => in_quotes = !in_quotes,
            c if c.is_whitespace() && !in_quotes => {
                if !cur.is_empty() {
                    out.push(std::mem::take(&mut cur));
                }
            }
            c => cur.push(c),
        }
    }
    if !cur.is_empty() {
        out.push(cur);
    }
    out
}

pub fn resolve_guest_sha256(guest_exe: &Option<String>) -> (Option<String>, Option<String>) {
    let Some(g) = guest_exe
        .as_ref()
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
    else {
        return (None, None);
    };
    let p = Path::new(g);
    let sha = if p.is_file() {
        binary::sha256_file(p).ok()
    } else {
        None
    };
    (Some(g.to_owned()), sha)
}

#[cfg(windows)]
mod win {
    use super::*;
    use crate::settings;
    use std::ffi::OsString;
    use std::os::windows::ffi::{OsStrExt, OsStringExt};
    use std::os::windows::process::CommandExt;
    use std::process::Command;
    use windows::Win32::Foundation::{CloseHandle, HANDLE, STILL_ACTIVE};
    use windows::Win32::System::Diagnostics::Debug::{
        CONTEXT, CONTEXT_CONTROL_AMD64, CONTEXT_INTEGER_AMD64, FlushInstructionCache,
        GetThreadContext, ReadProcessMemory, WriteProcessMemory,
    };
    use windows::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, MODULEENTRY32W, Module32FirstW, Module32NextW, PROCESSENTRY32W,
        Process32FirstW, Process32NextW, TH32CS_SNAPMODULE, TH32CS_SNAPMODULE32,
        TH32CS_SNAPPROCESS,
    };
    use windows::Win32::System::LibraryLoader::{GetModuleHandleW, GetProcAddress};
    use windows::Win32::System::Memory::{
        MEM_COMMIT, MEM_RELEASE, MEM_RESERVE, PAGE_EXECUTE_READWRITE, PAGE_PROTECTION_FLAGS,
        PAGE_READWRITE, VirtualAllocEx, VirtualFreeEx, VirtualProtectEx,
    };
    use windows::Win32::System::Threading::{
        CreateEventW, CreateRemoteThread, GetExitCodeProcess, GetExitCodeThread, OpenProcess,
        OpenThread, PROCESS_ALL_ACCESS, PROCESS_QUERY_LIMITED_INFORMATION,
        QueryFullProcessImageNameW, ResumeThread, SetEvent, SuspendThread, THREAD_ALL_ACCESS,
        TerminateProcess, WaitForSingleObject,
    };
    use windows::core::{PCWSTR, s, w};

    const CREATE_SUSPENDED_FLAG: u32 = 0x0000_0004;

    struct OwnedHandle(HANDLE);
    impl Drop for OwnedHandle {
        fn drop(&mut self) {
            if !self.0.is_invalid() {
                unsafe {
                    let _ = CloseHandle(self.0);
                }
            }
        }
    }

    fn to_wide(s: &std::ffi::OsStr) -> Vec<u16> {
        s.encode_wide().chain(std::iter::once(0)).collect()
    }

    fn wide_to_string(buf: &[u16]) -> String {
        let len = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
        OsString::from_wide(&buf[..len])
            .to_string_lossy()
            .into_owned()
    }

    pub fn process_alive(pid: u32) -> bool {
        unsafe {
            let Ok(h) = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) else {
                return false;
            };
            let _guard = OwnedHandle(h);
            let mut code = 0u32;
            GetExitCodeProcess(h, &mut code).is_ok() && code == STILL_ACTIVE.0 as u32
        }
    }

    pub fn signal_trigger(pid: u32) -> Result<()> {
        let name = to_wide(std::ffi::OsStr::new(&trigger_event_name(pid)));
        unsafe {
            let h = CreateEventW(None, false, false, PCWSTR(name.as_ptr()))
                .map_err(|e| Error::Invalid(format!("CreateEventW failed: {e}")))?;
            let _guard = OwnedHandle(h);
            SetEvent(h).map_err(|e| Error::Invalid(format!("SetEvent failed: {e}")))?;
        }
        Ok(())
    }

    fn inspect_modules(pid: u32) -> std::result::Result<(Vec<String>, bool, bool), String> {
        unsafe {
            let snap = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, pid)
                .map_err(|e| format!("Module enumeration unavailable ({e})"))?;
            let _guard = OwnedHandle(snap);
            let mut entry = MODULEENTRY32W {
                dwSize: size_of::<MODULEENTRY32W>() as u32,
                ..Default::default()
            };
            let mut apis = std::collections::BTreeSet::new();
            let mut has_hook = false;
            let mut has_wow64 = false;

            if Module32FirstW(snap, &mut entry).is_ok() {
                loop {
                    let mod_name = wide_to_string(&entry.szModule).to_ascii_lowercase();
                    let mod_path = wide_to_string(&entry.szExePath).to_ascii_lowercase();
                    if mod_name == "d3d12.dll" || mod_name == "d3d12core.dll" {
                        apis.insert("D3D12".to_owned());
                    } else if mod_name == "dxgi.dll" {
                        apis.insert("DXGI".to_owned());
                    } else if mod_name == "vulkan-1.dll" {
                        apis.insert("Vulkan".to_owned());
                    } else if mod_name == "d3d11.dll" {
                        apis.insert("D3D11".to_owned());
                    } else if mod_name == "opengl32.dll" {
                        apis.insert("OpenGL".to_owned());
                    } else if mod_name == CAPTURE_HOOK_DLL_NAME {
                        has_hook = true;
                    } else if mod_path.contains("\\syswow64\\") {
                        has_wow64 = true;
                    }
                    if Module32NextW(snap, &mut entry).is_err() {
                        break;
                    }
                }
            }
            Ok((apis.into_iter().collect(), has_hook, has_wow64))
        }
    }

    pub fn list_processes() -> Result<Vec<ProcessInfo>> {
        let self_pid = std::process::id();
        unsafe {
            let snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0)
                .map_err(|e| Error::Invalid(format!("CreateToolhelp32Snapshot failed: {e}")))?;
            let _guard = OwnedHandle(snap);
            let mut pe = PROCESSENTRY32W {
                dwSize: size_of::<PROCESSENTRY32W>() as u32,
                ..Default::default()
            };
            let mut list = Vec::new();
            if Process32FirstW(snap, &mut pe).is_ok() {
                loop {
                    let pid = pe.th32ProcessID;
                    let name = wide_to_string(&pe.szExeFile);
                    if pid > 4 && pid != self_pid {
                        let lower = name.to_ascii_lowercase();
                        // Skip noisy OS background helpers when we want real candidates + still allow any windowed/exe process with graphics or user match
                        let exe_path = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
                            .ok()
                            .and_then(|h| {
                                let _g = OwnedHandle(h);
                                let mut buf = vec![0u16; 1024];
                                let mut sz = buf.len() as u32;
                                QueryFullProcessImageNameW(
                                    h,
                                    windows::Win32::System::Threading::PROCESS_NAME_WIN32,
                                    windows::core::PWSTR(buf.as_mut_ptr()),
                                    &mut sz,
                                )
                                .ok()
                                .map(|_| wide_to_string(&buf[..sz as usize]))
                            })
                            .unwrap_or_default();

                        if !exe_path.is_empty() && !lower.starts_with("svchost") {
                            let (detected_apis, has_hook, has_wow64) =
                                inspect_modules(pid).unwrap_or_default();
                            let can_open_inject =
                                OpenProcess(PROCESS_ALL_ACCESS, false, pid).is_ok();
                            let has_d3d12 = detected_apis.iter().any(|a| a == "D3D12");
                            let has_vk = detected_apis.iter().any(|a| a == "Vulkan");
                            let has_unsupported =
                                detected_apis.iter().any(|a| a == "D3D11" || a == "OpenGL");

                            let (attach_supported, attach_reason, launch_recommended) = if has_wow64
                            {
                                (
                                    false,
                                    "32-bit (WoW64) process; RenderLab hook targets x86-64.".into(),
                                    false,
                                )
                            } else if !can_open_inject {
                                (
                                    false,
                                    "Access denied (elevated/protected process). Launch un-elevated through RenderLab instead.".into(),
                                    true,
                                )
                            } else if has_vk && !has_hook && !has_d3d12 {
                                (
                                    false,
                                    "Vulkan instance already initialized without VK_LAYER_RENDERLAB_capture. Vulkan layers load only at vkCreateInstance — use Launch through RenderLab.".into(),
                                    true,
                                )
                            } else if has_unsupported && !has_d3d12 && !has_vk {
                                (
                                    false,
                                    "Detected D3D11/OpenGL without D3D12 or Vulkan; live capture supports D3D12 and Vulkan.".into(),
                                    false,
                                )
                            } else if has_d3d12 || has_hook {
                                (
                                    true,
                                    "D3D12 detected; live COM vtable attach supported (resources/PSOs created pre-attach will be marked omitted).".into(),
                                    false,
                                )
                            } else {
                                (
                                    true,
                                    "No graphics DLL loaded yet or DXGI-only; attach will wait for D3D12 creation (launch through RenderLab gives full lifetime coverage).".into(),
                                    true,
                                )
                            };

                            if !detected_apis.is_empty()
                                || lower.contains("scarlett")
                                || lower.contains("gta6")
                                || lower.contains("victory")
                                || lower.contains("sample")
                                || lower.contains("game")
                            {
                                list.push(ProcessInfo {
                                    pid,
                                    name,
                                    exe_path,
                                    arch: if has_wow64 {
                                        "x86".into()
                                    } else {
                                        "x86-64".into()
                                    },
                                    detected_apis,
                                    has_renderlab_hook: has_hook,
                                    attach_supported,
                                    attach_reason,
                                    launch_recommended,
                                });
                            }
                        }
                    }
                    if Process32NextW(snap, &mut pe).is_err() {
                        break;
                    }
                }
            }
            list.sort_by(|a, b| {
                b.attach_supported
                    .cmp(&a.attach_supported)
                    .then_with(|| b.detected_apis.len().cmp(&a.detected_apis.len()))
                    .then_with(|| a.name.cmp(&b.name))
            });
            Ok(list)
        }
    }

    unsafe fn inject_loadlibrary(h_proc: HANDLE, dll_path: &Path) -> Result<()> {
        unsafe {
            let wide = to_wide(dll_path.as_os_str());
            let bytes_len = wide.len() * size_of::<u16>();
            let remote_mem = VirtualAllocEx(
                h_proc,
                None,
                bytes_len,
                MEM_COMMIT | MEM_RESERVE,
                PAGE_READWRITE,
            );
            if remote_mem.is_null() {
                return Err(Error::Invalid(
                    "VirtualAllocEx failed in target process".into(),
                ));
            }
            let write_res =
                WriteProcessMemory(h_proc, remote_mem, wide.as_ptr().cast(), bytes_len, None);
            if let Err(e) = write_res {
                let _ = VirtualFreeEx(h_proc, remote_mem, 0, MEM_RELEASE);
                return Err(Error::Invalid(format!(
                    "WriteProcessMemory(dll) failed: {e}"
                )));
            }
            let k32 = GetModuleHandleW(w!("kernel32.dll"))
                .map_err(|e| Error::Invalid(format!("GetModuleHandleW(kernel32) failed: {e}")))?;
            let proc = GetProcAddress(k32, s!("LoadLibraryW"))
                .ok_or_else(|| Error::Invalid("LoadLibraryW not resolved".into()))?;
            let start_routine: windows::Win32::System::Threading::LPTHREAD_START_ROUTINE =
                Some(std::mem::transmute::<
                    unsafe extern "system" fn() -> isize,
                    unsafe extern "system" fn(*mut std::ffi::c_void) -> u32,
                >(proc));

            let thread =
                CreateRemoteThread(h_proc, None, 0, start_routine, Some(remote_mem), 0, None)
                    .map_err(|e| {
                        let _ = VirtualFreeEx(h_proc, remote_mem, 0, MEM_RELEASE);
                        Error::Invalid(format!("CreateRemoteThread(LoadLibraryW) failed: {e}"))
                    })?;
            let _thread_guard = OwnedHandle(thread);
            let wait = WaitForSingleObject(thread, 10_000);
            let _ = VirtualFreeEx(h_proc, remote_mem, 0, MEM_RELEASE);
            if wait.0 != 0 {
                return Err(Error::Invalid(
                    "Timed out waiting for LoadLibraryW in target process".into(),
                ));
            }
            let mut exit_code = 0u32;
            GetExitCodeThread(thread, &mut exit_code)
                .map_err(|e| Error::Invalid(format!("GetExitCodeThread failed: {e}")))?;
            if exit_code == 0 {
                return Err(Error::Invalid(format!(
                    "LoadLibraryW returned NULL in target process for {}",
                    dll_path.display()
                )));
            }
            Ok(())
        }
    }

    pub fn launch_and_arm(req: &SessionLaunchRequest) -> Result<StartedSession> {
        let host_path = PathBuf::from(req.host_exe.trim());
        if !host_path.is_file() {
            return Err(Error::Invalid(format!(
                "Host executable does not exist: {}",
                host_path.display()
            )));
        }
        let probe = binary::quick_probe(&host_path)?;
        if !probe.is_64bit {
            return Err(Error::Invalid(format!(
                "Host {} is not a 64-bit PE32+ executable ({})",
                host_path.display(),
                probe.format
            )));
        }
        if probe.entry_rva == 0 {
            return Err(Error::Invalid(
                "Host PE has zero AddressOfEntryPoint".into(),
            ));
        }

        let dll_path = find_capture_hook_dll()?;
        let out_dir = PathBuf::from(if req.output_dir.trim().is_empty() {
            settings::default_capture_dir()
                .to_string_lossy()
                .into_owned()
        } else {
            req.output_dir.trim().to_owned()
        });
        std::fs::create_dir_all(&out_dir)?;

        let work_dir = if req.working_dir.trim().is_empty() {
            host_path
                .parent()
                .map(Path::to_path_buf)
                .unwrap_or_else(|| PathBuf::from("."))
        } else {
            PathBuf::from(req.working_dir.trim())
        };
        if !work_dir.is_dir() {
            return Err(Error::Invalid(format!(
                "Working directory does not exist: {}",
                work_dir.display()
            )));
        }

        let (guest_executable, guest_sha256) = resolve_guest_sha256(&req.guest_exe);
        let session_id = format!(
            "rl_{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_millis())
                .unwrap_or(0)
        );

        let layer_dir = sessions_root().join("vk_layer");
        let _ = write_vk_layer_manifest(&layer_dir, &dll_path)?;

        let mut cmd = Command::new(&host_path);
        cmd.current_dir(&work_dir);
        cmd.args(parse_windows_args(&req.args));
        cmd.creation_flags(CREATE_SUSPENDED_FLAG);
        cmd.env("RENDERLAB_HOOK_PATH", &dll_path);
        cmd.env("RENDERLAB_SESSIONS_ROOT", sessions_root());

        let backend = req.backend_mode.trim().to_ascii_lowercase();
        let enable_vk = backend == "auto" || backend == "vulkan";
        if enable_vk {
            let existing_path = std::env::var("VK_LAYER_PATH").unwrap_or_default();
            let merged_path = if existing_path.is_empty() {
                layer_dir.to_string_lossy().into_owned()
            } else {
                format!("{};{}", layer_dir.display(), existing_path)
            };
            let existing_layers = std::env::var("VK_INSTANCE_LAYERS").unwrap_or_default();
            let merged_layers = if existing_layers.is_empty() {
                VK_LAYER_NAME.to_owned()
            } else if existing_layers.split(';').any(|l| l == VK_LAYER_NAME) {
                existing_layers
            } else {
                format!("{existing_layers};{VK_LAYER_NAME}")
            };
            cmd.env("VK_LAYER_PATH", merged_path);
            cmd.env("VK_INSTANCE_LAYERS", merged_layers);
        }

        let mut child = cmd.spawn().map_err(|e| {
            Error::Invalid(format!("Failed to launch {}: {e}", host_path.display()))
        })?;
        let pid = child.id();

        let stamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let stem = host_path
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or("capture");
        let output_path = out_dir.join(format!("{stem}_{pid}_{stamp}.rlc"));

        let control = CaptureSessionControl {
            session_id: session_id.clone(),
            pid,
            host_executable: host_path.to_string_lossy().into_owned(),
            guest_executable: guest_executable.clone(),
            guest_sha256: guest_sha256.clone(),
            output_path: output_path.to_string_lossy().into_owned(),
            output_dir: out_dir.to_string_lossy().into_owned(),
            hotkey_vk: settings::hotkey_vk(&req.hotkey),
            trigger_seq: 0,
            stop_requested: false,
            max_commands: req.max_commands.clamp(1000, 100_000),
            max_tracked_objects: req.max_tracked_objects.clamp(1000, 250_000),
            backend_mode: if backend.is_empty() {
                "auto".into()
            } else {
                backend.clone()
            },
            is_attach: false,
        };
        if let Err(e) = write_control_atomic(&control) {
            let _ = child.kill();
            return Err(e);
        }

        // Write initial waiting status so UI has immediate feedback.
        let _ = std::fs::write(
            status_path_for_pid(pid),
            serde_json::to_string_pretty(&CaptureSessionStatus {
                pid,
                session_id: session_id.clone(),
                state: "initializing".into(),
                active_backend: "waiting".into(),
                detected_apis: probe.detected_apis.clone(),
                alive: true,
                mode: "launch".into(),
                ..Default::default()
            })
            .unwrap_or_default(),
        );

        let inject_res = unsafe { inject_suspended_process(pid, probe.entry_rva, &dll_path) };
        if let Err(e) = inject_res {
            let _ = child.kill();
            return Err(e);
        }

        std::mem::forget(child); // Detach ownership cleanly so child outlives short CLI/IPC handle.
        Ok(StartedSession {
            pid,
            session_id,
            host_exe: host_path.to_string_lossy().into_owned(),
            guest_exe: guest_executable,
            guest_sha256,
            detected_host_apis: probe.detected_apis,
            backend_mode: control.backend_mode,
            output_dir: control.output_dir,
            mode: "launch".into(),
            message: format!(
                "Launched PID {pid} with RenderLab hook ({}). Press {} or click Capture 1 Frame.",
                dll_path.file_name().unwrap_or_default().to_string_lossy(),
                req.hotkey
            ),
        })
    }

    unsafe fn inject_suspended_process(pid: u32, entry_rva: u32, dll_path: &Path) -> Result<()> {
        unsafe {
            let h_proc = OpenProcess(PROCESS_ALL_ACCESS, false, pid)
                .map_err(|e| Error::Invalid(format!("OpenProcess({pid}) failed: {e}")))?;
            let _proc_guard = OwnedHandle(h_proc);

            // Locate primary suspended thread via snapshot.
            let snap = CreateToolhelp32Snapshot(
                windows::Win32::System::Diagnostics::ToolHelp::TH32CS_SNAPTHREAD,
                0,
            )
            .map_err(|e| Error::Invalid(format!("Thread snapshot failed: {e}")))?;
            let _snap_guard = OwnedHandle(snap);
            let mut te = windows::Win32::System::Diagnostics::ToolHelp::THREADENTRY32 {
                dwSize: size_of::<windows::Win32::System::Diagnostics::ToolHelp::THREADENTRY32>()
                    as u32,
                ..Default::default()
            };
            let mut main_tid = 0u32;
            if windows::Win32::System::Diagnostics::ToolHelp::Thread32First(snap, &mut te).is_ok() {
                loop {
                    if te.th32OwnerProcessID == pid {
                        main_tid = te.th32ThreadID;
                        break;
                    }
                    if windows::Win32::System::Diagnostics::ToolHelp::Thread32Next(snap, &mut te)
                        .is_err()
                    {
                        break;
                    }
                }
            }
            if main_tid == 0 {
                return Err(Error::Invalid(
                    "Could not locate initial thread of launched process".into(),
                ));
            }
            let h_thread = OpenThread(THREAD_ALL_ACCESS, false, main_tid)
                .map_err(|e| Error::Invalid(format!("OpenThread({main_tid}) failed: {e}")))?;
            let _thr_guard = OwnedHandle(h_thread);

            let mut ctx = CONTEXT {
                ContextFlags: CONTEXT_INTEGER_AMD64 | CONTEXT_CONTROL_AMD64,
                ..Default::default()
            };
            GetThreadContext(h_thread, &mut ctx)
                .map_err(|e| Error::Invalid(format!("GetThreadContext(initial) failed: {e}")))?;

            // On Windows x64 initial RtlUserThreadStart, Rdx holds PEB pointer, PEB+0x10 holds ImageBaseAddress.
            let peb_addr = ctx.Rdx;
            let mut image_base: u64 = 0;
            ReadProcessMemory(
                h_proc,
                (peb_addr + 0x10) as *const _,
                (&mut image_base as *mut u64).cast(),
                size_of::<u64>(),
                None,
            )
            .map_err(|e| Error::Invalid(format!("ReadProcessMemory(ImageBase) failed: {e}")))?;
            let entry_va = if image_base != 0 {
                image_base.wrapping_add(u64::from(entry_rva))
            } else {
                ctx.Rcx
            };

            let mut orig_bytes = [0u8; 2];
            ReadProcessMemory(
                h_proc,
                entry_va as *const _,
                orig_bytes.as_mut_ptr().cast(),
                2,
                None,
            )
            .map_err(|e| Error::Invalid(format!("ReadProcessMemory(entry) failed: {e}")))?;

            let mut old_prot = PAGE_PROTECTION_FLAGS(0);
            VirtualProtectEx(
                h_proc,
                entry_va as *const _,
                2,
                PAGE_EXECUTE_READWRITE,
                &mut old_prot,
            )
            .map_err(|e| Error::Invalid(format!("VirtualProtectEx(entry) failed: {e}")))?;

            let spin_loop: [u8; 2] = [0xEB, 0xFE]; // jmp -2 at AddressOfEntryPoint
            WriteProcessMemory(
                h_proc,
                entry_va as *const _,
                spin_loop.as_ptr().cast(),
                2,
                None,
            )
            .map_err(|e| Error::Invalid(format!("WriteProcessMemory(spin) failed: {e}")))?;
            let _ = FlushInstructionCache(h_proc, Some(entry_va as *const _), 2);

            // Resume so Windows LdrpInitializeProcess initializes kernel32 + imports safely up to entry_va!
            let _ = ResumeThread(h_thread);

            let mut reached = false;
            let mut last_rip = 0u64;
            let mut last_tc_err = String::new();
            for _ in 0..400 {
                std::thread::sleep(std::time::Duration::from_millis(10));
                let _ = SuspendThread(h_thread);
                let mut cur_ctx = CONTEXT {
                    ContextFlags: CONTEXT_CONTROL_AMD64,
                    ..Default::default()
                };
                match GetThreadContext(h_thread, &mut cur_ctx) {
                    Ok(()) => {
                        last_rip = cur_ctx.Rip;
                        if cur_ctx.Rip == entry_va || cur_ctx.Rip == entry_va + 2 {
                            reached = true;
                            break;
                        }
                    }
                    Err(e) => {
                        last_tc_err = e.to_string();
                    }
                }
                let _ = ResumeThread(h_thread);
                if !process_alive(pid) {
                    return Err(Error::Invalid(
                        "Target process exited during Windows loader initialization".into(),
                    ));
                }
            }

            if !reached {
                let _ = SuspendThread(h_thread);
            }
            // Always restore original entrypoint bytes before LoadLibraryW returns control.
            let _ = WriteProcessMemory(
                h_proc,
                entry_va as *const _,
                orig_bytes.as_ptr().cast(),
                2,
                None,
            );
            let mut tmp_prot = PAGE_PROTECTION_FLAGS(0);
            let _ = VirtualProtectEx(h_proc, entry_va as *const _, 2, old_prot, &mut tmp_prot);
            let _ = FlushInstructionCache(h_proc, Some(entry_va as *const _), 2);

            if !reached {
                let _ = ResumeThread(h_thread);
                return Err(Error::Invalid(format!(
                    "Timed out waiting for target process to reach AddressOfEntryPoint (entry_va={entry_va:#x}, img_base={image_base:#x}, init_rcx={:#x}, last_rip={last_rip:#x}, err={last_tc_err})",
                    ctx.Rcx
                )));
            }

            if let Err(e) = inject_loadlibrary(h_proc, dll_path) {
                let _ = ResumeThread(h_thread);
                return Err(e);
            }
            let _ = ResumeThread(h_thread);
            Ok(())
        }
    }

    pub fn attach_process(req: &SessionAttachRequest) -> Result<StartedSession> {
        let procs = list_processes()?;
        let proc_info = procs
            .into_iter()
            .find(|p| p.pid == req.pid)
            .ok_or_else(|| {
                Error::Invalid(format!("Process {} not found or unavailable", req.pid))
            })?;
        if !proc_info.attach_supported {
            return Err(Error::Invalid(proc_info.attach_reason));
        }

        let dll_path = find_capture_hook_dll()?;
        let out_dir = PathBuf::from(if req.output_dir.trim().is_empty() {
            settings::default_capture_dir()
                .to_string_lossy()
                .into_owned()
        } else {
            req.output_dir.trim().to_owned()
        });
        std::fs::create_dir_all(&out_dir)?;

        let (guest_executable, guest_sha256) = resolve_guest_sha256(&req.guest_exe);
        let session_id = format!(
            "rl_att_{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_millis())
                .unwrap_or(0)
        );
        let stamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let stem = Path::new(&proc_info.name)
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or("attach");
        let output_path = out_dir.join(format!("{stem}_{}_{stamp}.rlc", req.pid));

        let control = CaptureSessionControl {
            session_id: session_id.clone(),
            pid: req.pid,
            host_executable: proc_info.exe_path.clone(),
            guest_executable: guest_executable.clone(),
            guest_sha256: guest_sha256.clone(),
            output_path: output_path.to_string_lossy().into_owned(),
            output_dir: out_dir.to_string_lossy().into_owned(),
            hotkey_vk: settings::hotkey_vk(&req.hotkey),
            trigger_seq: 0,
            stop_requested: false,
            max_commands: req.max_commands.clamp(1000, 100_000),
            max_tracked_objects: req.max_tracked_objects.clamp(1000, 250_000),
            backend_mode: if req.backend_mode.trim().is_empty() {
                "auto".into()
            } else {
                req.backend_mode.trim().to_ascii_lowercase()
            },
            is_attach: true,
        };
        write_control_atomic(&control)?;

        if !proc_info.has_renderlab_hook {
            unsafe {
                let h_proc = OpenProcess(PROCESS_ALL_ACCESS, false, req.pid).map_err(|e| {
                    Error::Invalid(format!(
                        "OpenProcess({}) denied ({e}). Launch un-elevated through RenderLab instead.",
                        req.pid
                    ))
                })?;
                let _guard = OwnedHandle(h_proc);
                inject_loadlibrary(h_proc, &dll_path)?;
            }
        }

        Ok(StartedSession {
            pid: req.pid,
            session_id,
            host_exe: proc_info.exe_path,
            guest_exe: guest_executable,
            guest_sha256,
            detected_host_apis: proc_info.detected_apis,
            backend_mode: control.backend_mode,
            output_dir: control.output_dir,
            mode: "attach".into(),
            message: format!(
                "Attached to PID {} ({}). Press {} or click Capture 1 Frame.",
                req.pid, proc_info.name, req.hotkey
            ),
        })
    }

    pub fn terminate_process(pid: u32) -> Result<()> {
        unsafe {
            let h_proc = OpenProcess(PROCESS_ALL_ACCESS, false, pid)
                .map_err(|e| Error::Invalid(format!("OpenProcess({pid}) failed: {e}")))?;
            let _guard = OwnedHandle(h_proc);
            TerminateProcess(h_proc, 0)
                .map_err(|e| Error::Invalid(format!("TerminateProcess({pid}) failed: {e}")))?;
        }
        Ok(())
    }
}

#[cfg(not(windows))]
mod win {
    use super::*;
    pub fn process_alive(_pid: u32) -> bool {
        false
    }
    pub fn signal_trigger(_pid: u32) -> Result<()> {
        Err(Error::Invalid(
            "Live Windows capture requires Windows".into(),
        ))
    }
    pub fn list_processes() -> Result<Vec<ProcessInfo>> {
        Ok(Vec::new())
    }
    pub fn launch_and_arm(_req: &SessionLaunchRequest) -> Result<StartedSession> {
        Err(Error::Invalid(
            "Live Windows capture requires Windows".into(),
        ))
    }
    pub fn attach_process(_req: &SessionAttachRequest) -> Result<StartedSession> {
        Err(Error::Invalid(
            "Live Windows capture requires Windows".into(),
        ))
    }
    pub fn terminate_process(_pid: u32) -> Result<()> {
        Err(Error::Invalid(
            "Live Windows capture requires Windows".into(),
        ))
    }
}

pub use win::{attach_process, launch_and_arm, list_processes};

pub fn trigger_capture(pid: u32) -> Result<u64> {
    let mut ctrl = read_control(pid).ok_or_else(|| {
        Error::Invalid(format!("No active capture session control for PID {pid}"))
    })?;
    ctrl.trigger_seq = ctrl.trigger_seq.saturating_add(1);
    let stamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let stem = Path::new(&ctrl.host_executable)
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("capture");
    ctrl.output_path = PathBuf::from(&ctrl.output_dir)
        .join(format!("{stem}_{pid}_seq{}_{stamp}.rlc", ctrl.trigger_seq))
        .to_string_lossy()
        .into_owned();
    write_control_atomic(&ctrl)?;
    win::signal_trigger(pid)?;
    Ok(ctrl.trigger_seq)
}

pub fn stop_session(pid: u32, kill_launched: bool) -> Result<()> {
    if let Some(mut ctrl) = read_control(pid) {
        ctrl.stop_requested = true;
        let _ = write_control_atomic(&ctrl);
        let _ = win::signal_trigger(pid);
        if kill_launched && !ctrl.is_attach && win::process_alive(pid) {
            win::terminate_process(pid)?;
        }
    }
    Ok(())
}

pub fn poll_status(pid: u32) -> CaptureSessionStatus {
    let alive = win::process_alive(pid);
    let mut st = read_status_raw(pid).unwrap_or_default();
    st.pid = pid;
    st.alive = alive;
    if !alive && st.state != "exited" && st.state != "error" {
        st.state = "exited".into();
    }
    st
}
