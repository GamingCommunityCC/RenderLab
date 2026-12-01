#![cfg(windows)]

mod d3d12_backend;
mod detour;
mod recorder;
mod vulkan_backend;

pub use vulkan_backend::{
    vkGetDeviceProcAddr, vkGetInstanceProcAddr, vkNegotiateLoaderLayerInterfaceVersion,
};

use renderlab_core::live_capture::read_control;
use std::sync::atomic::{AtomicUsize, Ordering};
use windows::Win32::Foundation::{BOOL, HMODULE};
use windows::Win32::System::LibraryLoader::{GetModuleHandleW, GetProcAddress};
use windows::core::{PCSTR, PCWSTR, s, w};

static ORIG_LOAD_LIBRARY_W: AtomicUsize = AtomicUsize::new(0);
static ORIG_LOAD_LIBRARY_EX_W: AtomicUsize = AtomicUsize::new(0);

unsafe extern "system" fn hooked_load_library_w(name: PCWSTR) -> HMODULE {
    let orig: unsafe extern "system" fn(PCWSTR) -> HMODULE =
        unsafe { std::mem::transmute(ORIG_LOAD_LIBRARY_W.load(Ordering::Relaxed)) };
    let h = unsafe { orig(name) };
    if !h.is_invalid() && !name.is_null() {
        unsafe { d3d12_backend::try_install_d3d12_export_hooks() };
    }
    h
}

unsafe extern "system" fn hooked_load_library_ex_w(
    name: PCWSTR,
    file: windows::Win32::Foundation::HANDLE,
    flags: u32,
) -> HMODULE {
    let orig: unsafe extern "system" fn(
        PCWSTR,
        windows::Win32::Foundation::HANDLE,
        u32,
    ) -> HMODULE = unsafe { std::mem::transmute(ORIG_LOAD_LIBRARY_EX_W.load(Ordering::Relaxed)) };
    let h = unsafe { orig(name, file, flags) };
    if !h.is_invalid() && !name.is_null() {
        unsafe { d3d12_backend::try_install_d3d12_export_hooks() };
    }
    h
}

unsafe fn install_hooks_on_startup() {
    let ctrl = read_control(std::process::id());
    let is_attach = ctrl.as_ref().is_some_and(|c| c.is_attach);
    let backend_mode = ctrl
        .as_ref()
        .map(|c| c.backend_mode.as_str())
        .unwrap_or("auto");
    recorder::publish_status("initializing");
    if backend_mode != "vulkan" {
        unsafe {
            if let Ok(kbase) = GetModuleHandleW(w!("kernelbase.dll"))
                && !kbase.is_invalid()
            {
                if let Some(p) = GetProcAddress(kbase, s!("LoadLibraryW"))
                    && let Ok(t) = detour::hook_function(
                        p as usize,
                        hooked_load_library_w as *const () as usize,
                    )
                {
                    ORIG_LOAD_LIBRARY_W.store(t, Ordering::SeqCst);
                }
                if let Some(p) = GetProcAddress(kbase, s!("LoadLibraryExW"))
                    && let Ok(t) = detour::hook_function(
                        p as usize,
                        hooked_load_library_ex_w as *const () as usize,
                    )
                {
                    ORIG_LOAD_LIBRARY_EX_W.store(t, Ordering::SeqCst);
                }
            }
            d3d12_backend::try_install_d3d12_export_hooks();
        }
        if is_attach {
            std::thread::spawn(|| unsafe {
                d3d12_backend::install_d3d12_attach_vtables();
            });
        }
    }
    let _: Option<PCSTR> = None;
}

/// # Safety
/// Windows DLL entrypoint invoked by the OS loader under process attach/detach.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn DllMain(
    _hinst: HMODULE,
    reason: u32,
    _reserved: *mut core::ffi::c_void,
) -> BOOL {
    const DLL_PROCESS_ATTACH: u32 = 1;
    if reason == DLL_PROCESS_ATTACH {
        unsafe { install_hooks_on_startup() };
    }
    BOOL(1)
}
