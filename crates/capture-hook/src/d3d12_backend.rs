use crate::detour::{hook_function, patch_vtable_slot};
use crate::recorder;
use once_cell::sync::Lazy;
use renderlab_core::capture::{Access, AccessMode, CommandKind, QueueKind};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::ffi::c_void;
use std::mem::offset_of;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use windows::Win32::Foundation::{HMODULE, HWND, LPARAM, LRESULT, WPARAM};
use windows::Win32::Graphics::Direct3D::D3D_FEATURE_LEVEL_11_0;
use windows::Win32::Graphics::Direct3D12::*;
use windows::Win32::Graphics::Dxgi::Common::{DXGI_FORMAT_R8G8B8A8_UNORM, DXGI_SAMPLE_DESC};
use windows::Win32::Graphics::Dxgi::*;
use windows::Win32::System::LibraryLoader::{GetModuleHandleW, GetProcAddress, LoadLibraryW};
use windows::Win32::UI::WindowsAndMessaging::{
    CreateWindowExW, DefWindowProcW, DestroyWindow, RegisterClassW, WNDCLASSW, WS_OVERLAPPED,
};
use windows::core::{GUID, HRESULT, IUnknown, Interface, s, w};

const PTR_SIZE: usize = size_of::<usize>();

macro_rules! slot_of {
    ($vtbl:ty, $field:ident) => {
        offset_of!($vtbl, $field) / PTR_SIZE
    };
}

struct OrigSlot {
    first_vtbl: AtomicUsize,
    first_orig: AtomicUsize,
    by_vtbl: Lazy<Mutex<HashMap<usize, usize>>>,
}

impl OrigSlot {
    const fn new() -> Self {
        Self {
            first_vtbl: AtomicUsize::new(0),
            first_orig: AtomicUsize::new(0),
            by_vtbl: Lazy::new(|| Mutex::new(HashMap::new())),
        }
    }

    unsafe fn patch(&self, obj: *mut c_void, slot: usize, detour: usize) {
        if obj.is_null() {
            return;
        }
        unsafe {
            let vtbl = *(obj as *const *mut usize);
            if vtbl.is_null() {
                return;
            }
            if let Some(orig) = patch_vtable_slot(obj, slot, detour)
                && orig != 0
                && orig != detour
            {
                let v = vtbl as usize;
                let _ = self
                    .first_vtbl
                    .compare_exchange(0, v, Ordering::SeqCst, Ordering::SeqCst);
                let _ =
                    self.first_orig
                        .compare_exchange(0, orig, Ordering::SeqCst, Ordering::SeqCst);
                self.by_vtbl.lock().unwrap().insert(v, orig);
            }
        }
    }

    #[inline(always)]
    unsafe fn get(&self, obj: *mut c_void) -> usize {
        if !obj.is_null() {
            unsafe {
                let v = *(obj as *const usize);
                if v == self.first_vtbl.load(Ordering::Relaxed) {
                    let o = self.first_orig.load(Ordering::Relaxed);
                    if o != 0 {
                        return o;
                    }
                }
                if let Some(&o) = self.by_vtbl.lock().unwrap().get(&v) {
                    return o;
                }
            }
        }
        self.first_orig.load(Ordering::Relaxed)
    }
}

static ORIG_D3D12_CREATE_DEVICE: AtomicUsize = AtomicUsize::new(0);
static ORIG_CREATE_DXGI_FACTORY: AtomicUsize = AtomicUsize::new(0);
static ORIG_CREATE_DXGI_FACTORY1: AtomicUsize = AtomicUsize::new(0);
static ORIG_CREATE_DXGI_FACTORY2: AtomicUsize = AtomicUsize::new(0);

static HOOKS_D3D12_EXPORTS_INSTALLED: AtomicBool = AtomicBool::new(false);
static HOOKS_DXGI_EXPORTS_INSTALLED: AtomicBool = AtomicBool::new(false);
static ATTACH_VTABLES_DONE: AtomicBool = AtomicBool::new(false);

thread_local! {
    static INTERNAL_GUARD: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

struct ReentryGuard(bool);
impl ReentryGuard {
    fn enter() -> Option<Self> {
        let already = INTERNAL_GUARD.with(|g| g.replace(true));
        if already { None } else { Some(Self(true)) }
    }
}
impl Drop for ReentryGuard {
    fn drop(&mut self) {
        if self.0 {
            INTERNAL_GUARD.with(|g| g.set(false));
        }
    }
}

static SWAPCHAIN_TO_QUEUE: Lazy<Mutex<HashMap<usize, usize>>> =
    Lazy::new(|| Mutex::new(HashMap::new()));
static LAST_GRAPHICS_QUEUE: AtomicUsize = AtomicUsize::new(0);

// COM Vtable Slot caches
static V_CREATE_QUEUE: OrigSlot = OrigSlot::new();
static V_CREATE_CMD_LIST: OrigSlot = OrigSlot::new();
static V_CREATE_CMD_LIST1: OrigSlot = OrigSlot::new();
static V_CREATE_GFX_PSO: OrigSlot = OrigSlot::new();
static V_CREATE_COMP_PSO: OrigSlot = OrigSlot::new();
static V_CREATE_PSO_STREAM: OrigSlot = OrigSlot::new();
static V_CREATE_COMMITTED_RES: OrigSlot = OrigSlot::new();
static V_CREATE_PLACED_RES: OrigSlot = OrigSlot::new();
static V_CREATE_FENCE: OrigSlot = OrigSlot::new();

static V_QUEUE_EXEC: OrigSlot = OrigSlot::new();
static V_QUEUE_SIGNAL: OrigSlot = OrigSlot::new();
static V_QUEUE_WAIT: OrigSlot = OrigSlot::new();

static V_CL_CLOSE: OrigSlot = OrigSlot::new();
static V_CL_RESET: OrigSlot = OrigSlot::new();
static V_CL_DRAW: OrigSlot = OrigSlot::new();
static V_CL_DRAW_IDX: OrigSlot = OrigSlot::new();
static V_CL_DISPATCH: OrigSlot = OrigSlot::new();
static V_CL_COPY_BUF: OrigSlot = OrigSlot::new();
static V_CL_COPY_TEX: OrigSlot = OrigSlot::new();
static V_CL_COPY_RES: OrigSlot = OrigSlot::new();
static V_CL_SET_PSO: OrigSlot = OrigSlot::new();
static V_CL_BARRIER: OrigSlot = OrigSlot::new();
static V_CL_EXEC_INDIRECT: OrigSlot = OrigSlot::new();
static V_CL_DISPATCH_RAYS: OrigSlot = OrigSlot::new();
static V_CL_BUILD_AS: OrigSlot = OrigSlot::new();
static V_CL_BARRIER7: OrigSlot = OrigSlot::new();

static V_FACTORY_CREATE_SC: OrigSlot = OrigSlot::new();
static V_FACTORY_CREATE_SC_HWND: OrigSlot = OrigSlot::new();
static V_SC_PRESENT: OrigSlot = OrigSlot::new();
static V_SC_PRESENT1: OrigSlot = OrigSlot::new();

fn wide_slice_to_string(slice: &[u16]) -> String {
    let end = slice.iter().position(|&c| c == 0).unwrap_or(slice.len());
    String::from_utf16_lossy(&slice[..end]).trim().to_owned()
}

fn hash_bytecode(bc: &D3D12_SHADER_BYTECODE) -> Option<String> {
    if bc.pShaderBytecode.is_null()
        || bc.BytecodeLength == 0
        || bc.BytecodeLength > 64 * 1024 * 1024
    {
        return None;
    }
    let slice =
        unsafe { std::slice::from_raw_parts(bc.pShaderBytecode.cast::<u8>(), bc.BytecodeLength) };
    Some(format!("{:x}", Sha256::digest(slice)))
}

unsafe fn patch_device(dev: *mut c_void) {
    if dev.is_null() {
        return;
    }
    unsafe {
        V_CREATE_QUEUE.patch(
            dev,
            slot_of!(ID3D12Device_Vtbl, CreateCommandQueue),
            hooked_create_command_queue as *const () as usize,
        );
        V_CREATE_CMD_LIST.patch(
            dev,
            slot_of!(ID3D12Device_Vtbl, CreateCommandList),
            hooked_create_command_list as *const () as usize,
        );
        V_CREATE_GFX_PSO.patch(
            dev,
            slot_of!(ID3D12Device_Vtbl, CreateGraphicsPipelineState),
            hooked_create_gfx_pso as *const () as usize,
        );
        V_CREATE_COMP_PSO.patch(
            dev,
            slot_of!(ID3D12Device_Vtbl, CreateComputePipelineState),
            hooked_create_comp_pso as *const () as usize,
        );
        V_CREATE_COMMITTED_RES.patch(
            dev,
            slot_of!(ID3D12Device_Vtbl, CreateCommittedResource),
            hooked_create_committed_resource as *const () as usize,
        );
        V_CREATE_PLACED_RES.patch(
            dev,
            slot_of!(ID3D12Device_Vtbl, CreatePlacedResource),
            hooked_create_placed_resource as *const () as usize,
        );
        V_CREATE_FENCE.patch(
            dev,
            slot_of!(ID3D12Device_Vtbl, CreateFence),
            hooked_create_fence as *const () as usize,
        );

        let dev_unk = IUnknown::from_raw_borrowed(&dev).unwrap();
        if dev_unk.cast::<ID3D12Device2>().is_ok() {
            V_CREATE_PSO_STREAM.patch(
                dev,
                slot_of!(ID3D12Device2_Vtbl, CreatePipelineState),
                hooked_create_pso_stream as *const () as usize,
            );
        }
        if dev_unk.cast::<ID3D12Device4>().is_ok() {
            V_CREATE_CMD_LIST1.patch(
                dev,
                slot_of!(ID3D12Device4_Vtbl, CreateCommandList1),
                hooked_create_command_list1 as *const () as usize,
            );
        }
    }
}

unsafe fn patch_queue(q: *mut c_void) {
    if q.is_null() {
        return;
    }
    unsafe {
        V_QUEUE_EXEC.patch(
            q,
            slot_of!(ID3D12CommandQueue_Vtbl, ExecuteCommandLists),
            hooked_execute_command_lists as *const () as usize,
        );
        V_QUEUE_SIGNAL.patch(
            q,
            slot_of!(ID3D12CommandQueue_Vtbl, Signal),
            hooked_queue_signal as *const () as usize,
        );
        V_QUEUE_WAIT.patch(
            q,
            slot_of!(ID3D12CommandQueue_Vtbl, Wait),
            hooked_queue_wait as *const () as usize,
        );
    }
}

unsafe fn patch_command_list(cl: *mut c_void) {
    if cl.is_null() {
        return;
    }
    unsafe {
        V_CL_CLOSE.patch(
            cl,
            slot_of!(ID3D12GraphicsCommandList_Vtbl, Close),
            hooked_cl_close as *const () as usize,
        );
        V_CL_RESET.patch(
            cl,
            slot_of!(ID3D12GraphicsCommandList_Vtbl, Reset),
            hooked_cl_reset as *const () as usize,
        );
        V_CL_DRAW.patch(
            cl,
            slot_of!(ID3D12GraphicsCommandList_Vtbl, DrawInstanced),
            hooked_cl_draw_instanced as *const () as usize,
        );
        V_CL_DRAW_IDX.patch(
            cl,
            slot_of!(ID3D12GraphicsCommandList_Vtbl, DrawIndexedInstanced),
            hooked_cl_draw_indexed as *const () as usize,
        );
        V_CL_DISPATCH.patch(
            cl,
            slot_of!(ID3D12GraphicsCommandList_Vtbl, Dispatch),
            hooked_cl_dispatch as *const () as usize,
        );
        V_CL_COPY_BUF.patch(
            cl,
            slot_of!(ID3D12GraphicsCommandList_Vtbl, CopyBufferRegion),
            hooked_cl_copy_buffer_region as *const () as usize,
        );
        V_CL_COPY_TEX.patch(
            cl,
            slot_of!(ID3D12GraphicsCommandList_Vtbl, CopyTextureRegion),
            hooked_cl_copy_texture_region as *const () as usize,
        );
        V_CL_COPY_RES.patch(
            cl,
            slot_of!(ID3D12GraphicsCommandList_Vtbl, CopyResource),
            hooked_cl_copy_resource as *const () as usize,
        );
        V_CL_SET_PSO.patch(
            cl,
            slot_of!(ID3D12GraphicsCommandList_Vtbl, SetPipelineState),
            hooked_cl_set_pso as *const () as usize,
        );
        V_CL_BARRIER.patch(
            cl,
            slot_of!(ID3D12GraphicsCommandList_Vtbl, ResourceBarrier),
            hooked_cl_resource_barrier as *const () as usize,
        );
        V_CL_EXEC_INDIRECT.patch(
            cl,
            slot_of!(ID3D12GraphicsCommandList_Vtbl, ExecuteIndirect),
            hooked_cl_execute_indirect as *const () as usize,
        );

        if let Some(cl_unk) = IUnknown::from_raw_borrowed(&cl) {
            if cl_unk.cast::<ID3D12GraphicsCommandList4>().is_ok() {
                V_CL_DISPATCH_RAYS.patch(
                    cl,
                    slot_of!(ID3D12GraphicsCommandList4_Vtbl, DispatchRays),
                    hooked_cl_dispatch_rays as *const () as usize,
                );
                V_CL_BUILD_AS.patch(
                    cl,
                    slot_of!(
                        ID3D12GraphicsCommandList4_Vtbl,
                        BuildRaytracingAccelerationStructure
                    ),
                    hooked_cl_build_as as *const () as usize,
                );
            }
            if cl_unk.cast::<ID3D12GraphicsCommandList7>().is_ok() {
                V_CL_BARRIER7.patch(
                    cl,
                    slot_of!(ID3D12GraphicsCommandList7_Vtbl, Barrier),
                    hooked_cl_barrier7 as *const () as usize,
                );
            }
        }
    }
}

unsafe fn patch_dxgi_factory(fac: *mut c_void) {
    if fac.is_null() {
        return;
    }
    unsafe {
        V_FACTORY_CREATE_SC.patch(
            fac,
            slot_of!(IDXGIFactory_Vtbl, CreateSwapChain),
            hooked_create_swap_chain as *const () as usize,
        );
        if let Some(unk) = IUnknown::from_raw_borrowed(&fac)
            && unk.cast::<IDXGIFactory2>().is_ok()
        {
            V_FACTORY_CREATE_SC_HWND.patch(
                fac,
                slot_of!(IDXGIFactory2_Vtbl, CreateSwapChainForHwnd),
                hooked_create_swap_chain_for_hwnd as *const () as usize,
            );
        }
    }
}

unsafe fn patch_swapchain(sc: *mut c_void) {
    if sc.is_null() {
        return;
    }
    unsafe {
        V_SC_PRESENT.patch(
            sc,
            slot_of!(IDXGISwapChain_Vtbl, Present),
            hooked_sc_present as *const () as usize,
        );
        if let Some(unk) = IUnknown::from_raw_borrowed(&sc)
            && unk.cast::<IDXGISwapChain1>().is_ok()
        {
            V_SC_PRESENT1.patch(
                sc,
                slot_of!(IDXGISwapChain1_Vtbl, Present1),
                hooked_sc_present1 as *const () as usize,
            );
        }
    }
}

unsafe extern "system" fn hooked_d3d12_create_device(
    p_adapter: *mut c_void,
    min_fl: i32,
    riid: *const GUID,
    pp_device: *mut *mut c_void,
) -> HRESULT {
    let orig: unsafe extern "system" fn(
        *mut c_void,
        i32,
        *const GUID,
        *mut *mut c_void,
    ) -> HRESULT = unsafe { std::mem::transmute(ORIG_D3D12_CREATE_DEVICE.load(Ordering::Relaxed)) };
    let _g = ReentryGuard::enter();
    let hr = unsafe { orig(p_adapter, min_fl, riid, pp_device) };
    if _g.is_some() && hr.is_ok() && !pp_device.is_null() {
        let dev = unsafe { *pp_device };
        let adapter_name = if !p_adapter.is_null() {
            unsafe {
                IUnknown::from_raw_borrowed(&p_adapter)
                    .and_then(|u| u.cast::<IDXGIAdapter>().ok())
                    .and_then(|a| a.GetDesc().ok())
                    .map(|d| wide_slice_to_string(&d.Description))
            }
        } else {
            None
        };
        recorder::set_backend_and_adapter("D3D12", "D3D12", adapter_name);
        unsafe { patch_device(dev) };
    }
    hr
}

unsafe extern "system" fn hooked_create_dxgi_factory(
    riid: *const GUID,
    pp_factory: *mut *mut c_void,
) -> HRESULT {
    let orig: unsafe extern "system" fn(*const GUID, *mut *mut c_void) -> HRESULT =
        unsafe { std::mem::transmute(ORIG_CREATE_DXGI_FACTORY.load(Ordering::Relaxed)) };
    let hr = unsafe { orig(riid, pp_factory) };
    if hr.is_ok() && !pp_factory.is_null() {
        recorder::note_detected_api("DXGI");
        unsafe { patch_dxgi_factory(*pp_factory) };
    }
    hr
}

unsafe extern "system" fn hooked_create_dxgi_factory1(
    riid: *const GUID,
    pp_factory: *mut *mut c_void,
) -> HRESULT {
    let orig: unsafe extern "system" fn(*const GUID, *mut *mut c_void) -> HRESULT =
        unsafe { std::mem::transmute(ORIG_CREATE_DXGI_FACTORY1.load(Ordering::Relaxed)) };
    let hr = unsafe { orig(riid, pp_factory) };
    if hr.is_ok() && !pp_factory.is_null() {
        recorder::note_detected_api("DXGI");
        unsafe { patch_dxgi_factory(*pp_factory) };
    }
    hr
}

unsafe extern "system" fn hooked_create_dxgi_factory2(
    flags: u32,
    riid: *const GUID,
    pp_factory: *mut *mut c_void,
) -> HRESULT {
    let orig: unsafe extern "system" fn(u32, *const GUID, *mut *mut c_void) -> HRESULT =
        unsafe { std::mem::transmute(ORIG_CREATE_DXGI_FACTORY2.load(Ordering::Relaxed)) };
    let hr = unsafe { orig(flags, riid, pp_factory) };
    if hr.is_ok() && !pp_factory.is_null() {
        recorder::note_detected_api("DXGI");
        unsafe { patch_dxgi_factory(*pp_factory) };
    }
    hr
}

unsafe extern "system" fn hooked_create_command_queue(
    this: *mut c_void,
    desc: *const D3D12_COMMAND_QUEUE_DESC,
    riid: *const GUID,
    pp_q: *mut *mut c_void,
) -> HRESULT {
    let orig: unsafe extern "system" fn(
        *mut c_void,
        *const D3D12_COMMAND_QUEUE_DESC,
        *const GUID,
        *mut *mut c_void,
    ) -> HRESULT = unsafe { std::mem::transmute(V_CREATE_QUEUE.get(this)) };
    let hr = unsafe { orig(this, desc, riid, pp_q) };
    if hr.is_ok() && !pp_q.is_null() && !unsafe { *pp_q }.is_null() {
        let q = unsafe { *pp_q };
        let (kind, lbl) = if !desc.is_null() {
            match unsafe { (*desc).Type } {
                D3D12_COMMAND_LIST_TYPE_COMPUTE => (
                    QueueKind::Compute,
                    format!("Compute Queue ({:#x})", q as usize),
                ),
                D3D12_COMMAND_LIST_TYPE_COPY => {
                    (QueueKind::Copy, format!("Copy Queue ({:#x})", q as usize))
                }
                D3D12_COMMAND_LIST_TYPE_DIRECT => (
                    QueueKind::Graphics,
                    format!("Direct Queue ({:#x})", q as usize),
                ),
                _ => (QueueKind::Other, format!("Queue ({:#x})", q as usize)),
            }
        } else {
            (QueueKind::Graphics, format!("Queue ({:#x})", q as usize))
        };
        if kind == QueueKind::Graphics {
            LAST_GRAPHICS_QUEUE.store(q as usize, Ordering::Relaxed);
        }
        recorder::register_queue(q as usize, kind, lbl);
        unsafe { patch_queue(q) };
    }
    hr
}

unsafe extern "system" fn hooked_create_command_list(
    this: *mut c_void,
    node_mask: u32,
    cl_type: D3D12_COMMAND_LIST_TYPE,
    p_alloc: *mut c_void,
    p_pso: *mut c_void,
    riid: *const GUID,
    pp_cl: *mut *mut c_void,
) -> HRESULT {
    let orig: unsafe extern "system" fn(
        *mut c_void,
        u32,
        D3D12_COMMAND_LIST_TYPE,
        *mut c_void,
        *mut c_void,
        *const GUID,
        *mut *mut c_void,
    ) -> HRESULT = unsafe { std::mem::transmute(V_CREATE_CMD_LIST.get(this)) };
    let hr = unsafe { orig(this, node_mask, cl_type, p_alloc, p_pso, riid, pp_cl) };
    if hr.is_ok() && !pp_cl.is_null() && !unsafe { *pp_cl }.is_null() {
        let cl = unsafe { *pp_cl };
        unsafe { patch_command_list(cl) };
        recorder::cmd_list_reset(cl as usize, p_pso as usize);
    }
    hr
}

unsafe extern "system" fn hooked_create_command_list1(
    this: *mut c_void,
    node_mask: u32,
    cl_type: D3D12_COMMAND_LIST_TYPE,
    flags: D3D12_COMMAND_LIST_FLAGS,
    riid: *const GUID,
    pp_cl: *mut *mut c_void,
) -> HRESULT {
    let orig: unsafe extern "system" fn(
        *mut c_void,
        u32,
        D3D12_COMMAND_LIST_TYPE,
        D3D12_COMMAND_LIST_FLAGS,
        *const GUID,
        *mut *mut c_void,
    ) -> HRESULT = unsafe { std::mem::transmute(V_CREATE_CMD_LIST1.get(this)) };
    let hr = unsafe { orig(this, node_mask, cl_type, flags, riid, pp_cl) };
    if hr.is_ok() && !pp_cl.is_null() && !unsafe { *pp_cl }.is_null() {
        let cl = unsafe { *pp_cl };
        unsafe { patch_command_list(cl) };
        recorder::cmd_list_reset(cl as usize, 0);
    }
    hr
}

unsafe extern "system" fn hooked_create_gfx_pso(
    this: *mut c_void,
    desc: *const D3D12_GRAPHICS_PIPELINE_STATE_DESC,
    riid: *const GUID,
    pp_pso: *mut *mut c_void,
) -> HRESULT {
    let orig: unsafe extern "system" fn(
        *mut c_void,
        *const D3D12_GRAPHICS_PIPELINE_STATE_DESC,
        *const GUID,
        *mut *mut c_void,
    ) -> HRESULT = unsafe { std::mem::transmute(V_CREATE_GFX_PSO.get(this)) };
    let hr = unsafe { orig(this, desc, riid, pp_pso) };
    if hr.is_ok() && !pp_pso.is_null() && !unsafe { *pp_pso }.is_null() {
        let pso = unsafe { *pp_pso } as usize;
        let mut hashes = Vec::new();
        if !desc.is_null() {
            let d = unsafe { &*desc };
            for bc in [&d.VS, &d.PS, &d.DS, &d.HS, &d.GS] {
                if let Some(h) = hash_bytecode(bc) {
                    hashes.push(h);
                }
            }
        }
        recorder::register_pipeline(pso, format!("Graphics PSO ({pso:#x})"), hashes);
    }
    hr
}

unsafe extern "system" fn hooked_create_comp_pso(
    this: *mut c_void,
    desc: *const D3D12_COMPUTE_PIPELINE_STATE_DESC,
    riid: *const GUID,
    pp_pso: *mut *mut c_void,
) -> HRESULT {
    let orig: unsafe extern "system" fn(
        *mut c_void,
        *const D3D12_COMPUTE_PIPELINE_STATE_DESC,
        *const GUID,
        *mut *mut c_void,
    ) -> HRESULT = unsafe { std::mem::transmute(V_CREATE_COMP_PSO.get(this)) };
    let hr = unsafe { orig(this, desc, riid, pp_pso) };
    if hr.is_ok() && !pp_pso.is_null() && !unsafe { *pp_pso }.is_null() {
        let pso = unsafe { *pp_pso } as usize;
        let mut hashes = Vec::new();
        if !desc.is_null()
            && let Some(h) = unsafe { hash_bytecode(&(*desc).CS) }
        {
            hashes.push(h);
        }
        recorder::register_pipeline(pso, format!("Compute PSO ({pso:#x})"), hashes);
    }
    hr
}

unsafe extern "system" fn hooked_create_pso_stream(
    this: *mut c_void,
    desc: *const D3D12_PIPELINE_STATE_STREAM_DESC,
    riid: *const GUID,
    pp_pso: *mut *mut c_void,
) -> HRESULT {
    let orig: unsafe extern "system" fn(
        *mut c_void,
        *const D3D12_PIPELINE_STATE_STREAM_DESC,
        *const GUID,
        *mut *mut c_void,
    ) -> HRESULT = unsafe { std::mem::transmute(V_CREATE_PSO_STREAM.get(this)) };
    let hr = unsafe { orig(this, desc, riid, pp_pso) };
    if hr.is_ok() && !pp_pso.is_null() && !unsafe { *pp_pso }.is_null() {
        let pso = unsafe { *pp_pso } as usize;
        recorder::register_pipeline(pso, format!("Stream PSO ({pso:#x})"), Vec::new());
    }
    hr
}

fn describe_res_desc(desc: &D3D12_RESOURCE_DESC) -> (String, Option<u64>) {
    let (kind, approx) = match desc.Dimension {
        D3D12_RESOURCE_DIMENSION_BUFFER => ("buffer", Some(desc.Width)),
        D3D12_RESOURCE_DIMENSION_TEXTURE1D => ("texture1d", Some(desc.Width * 4)),
        D3D12_RESOURCE_DIMENSION_TEXTURE2D => (
            "texture2d",
            Some(
                desc.Width
                    .saturating_mul(u64::from(desc.Height))
                    .saturating_mul(4),
            ),
        ),
        D3D12_RESOURCE_DIMENSION_TEXTURE3D => ("texture3d", None),
        _ => ("resource", None),
    };
    (kind.to_owned(), approx)
}

unsafe extern "system" fn hooked_create_committed_resource(
    this: *mut c_void,
    heap_props: *const D3D12_HEAP_PROPERTIES,
    heap_flags: D3D12_HEAP_FLAGS,
    desc: *const D3D12_RESOURCE_DESC,
    state: D3D12_RESOURCE_STATES,
    clear_val: *const D3D12_CLEAR_VALUE,
    riid: *const GUID,
    pp_res: *mut *mut c_void,
) -> HRESULT {
    let orig: unsafe extern "system" fn(
        *mut c_void,
        *const D3D12_HEAP_PROPERTIES,
        D3D12_HEAP_FLAGS,
        *const D3D12_RESOURCE_DESC,
        D3D12_RESOURCE_STATES,
        *const D3D12_CLEAR_VALUE,
        *const GUID,
        *mut *mut c_void,
    ) -> HRESULT = unsafe { std::mem::transmute(V_CREATE_COMMITTED_RES.get(this)) };
    let hr = unsafe {
        orig(
            this, heap_props, heap_flags, desc, state, clear_val, riid, pp_res,
        )
    };
    if hr.is_ok() && !pp_res.is_null() && !unsafe { *pp_res }.is_null() {
        let res = unsafe { *pp_res } as usize;
        let (kind, bytes) = if !desc.is_null() {
            describe_res_desc(unsafe { &*desc })
        } else {
            ("resource".into(), None)
        };
        recorder::register_resource(res, format!("Committed {kind} ({res:#x})"), kind, bytes);
    }
    hr
}

unsafe extern "system" fn hooked_create_placed_resource(
    this: *mut c_void,
    heap: *mut c_void,
    offset: u64,
    desc: *const D3D12_RESOURCE_DESC,
    state: D3D12_RESOURCE_STATES,
    clear_val: *const D3D12_CLEAR_VALUE,
    riid: *const GUID,
    pp_res: *mut *mut c_void,
) -> HRESULT {
    let orig: unsafe extern "system" fn(
        *mut c_void,
        *mut c_void,
        u64,
        *const D3D12_RESOURCE_DESC,
        D3D12_RESOURCE_STATES,
        *const D3D12_CLEAR_VALUE,
        *const GUID,
        *mut *mut c_void,
    ) -> HRESULT = unsafe { std::mem::transmute(V_CREATE_PLACED_RES.get(this)) };
    let hr = unsafe { orig(this, heap, offset, desc, state, clear_val, riid, pp_res) };
    if hr.is_ok() && !pp_res.is_null() && !unsafe { *pp_res }.is_null() {
        let res = unsafe { *pp_res } as usize;
        let (kind, bytes) = if !desc.is_null() {
            describe_res_desc(unsafe { &*desc })
        } else {
            ("resource".into(), None)
        };
        recorder::register_resource(res, format!("Placed {kind} ({res:#x})"), kind, bytes);
    }
    hr
}

unsafe extern "system" fn hooked_create_fence(
    this: *mut c_void,
    init_val: u64,
    flags: D3D12_FENCE_FLAGS,
    riid: *const GUID,
    pp_fence: *mut *mut c_void,
) -> HRESULT {
    let orig: unsafe extern "system" fn(
        *mut c_void,
        u64,
        D3D12_FENCE_FLAGS,
        *const GUID,
        *mut *mut c_void,
    ) -> HRESULT = unsafe { std::mem::transmute(V_CREATE_FENCE.get(this)) };
    unsafe { orig(this, init_val, flags, riid, pp_fence) }
}

unsafe extern "system" fn hooked_execute_command_lists(
    this: *mut c_void,
    num: u32,
    pp_lists: *const *mut c_void,
) {
    let orig: unsafe extern "system" fn(*mut c_void, u32, *const *mut c_void) =
        unsafe { std::mem::transmute(V_QUEUE_EXEC.get(this)) };
    if recorder::is_capturing() && num > 0 && !pp_lists.is_null() {
        let slice = unsafe { std::slice::from_raw_parts(pp_lists, (num as usize).min(4096)) };
        let ptrs: Vec<usize> = slice.iter().map(|&p| p as usize).collect();
        recorder::record_queue_submit(this as usize, QueueKind::Graphics, &ptrs);
    }
    unsafe { orig(this, num, pp_lists) };
}

unsafe extern "system" fn hooked_queue_signal(
    this: *mut c_void,
    fence: *mut c_void,
    value: u64,
) -> HRESULT {
    let orig: unsafe extern "system" fn(*mut c_void, *mut c_void, u64) -> HRESULT =
        unsafe { std::mem::transmute(V_QUEUE_SIGNAL.get(this)) };
    let hr = unsafe { orig(this, fence, value) };
    if hr.is_ok() && recorder::is_capturing() && !fence.is_null() {
        recorder::record_fence_signal(this as usize, fence as usize, value);
    }
    hr
}

unsafe extern "system" fn hooked_queue_wait(
    this: *mut c_void,
    fence: *mut c_void,
    value: u64,
) -> HRESULT {
    let orig: unsafe extern "system" fn(*mut c_void, *mut c_void, u64) -> HRESULT =
        unsafe { std::mem::transmute(V_QUEUE_WAIT.get(this)) };
    let hr = unsafe { orig(this, fence, value) };
    if hr.is_ok() && recorder::is_capturing() && !fence.is_null() {
        recorder::record_fence_wait(this as usize, fence as usize, value);
    }
    hr
}

unsafe extern "system" fn hooked_cl_close(this: *mut c_void) -> HRESULT {
    let orig: unsafe extern "system" fn(*mut c_void) -> HRESULT =
        unsafe { std::mem::transmute(V_CL_CLOSE.get(this)) };
    unsafe { orig(this) }
}

unsafe extern "system" fn hooked_cl_reset(
    this: *mut c_void,
    p_alloc: *mut c_void,
    p_pso: *mut c_void,
) -> HRESULT {
    let orig: unsafe extern "system" fn(*mut c_void, *mut c_void, *mut c_void) -> HRESULT =
        unsafe { std::mem::transmute(V_CL_RESET.get(this)) };
    let hr = unsafe { orig(this, p_alloc, p_pso) };
    if hr.is_ok() {
        recorder::cmd_list_reset(this as usize, p_pso as usize);
    }
    hr
}

unsafe extern "system" fn hooked_cl_set_pso(this: *mut c_void, pso: *mut c_void) {
    let orig: unsafe extern "system" fn(*mut c_void, *mut c_void) =
        unsafe { std::mem::transmute(V_CL_SET_PSO.get(this)) };
    recorder::cmd_list_set_pipeline(this as usize, pso as usize);
    unsafe { orig(this, pso) };
}

unsafe extern "system" fn hooked_cl_draw_instanced(
    this: *mut c_void,
    vtx: u32,
    inst: u32,
    start_v: u32,
    start_i: u32,
) {
    let orig: unsafe extern "system" fn(*mut c_void, u32, u32, u32, u32) =
        unsafe { std::mem::transmute(V_CL_DRAW.get(this)) };
    if recorder::is_recording() {
        recorder::cmd_list_push(
            this as usize,
            CommandKind::Draw,
            format!("DrawInstanced(v={vtx}, i={inst})"),
            Vec::new(),
            None,
        );
    }
    unsafe { orig(this, vtx, inst, start_v, start_i) };
}

unsafe extern "system" fn hooked_cl_draw_indexed(
    this: *mut c_void,
    idx: u32,
    inst: u32,
    start_idx: u32,
    base_v: i32,
    start_i: u32,
) {
    let orig: unsafe extern "system" fn(*mut c_void, u32, u32, u32, i32, u32) =
        unsafe { std::mem::transmute(V_CL_DRAW_IDX.get(this)) };
    if recorder::is_recording() {
        recorder::cmd_list_push(
            this as usize,
            CommandKind::Draw,
            format!("DrawIndexedInstanced(idx={idx}, inst={inst})"),
            Vec::new(),
            None,
        );
    }
    unsafe { orig(this, idx, inst, start_idx, base_v, start_i) };
}

unsafe extern "system" fn hooked_cl_dispatch(this: *mut c_void, x: u32, y: u32, z: u32) {
    let orig: unsafe extern "system" fn(*mut c_void, u32, u32, u32) =
        unsafe { std::mem::transmute(V_CL_DISPATCH.get(this)) };
    if recorder::is_recording() {
        recorder::cmd_list_push(
            this as usize,
            CommandKind::Dispatch,
            format!("Dispatch({x}, {y}, {z})"),
            Vec::new(),
            None,
        );
    }
    unsafe { orig(this, x, y, z) };
}

unsafe extern "system" fn hooked_cl_copy_buffer_region(
    this: *mut c_void,
    dst: *mut c_void,
    dst_off: u64,
    src: *mut c_void,
    src_off: u64,
    bytes: u64,
) {
    let orig: unsafe extern "system" fn(*mut c_void, *mut c_void, u64, *mut c_void, u64, u64) =
        unsafe { std::mem::transmute(V_CL_COPY_BUF.get(this)) };
    if recorder::is_recording() {
        let mut accesses = Vec::new();
        if !src.is_null() {
            accesses.push(Access {
                resource: recorder::get_or_register_resource(src as usize, "Buffer"),
                mode: AccessMode::Read,
            });
        }
        if !dst.is_null() {
            accesses.push(Access {
                resource: recorder::get_or_register_resource(dst as usize, "Buffer"),
                mode: AccessMode::Write,
            });
        }
        recorder::cmd_list_push(
            this as usize,
            CommandKind::Copy,
            format!("CopyBufferRegion({bytes} B)"),
            accesses,
            Some(bytes),
        );
    }
    unsafe { orig(this, dst, dst_off, src, src_off, bytes) };
}

unsafe extern "system" fn hooked_cl_copy_texture_region(
    this: *mut c_void,
    dst: *const D3D12_TEXTURE_COPY_LOCATION,
    x: u32,
    y: u32,
    z: u32,
    src: *const D3D12_TEXTURE_COPY_LOCATION,
    src_box: *const D3D12_BOX,
) {
    let orig: unsafe extern "system" fn(
        *mut c_void,
        *const D3D12_TEXTURE_COPY_LOCATION,
        u32,
        u32,
        u32,
        *const D3D12_TEXTURE_COPY_LOCATION,
        *const D3D12_BOX,
    ) = unsafe { std::mem::transmute(V_CL_COPY_TEX.get(this)) };
    if recorder::is_recording() {
        let mut accesses = Vec::new();
        unsafe {
            if !src.is_null()
                && let Some(ref r) = *(*src).pResource
            {
                accesses.push(Access {
                    resource: recorder::get_or_register_resource(r.as_raw() as usize, "Texture"),
                    mode: AccessMode::Read,
                });
            }
            if !dst.is_null()
                && let Some(ref r) = *(*dst).pResource
            {
                accesses.push(Access {
                    resource: recorder::get_or_register_resource(r.as_raw() as usize, "Texture"),
                    mode: AccessMode::Write,
                });
            }
        }
        recorder::cmd_list_push(
            this as usize,
            CommandKind::Copy,
            "CopyTextureRegion".into(),
            accesses,
            None,
        );
    }
    unsafe { orig(this, dst, x, y, z, src, src_box) };
}

unsafe extern "system" fn hooked_cl_copy_resource(
    this: *mut c_void,
    dst: *mut c_void,
    src: *mut c_void,
) {
    let orig: unsafe extern "system" fn(*mut c_void, *mut c_void, *mut c_void) =
        unsafe { std::mem::transmute(V_CL_COPY_RES.get(this)) };
    if recorder::is_recording() {
        let mut accesses = Vec::new();
        if !src.is_null() {
            accesses.push(Access {
                resource: recorder::get_or_register_resource(src as usize, "Resource"),
                mode: AccessMode::Read,
            });
        }
        if !dst.is_null() {
            accesses.push(Access {
                resource: recorder::get_or_register_resource(dst as usize, "Resource"),
                mode: AccessMode::Write,
            });
        }
        recorder::cmd_list_push(
            this as usize,
            CommandKind::Copy,
            "CopyResource".into(),
            accesses,
            None,
        );
    }
    unsafe { orig(this, dst, src) };
}

unsafe extern "system" fn hooked_cl_resource_barrier(
    this: *mut c_void,
    num: u32,
    barriers: *const D3D12_RESOURCE_BARRIER,
) {
    let orig: unsafe extern "system" fn(*mut c_void, u32, *const D3D12_RESOURCE_BARRIER) =
        unsafe { std::mem::transmute(V_CL_BARRIER.get(this)) };
    if recorder::is_recording() && num > 0 && !barriers.is_null() {
        let mut accesses = Vec::new();
        let slice = unsafe { std::slice::from_raw_parts(barriers, (num as usize).min(256)) };
        for b in slice {
            unsafe {
                let res_ptr = match b.Type {
                    D3D12_RESOURCE_BARRIER_TYPE_TRANSITION => b
                        .Anonymous
                        .Transition
                        .pResource
                        .as_ref()
                        .map(|r| r.as_raw()),
                    D3D12_RESOURCE_BARRIER_TYPE_UAV => {
                        b.Anonymous.UAV.pResource.as_ref().map(|r| r.as_raw())
                    }
                    D3D12_RESOURCE_BARRIER_TYPE_ALIASING => b
                        .Anonymous
                        .Aliasing
                        .pResourceAfter
                        .as_ref()
                        .map(|r| r.as_raw()),
                    _ => None,
                };
                if let Some(p) = res_ptr
                    && !p.is_null()
                {
                    accesses.push(Access {
                        resource: recorder::get_or_register_resource(p as usize, "BarrierRes"),
                        mode: AccessMode::ReadWrite,
                    });
                }
            }
        }
        recorder::cmd_list_push(
            this as usize,
            CommandKind::Barrier,
            format!("ResourceBarrier(count={num})"),
            accesses,
            None,
        );
    }
    unsafe { orig(this, num, barriers) };
}

unsafe extern "system" fn hooked_cl_execute_indirect(
    this: *mut c_void,
    sig: *mut c_void,
    max_count: u32,
    arg_buf: *mut c_void,
    arg_off: u64,
    cnt_buf: *mut c_void,
    cnt_off: u64,
) {
    let orig: unsafe extern "system" fn(
        *mut c_void,
        *mut c_void,
        u32,
        *mut c_void,
        u64,
        *mut c_void,
        u64,
    ) = unsafe { std::mem::transmute(V_CL_EXEC_INDIRECT.get(this)) };
    if recorder::is_recording() {
        let mut accesses = Vec::new();
        if !arg_buf.is_null() {
            accesses.push(Access {
                resource: recorder::get_or_register_resource(arg_buf as usize, "IndirectArgs"),
                mode: AccessMode::Read,
            });
        }
        recorder::cmd_list_push(
            this as usize,
            CommandKind::Draw,
            format!("ExecuteIndirect(max={max_count})"),
            accesses,
            None,
        );
    }
    unsafe { orig(this, sig, max_count, arg_buf, arg_off, cnt_buf, cnt_off) };
}

unsafe extern "system" fn hooked_cl_dispatch_rays(
    this: *mut c_void,
    desc: *const D3D12_DISPATCH_RAYS_DESC,
) {
    let orig: unsafe extern "system" fn(*mut c_void, *const D3D12_DISPATCH_RAYS_DESC) =
        unsafe { std::mem::transmute(V_CL_DISPATCH_RAYS.get(this)) };
    if recorder::is_recording() {
        let lbl = if !desc.is_null() {
            let d = unsafe { &*desc };
            format!("DispatchRays({}x{}x{})", d.Width, d.Height, d.Depth)
        } else {
            "DispatchRays".into()
        };
        recorder::cmd_list_push(
            this as usize,
            CommandKind::DispatchRays,
            lbl,
            Vec::new(),
            None,
        );
    }
    unsafe { orig(this, desc) };
}

unsafe extern "system" fn hooked_cl_build_as(
    this: *mut c_void,
    desc: *const D3D12_BUILD_RAYTRACING_ACCELERATION_STRUCTURE_DESC,
    num_info: u32,
    postbuild: *const D3D12_RAYTRACING_ACCELERATION_STRUCTURE_POSTBUILD_INFO_DESC,
) {
    let orig: unsafe extern "system" fn(
        *mut c_void,
        *const D3D12_BUILD_RAYTRACING_ACCELERATION_STRUCTURE_DESC,
        u32,
        *const D3D12_RAYTRACING_ACCELERATION_STRUCTURE_POSTBUILD_INFO_DESC,
    ) = unsafe { std::mem::transmute(V_CL_BUILD_AS.get(this)) };
    if recorder::is_recording() {
        recorder::cmd_list_push(
            this as usize,
            CommandKind::BuildAccelerationStructure,
            "BuildRaytracingAccelerationStructure".into(),
            Vec::new(),
            None,
        );
    }
    unsafe { orig(this, desc, num_info, postbuild) };
}

unsafe extern "system" fn hooked_cl_barrier7(
    this: *mut c_void,
    num_groups: u32,
    groups: *const D3D12_BARRIER_GROUP,
) {
    let orig: unsafe extern "system" fn(*mut c_void, u32, *const D3D12_BARRIER_GROUP) =
        unsafe { std::mem::transmute(V_CL_BARRIER7.get(this)) };
    if recorder::is_recording() {
        recorder::cmd_list_push(
            this as usize,
            CommandKind::Barrier,
            format!("EnhancedBarrier(groups={num_groups})"),
            Vec::new(),
            None,
        );
    }
    unsafe { orig(this, num_groups, groups) };
}

unsafe extern "system" fn hooked_create_swap_chain(
    this: *mut c_void,
    p_device: *mut c_void,
    p_desc: *const DXGI_SWAP_CHAIN_DESC,
    pp_sc: *mut *mut c_void,
) -> HRESULT {
    let orig: unsafe extern "system" fn(
        *mut c_void,
        *mut c_void,
        *const DXGI_SWAP_CHAIN_DESC,
        *mut *mut c_void,
    ) -> HRESULT = unsafe { std::mem::transmute(V_FACTORY_CREATE_SC.get(this)) };
    let hr = unsafe { orig(this, p_device, p_desc, pp_sc) };
    if hr.is_ok() && !pp_sc.is_null() && !unsafe { *pp_sc }.is_null() {
        let sc = unsafe { *pp_sc };
        if !p_device.is_null() {
            SWAPCHAIN_TO_QUEUE
                .lock()
                .unwrap()
                .insert(sc as usize, p_device as usize);
        }
        unsafe { patch_swapchain(sc) };
    }
    hr
}

unsafe extern "system" fn hooked_create_swap_chain_for_hwnd(
    this: *mut c_void,
    p_device: *mut c_void,
    hwnd: HWND,
    p_desc: *const DXGI_SWAP_CHAIN_DESC1,
    p_fs: *const DXGI_SWAP_CHAIN_FULLSCREEN_DESC,
    p_out: *mut c_void,
    pp_sc: *mut *mut c_void,
) -> HRESULT {
    let orig: unsafe extern "system" fn(
        *mut c_void,
        *mut c_void,
        HWND,
        *const DXGI_SWAP_CHAIN_DESC1,
        *const DXGI_SWAP_CHAIN_FULLSCREEN_DESC,
        *mut c_void,
        *mut *mut c_void,
    ) -> HRESULT = unsafe { std::mem::transmute(V_FACTORY_CREATE_SC_HWND.get(this)) };
    let hr = unsafe { orig(this, p_device, hwnd, p_desc, p_fs, p_out, pp_sc) };
    if hr.is_ok() && !pp_sc.is_null() && !unsafe { *pp_sc }.is_null() {
        let sc = unsafe { *pp_sc };
        if !p_device.is_null() {
            SWAPCHAIN_TO_QUEUE
                .lock()
                .unwrap()
                .insert(sc as usize, p_device as usize);
        }
        unsafe { patch_swapchain(sc) };
    }
    hr
}

fn queue_for_swapchain(sc: usize) -> usize {
    SWAPCHAIN_TO_QUEUE
        .lock()
        .unwrap()
        .get(&sc)
        .copied()
        .or_else(|| {
            let last = LAST_GRAPHICS_QUEUE.load(Ordering::Relaxed);
            (last != 0).then_some(last)
        })
        .unwrap_or(sc)
}

unsafe extern "system" fn hooked_sc_present(
    this: *mut c_void,
    sync_interval: u32,
    flags: DXGI_PRESENT,
) -> HRESULT {
    let orig: unsafe extern "system" fn(*mut c_void, u32, DXGI_PRESENT) -> HRESULT =
        unsafe { std::mem::transmute(V_SC_PRESENT.get(this)) };
    recorder::on_present_boundary(
        queue_for_swapchain(this as usize),
        "IDXGISwapChain::Present",
    );
    unsafe { orig(this, sync_interval, flags) }
}

unsafe extern "system" fn hooked_sc_present1(
    this: *mut c_void,
    sync_interval: u32,
    flags: DXGI_PRESENT,
    params: *const DXGI_PRESENT_PARAMETERS,
) -> HRESULT {
    let orig: unsafe extern "system" fn(
        *mut c_void,
        u32,
        DXGI_PRESENT,
        *const DXGI_PRESENT_PARAMETERS,
    ) -> HRESULT = unsafe { std::mem::transmute(V_SC_PRESENT1.get(this)) };
    recorder::on_present_boundary(
        queue_for_swapchain(this as usize),
        "IDXGISwapChain1::Present1",
    );
    unsafe { orig(this, sync_interval, flags, params) }
}

pub unsafe fn try_install_d3d12_export_hooks() {
    unsafe {
        if !HOOKS_D3D12_EXPORTS_INSTALLED.load(Ordering::Relaxed)
            && let Ok(h) = GetModuleHandleW(w!("d3d12.dll"))
            && !h.is_invalid()
        {
            recorder::note_detected_api("D3D12");
            if let Some(p) = GetProcAddress(h, s!("D3D12CreateDevice"))
                && let Ok(tramp) =
                    hook_function(p as usize, hooked_d3d12_create_device as *const () as usize)
            {
                ORIG_D3D12_CREATE_DEVICE.store(tramp, Ordering::SeqCst);
            }
            HOOKS_D3D12_EXPORTS_INSTALLED.store(true, Ordering::SeqCst);
        }
        if !HOOKS_DXGI_EXPORTS_INSTALLED.load(Ordering::Relaxed)
            && let Ok(h) = GetModuleHandleW(w!("dxgi.dll"))
            && !h.is_invalid()
        {
            recorder::note_detected_api("DXGI");
            for (sym, dst, hook) in [
                (
                    s!("CreateDXGIFactory"),
                    &ORIG_CREATE_DXGI_FACTORY,
                    hooked_create_dxgi_factory as *const () as usize,
                ),
                (
                    s!("CreateDXGIFactory1"),
                    &ORIG_CREATE_DXGI_FACTORY1,
                    hooked_create_dxgi_factory1 as *const () as usize,
                ),
                (
                    s!("CreateDXGIFactory2"),
                    &ORIG_CREATE_DXGI_FACTORY2,
                    hooked_create_dxgi_factory2 as *const () as usize,
                ),
            ] {
                if let Some(p) = GetProcAddress(h, sym)
                    && let Ok(tramp) = hook_function(p as usize, hook)
                {
                    dst.store(tramp, Ordering::SeqCst);
                }
            }
            HOOKS_DXGI_EXPORTS_INSTALLED.store(true, Ordering::SeqCst);
        }
    }
}

extern "system" fn dummy_wnd_proc(hwnd: HWND, msg: u32, wparam: WPARAM, lparam: LPARAM) -> LRESULT {
    unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) }
}

/// For Attach Mode: resolves live D3D12 & DXGI runtime COM vtables via brief dummy objects
/// so already-created queues, command lists, and swapchains are immediately intercepted.
pub unsafe fn install_d3d12_attach_vtables() {
    if ATTACH_VTABLES_DONE.swap(true, Ordering::SeqCst) {
        return;
    }
    let Some(_guard) = ReentryGuard::enter() else {
        return;
    };
    unsafe {
        let Ok(h_d3d12) = LoadLibraryW(w!("d3d12.dll")) else {
            return;
        };
        let Ok(h_dxgi) = LoadLibraryW(w!("dxgi.dll")) else {
            return;
        };
        let Some(p_create_dev) = GetProcAddress(h_d3d12, s!("D3D12CreateDevice")) else {
            return;
        };
        let Some(p_create_fac) = GetProcAddress(h_dxgi, s!("CreateDXGIFactory1")) else {
            return;
        };

        let create_dev: unsafe extern "system" fn(
            *mut c_void,
            i32,
            *const GUID,
            *mut *mut c_void,
        ) -> HRESULT = std::mem::transmute(p_create_dev);
        let create_fac: unsafe extern "system" fn(*const GUID, *mut *mut c_void) -> HRESULT =
            std::mem::transmute(p_create_fac);

        let mut raw_dev: *mut c_void = std::ptr::null_mut();
        if create_dev(
            std::ptr::null_mut(),
            D3D_FEATURE_LEVEL_11_0.0,
            &ID3D12Device::IID,
            &mut raw_dev,
        )
        .is_err()
            || raw_dev.is_null()
        {
            return;
        }
        let dev = ID3D12Device::from_raw(raw_dev);
        patch_device(dev.as_raw());

        if let Ok(q) = dev.CreateCommandQueue::<ID3D12CommandQueue>(&D3D12_COMMAND_QUEUE_DESC {
            Type: D3D12_COMMAND_LIST_TYPE_DIRECT,
            ..Default::default()
        }) {
            patch_queue(q.as_raw());
            if let Ok(alloc) =
                dev.CreateCommandAllocator::<ID3D12CommandAllocator>(D3D12_COMMAND_LIST_TYPE_DIRECT)
                && let Ok(cl) = dev.CreateCommandList::<_, _, ID3D12GraphicsCommandList>(
                    0,
                    D3D12_COMMAND_LIST_TYPE_DIRECT,
                    &alloc,
                    None,
                )
            {
                let _ = cl.Close();
                patch_command_list(cl.as_raw());
            }

            let mut raw_fac: *mut c_void = std::ptr::null_mut();
            if create_fac(&IDXGIFactory2::IID, &mut raw_fac).is_ok() && !raw_fac.is_null() {
                let fac = IDXGIFactory2::from_raw(raw_fac);
                patch_dxgi_factory(fac.as_raw());
                if let Ok(adapter) = fac.EnumAdapters1(0)
                    && let Ok(desc) = adapter.GetDesc1()
                {
                    recorder::set_backend_and_adapter(
                        "D3D12",
                        "D3D12",
                        Some(wide_slice_to_string(&desc.Description)),
                    );
                }
                let cls_name = w!("RenderLabDummyAttachWnd");
                let wc = WNDCLASSW {
                    lpfnWndProc: Some(dummy_wnd_proc),
                    lpszClassName: cls_name,
                    ..Default::default()
                };
                RegisterClassW(&wc);
                if let Ok(hwnd) = CreateWindowExW(
                    Default::default(),
                    cls_name,
                    w!(""),
                    WS_OVERLAPPED,
                    0,
                    0,
                    8,
                    8,
                    None,
                    None,
                    HMODULE::default(),
                    None,
                ) {
                    let sc_desc = DXGI_SWAP_CHAIN_DESC1 {
                        Width: 8,
                        Height: 8,
                        Format: DXGI_FORMAT_R8G8B8A8_UNORM,
                        SampleDesc: DXGI_SAMPLE_DESC {
                            Count: 1,
                            Quality: 0,
                        },
                        BufferUsage: DXGI_USAGE_RENDER_TARGET_OUTPUT,
                        BufferCount: 2,
                        SwapEffect: DXGI_SWAP_EFFECT_FLIP_DISCARD,
                        ..Default::default()
                    };
                    if let Ok(sc) = fac.CreateSwapChainForHwnd(&q, hwnd, &sc_desc, None, None) {
                        patch_swapchain(sc.as_raw());
                    }
                    let _ = DestroyWindow(hwnd);
                }
            }
        }
        recorder::set_backend_and_adapter("D3D12", "D3D12", None);
    }
}
