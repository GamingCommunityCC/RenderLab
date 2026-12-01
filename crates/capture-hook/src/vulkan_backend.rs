#![allow(non_snake_case, non_camel_case_types)]

use crate::recorder;
use once_cell::sync::Lazy;
use renderlab_core::capture::{Access, AccessMode, CommandKind, QueueKind};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::ffi::{CStr, c_char, c_void};
use std::sync::Mutex;

type VkResult = i32;
type VkBool32 = u32;
type VkFlags = u32;
type VkDeviceSize = u64;
type VkHandle = usize;
type VkNonDispHandle = u64;

const VK_SUCCESS: VkResult = 0;
const VK_STRUCTURE_TYPE_LOADER_INSTANCE_CREATE_INFO: i32 = 47;
const VK_STRUCTURE_TYPE_LOADER_DEVICE_CREATE_INFO: i32 = 48;
const VK_LAYER_LINK_INFO: i32 = 0;
const VK_LAYER_NEGOTIATE_INTERFACE_STRUCT: i32 = 1;

type PfnVoid = unsafe extern "system" fn();
type PfnGetInstanceProcAddr = unsafe extern "system" fn(VkHandle, *const c_char) -> Option<PfnVoid>;
type PfnGetDeviceProcAddr = unsafe extern "system" fn(VkHandle, *const c_char) -> Option<PfnVoid>;

#[repr(C)]
pub struct VkNegotiateLayerInterface {
    pub sType: i32,
    pub pNext: *mut c_void,
    pub loaderLayerInterfaceVersion: u32,
    pub pfnGetInstanceProcAddr: Option<PfnGetInstanceProcAddr>,
    pub pfnGetDeviceProcAddr: Option<PfnGetDeviceProcAddr>,
    pub pfnGetPhysicalDeviceProcAddr: Option<PfnGetInstanceProcAddr>,
}

#[repr(C)]
struct VkBaseOutStructure {
    sType: i32,
    pNext: *mut VkBaseOutStructure,
}

#[repr(C)]
struct VkLayerInstanceLink {
    pNext: *mut VkLayerInstanceLink,
    pfnNextGetInstanceProcAddr: Option<PfnGetInstanceProcAddr>,
    pfnNextGetPhysicalDeviceProcAddr: Option<PfnGetInstanceProcAddr>,
}

#[repr(C)]
struct VkLayerInstanceCreateInfo {
    sType: i32,
    pNext: *mut c_void,
    function: i32,
    pLayerInfo: *mut VkLayerInstanceLink,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct VkLayerDeviceLink {
    pNext: *mut VkLayerDeviceLink,
    pfnNextGetInstanceProcAddr: Option<PfnGetInstanceProcAddr>,
    pfnNextGetDeviceProcAddr: Option<PfnGetDeviceProcAddr>,
}

#[repr(C)]
struct VkLayerDeviceCreateInfo {
    sType: i32,
    pNext: *mut c_void,
    function: i32,
    pLayerInfo: *mut VkLayerDeviceLink,
}

#[repr(C)]
struct VkInstanceCreateInfo {
    sType: i32,
    pNext: *const c_void,
    flags: VkFlags,
    pApplicationInfo: *const c_void,
    enabledLayerCount: u32,
    ppEnabledLayerNames: *const *const c_char,
    enabledExtensionCount: u32,
    ppEnabledExtensionNames: *const *const c_char,
}

#[repr(C)]
struct VkDeviceQueueCreateInfo {
    sType: i32,
    pNext: *const c_void,
    flags: VkFlags,
    queueFamilyIndex: u32,
    queueCount: u32,
    pQueuePriorities: *const f32,
}

#[repr(C)]
struct VkDeviceCreateInfo {
    sType: i32,
    pNext: *const c_void,
    flags: VkFlags,
    queueCreateInfoCount: u32,
    pQueueCreateInfos: *const VkDeviceQueueCreateInfo,
    enabledLayerCount: u32,
    ppEnabledLayerNames: *const *const c_char,
    enabledExtensionCount: u32,
    ppEnabledExtensionNames: *const *const c_char,
    pEnabledFeatures: *const c_void,
}

#[repr(C)]
struct VkDeviceQueueInfo2 {
    sType: i32,
    pNext: *const c_void,
    flags: VkFlags,
    queueFamilyIndex: u32,
    queueIndex: u32,
}

#[repr(C)]
struct VkPhysicalDeviceProperties {
    apiVersion: u32,
    driverVersion: u32,
    vendorID: u32,
    deviceID: u32,
    deviceType: i32,
    deviceName: [u8; 256],
    pipelineCacheUUID: [u8; 16],
    _rest: [u8; 1024],
}

#[repr(C)]
struct VkBufferCreateInfo {
    sType: i32,
    pNext: *const c_void,
    flags: VkFlags,
    size: VkDeviceSize,
    usage: VkFlags,
    sharingMode: i32,
    queueFamilyIndexCount: u32,
    pQueueFamilyIndices: *const u32,
}

#[repr(C)]
struct VkExtent3D {
    width: u32,
    height: u32,
    depth: u32,
}

#[repr(C)]
struct VkImageCreateInfo {
    sType: i32,
    pNext: *const c_void,
    flags: VkFlags,
    imageType: i32,
    format: i32,
    extent: VkExtent3D,
    mipLevels: u32,
    arrayLayers: u32,
    samples: u32,
    tiling: i32,
    usage: VkFlags,
}

#[repr(C)]
struct VkShaderModuleCreateInfo {
    sType: i32,
    pNext: *const c_void,
    flags: VkFlags,
    codeSize: usize,
    pCode: *const u32,
}

#[repr(C)]
struct VkPipelineShaderStageCreateInfo {
    sType: i32,
    pNext: *const c_void,
    flags: VkFlags,
    stage: u32,
    module: VkNonDispHandle,
    pName: *const c_char,
    pSpecializationInfo: *const c_void,
}

#[repr(C)]
struct VkGraphicsPipelineCreateInfo {
    sType: i32,
    pNext: *const c_void,
    flags: VkFlags,
    stageCount: u32,
    pStages: *const VkPipelineShaderStageCreateInfo,
}

#[repr(C)]
struct VkComputePipelineCreateInfo {
    sType: i32,
    pNext: *const c_void,
    flags: VkFlags,
    stage: VkPipelineShaderStageCreateInfo,
    layout: VkNonDispHandle,
}

#[repr(C)]
struct VkSubmitInfo {
    sType: i32,
    pNext: *const c_void,
    waitSemaphoreCount: u32,
    pWaitSemaphores: *const VkNonDispHandle,
    pWaitDstStageMask: *const u32,
    commandBufferCount: u32,
    pCommandBuffers: *const VkHandle,
    signalSemaphoreCount: u32,
    pSignalSemaphores: *const VkNonDispHandle,
}

#[repr(C)]
struct VkCommandBufferSubmitInfo {
    sType: i32,
    pNext: *const c_void,
    commandBuffer: VkHandle,
    deviceMask: u32,
}

#[repr(C)]
struct VkSemaphoreSubmitInfo {
    sType: i32,
    pNext: *const c_void,
    semaphore: VkNonDispHandle,
    value: u64,
    stageMask: u64,
    deviceIndex: u32,
}

#[repr(C)]
struct VkSubmitInfo2 {
    sType: i32,
    pNext: *const c_void,
    flags: VkFlags,
    waitSemaphoreInfoCount: u32,
    pWaitSemaphoreInfos: *const VkSemaphoreSubmitInfo,
    commandBufferInfoCount: u32,
    pCommandBufferInfos: *const VkCommandBufferSubmitInfo,
    signalSemaphoreInfoCount: u32,
    pSignalSemaphoreInfos: *const VkSemaphoreSubmitInfo,
}

#[repr(C)]
struct VkPresentInfoKHR {
    sType: i32,
    pNext: *const c_void,
    waitSemaphoreCount: u32,
    pWaitSemaphores: *const VkNonDispHandle,
    swapchainCount: u32,
    pSwapchains: *const VkNonDispHandle,
    pImageIndices: *const u32,
    pResults: *mut VkResult,
}

#[inline(always)]
unsafe fn dispatch_key(handle: VkHandle) -> usize {
    if handle == 0 {
        0
    } else {
        unsafe { *(handle as *const usize) }
    }
}

#[derive(Clone)]
struct InstanceDispatch {
    next_gipa: PfnGetInstanceProcAddr,
    destroy_instance: Option<unsafe extern "system" fn(VkHandle, *const c_void)>,
    get_phys_props: Option<unsafe extern "system" fn(VkHandle, *mut VkPhysicalDeviceProperties)>,
}

#[derive(Clone)]
struct DeviceDispatch {
    next_gdpa: PfnGetDeviceProcAddr,
    destroy_device: Option<unsafe extern "system" fn(VkHandle, *const c_void)>,
    get_queue: Option<unsafe extern "system" fn(VkHandle, u32, u32, *mut VkHandle)>,
    get_queue2:
        Option<unsafe extern "system" fn(VkHandle, *const VkDeviceQueueInfo2, *mut VkHandle)>,
    create_buffer: Option<
        unsafe extern "system" fn(
            VkHandle,
            *const VkBufferCreateInfo,
            *const c_void,
            *mut VkNonDispHandle,
        ) -> VkResult,
    >,
    destroy_buffer: Option<unsafe extern "system" fn(VkHandle, VkNonDispHandle, *const c_void)>,
    create_image: Option<
        unsafe extern "system" fn(
            VkHandle,
            *const VkImageCreateInfo,
            *const c_void,
            *mut VkNonDispHandle,
        ) -> VkResult,
    >,
    destroy_image: Option<unsafe extern "system" fn(VkHandle, VkNonDispHandle, *const c_void)>,
    create_shader_module: Option<
        unsafe extern "system" fn(
            VkHandle,
            *const VkShaderModuleCreateInfo,
            *const c_void,
            *mut VkNonDispHandle,
        ) -> VkResult,
    >,
    create_gfx_pipelines: Option<
        unsafe extern "system" fn(
            VkHandle,
            VkNonDispHandle,
            u32,
            *const VkGraphicsPipelineCreateInfo,
            *const c_void,
            *mut VkNonDispHandle,
        ) -> VkResult,
    >,
    create_comp_pipelines: Option<
        unsafe extern "system" fn(
            VkHandle,
            VkNonDispHandle,
            u32,
            *const VkComputePipelineCreateInfo,
            *const c_void,
            *mut VkNonDispHandle,
        ) -> VkResult,
    >,
    begin_cb: Option<unsafe extern "system" fn(VkHandle, *const c_void) -> VkResult>,
    reset_cb: Option<unsafe extern "system" fn(VkHandle, VkFlags) -> VkResult>,
    cmd_bind_pipeline: Option<unsafe extern "system" fn(VkHandle, i32, VkNonDispHandle)>,
    cmd_draw: Option<unsafe extern "system" fn(VkHandle, u32, u32, u32, u32)>,
    cmd_draw_indexed: Option<unsafe extern "system" fn(VkHandle, u32, u32, u32, i32, u32)>,
    cmd_draw_indirect: Option<unsafe extern "system" fn(VkHandle, VkNonDispHandle, u64, u32, u32)>,
    cmd_draw_indexed_indirect:
        Option<unsafe extern "system" fn(VkHandle, VkNonDispHandle, u64, u32, u32)>,
    cmd_dispatch: Option<unsafe extern "system" fn(VkHandle, u32, u32, u32)>,
    cmd_dispatch_indirect: Option<unsafe extern "system" fn(VkHandle, VkNonDispHandle, u64)>,
    cmd_copy_buffer: Option<
        unsafe extern "system" fn(VkHandle, VkNonDispHandle, VkNonDispHandle, u32, *const c_void),
    >,
    cmd_copy_buffer2: Option<unsafe extern "system" fn(VkHandle, *const c_void)>,
    cmd_copy_image: Option<
        unsafe extern "system" fn(
            VkHandle,
            VkNonDispHandle,
            i32,
            VkNonDispHandle,
            i32,
            u32,
            *const c_void,
        ),
    >,
    cmd_copy_b2i: Option<
        unsafe extern "system" fn(
            VkHandle,
            VkNonDispHandle,
            VkNonDispHandle,
            i32,
            u32,
            *const c_void,
        ),
    >,
    cmd_copy_i2b: Option<
        unsafe extern "system" fn(
            VkHandle,
            VkNonDispHandle,
            i32,
            VkNonDispHandle,
            u32,
            *const c_void,
        ),
    >,
    cmd_barrier: Option<
        unsafe extern "system" fn(
            VkHandle,
            u32,
            u32,
            u32,
            u32,
            *const c_void,
            u32,
            *const c_void,
            u32,
            *const c_void,
        ),
    >,
    cmd_barrier2: Option<unsafe extern "system" fn(VkHandle, *const c_void)>,
    cmd_barrier2_khr: Option<unsafe extern "system" fn(VkHandle, *const c_void)>,
    queue_submit: Option<
        unsafe extern "system" fn(VkHandle, u32, *const VkSubmitInfo, VkNonDispHandle) -> VkResult,
    >,
    queue_submit2: Option<
        unsafe extern "system" fn(VkHandle, u32, *const VkSubmitInfo2, VkNonDispHandle) -> VkResult,
    >,
    queue_submit2_khr: Option<
        unsafe extern "system" fn(VkHandle, u32, *const VkSubmitInfo2, VkNonDispHandle) -> VkResult,
    >,
    queue_present: Option<unsafe extern "system" fn(VkHandle, *const VkPresentInfoKHR) -> VkResult>,
}

static INSTANCES: Lazy<Mutex<HashMap<usize, InstanceDispatch>>> =
    Lazy::new(|| Mutex::new(HashMap::new()));
static DEVICES: Lazy<Mutex<HashMap<usize, DeviceDispatch>>> =
    Lazy::new(|| Mutex::new(HashMap::new()));

unsafe fn get_inst_fn<T>(gipa: PfnGetInstanceProcAddr, inst: VkHandle, name: &CStr) -> Option<T> {
    let p = unsafe { gipa(inst, name.as_ptr()) }?;
    Some(unsafe { std::mem::transmute_copy(&p) })
}

unsafe fn get_dev_fn<T>(gdpa: PfnGetDeviceProcAddr, dev: VkHandle, name: &CStr) -> Option<T> {
    let p = unsafe { gdpa(dev, name.as_ptr()) }?;
    Some(unsafe { std::mem::transmute_copy(&p) })
}

unsafe extern "system" fn hooked_vk_create_instance(
    info: *const VkInstanceCreateInfo,
    alloc: *const c_void,
    out_inst: *mut VkHandle,
) -> VkResult {
    unsafe {
        let mut p = (*info).pNext as *mut VkLayerInstanceCreateInfo;
        while !p.is_null() {
            let hdr = &*(p as *const VkBaseOutStructure);
            if hdr.sType == VK_STRUCTURE_TYPE_LOADER_INSTANCE_CREATE_INFO
                && (*p).function == VK_LAYER_LINK_INFO
                && !(*p).pLayerInfo.is_null()
            {
                break;
            }
            p = hdr.pNext as *mut VkLayerInstanceCreateInfo;
        }
        if p.is_null() || (*(*p).pLayerInfo).pfnNextGetInstanceProcAddr.is_none() {
            return -13; // VK_ERROR_INITIALIZATION_FAILED
        }
        let next_gipa = (*(*p).pLayerInfo).pfnNextGetInstanceProcAddr.unwrap();
        (*p).pLayerInfo = (*(*p).pLayerInfo).pNext;

        let create: unsafe extern "system" fn(
            *const VkInstanceCreateInfo,
            *const c_void,
            *mut VkHandle,
        ) -> VkResult = match get_inst_fn(next_gipa, 0, c"vkCreateInstance") {
            Some(f) => f,
            None => return -13,
        };
        let res = create(info, alloc, out_inst);
        if res == VK_SUCCESS && !out_inst.is_null() && *out_inst != 0 {
            let inst = *out_inst;
            recorder::note_detected_api("Vulkan");
            let disp = InstanceDispatch {
                next_gipa,
                destroy_instance: get_inst_fn(next_gipa, inst, c"vkDestroyInstance"),
                get_phys_props: get_inst_fn(next_gipa, inst, c"vkGetPhysicalDeviceProperties"),
            };
            INSTANCES.lock().unwrap().insert(dispatch_key(inst), disp);
        }
        res
    }
}

unsafe extern "system" fn hooked_vk_destroy_instance(inst: VkHandle, alloc: *const c_void) {
    let key = unsafe { dispatch_key(inst) };
    let disp = INSTANCES.lock().unwrap().remove(&key);
    if let Some(d) = disp
        && let Some(f) = d.destroy_instance
    {
        unsafe { f(inst, alloc) };
    }
}

unsafe extern "system" fn hooked_vk_create_device(
    phys: VkHandle,
    info: *const VkDeviceCreateInfo,
    alloc: *const c_void,
    out_dev: *mut VkHandle,
) -> VkResult {
    unsafe {
        let mut p = (*info).pNext as *mut VkLayerDeviceCreateInfo;
        while !p.is_null() {
            let hdr = &*(p as *const VkBaseOutStructure);
            if hdr.sType == VK_STRUCTURE_TYPE_LOADER_DEVICE_CREATE_INFO
                && (*p).function == VK_LAYER_LINK_INFO
                && !(*p).pLayerInfo.is_null()
            {
                break;
            }
            p = hdr.pNext as *mut VkLayerDeviceCreateInfo;
        }
        if p.is_null() {
            return -13;
        }
        let link = *(*p).pLayerInfo;
        let next_gipa = link.pfnNextGetInstanceProcAddr.unwrap();
        let next_gdpa = link.pfnNextGetDeviceProcAddr.unwrap();
        (*p).pLayerInfo = link.pNext;

        let create: unsafe extern "system" fn(
            VkHandle,
            *const VkDeviceCreateInfo,
            *const c_void,
            *mut VkHandle,
        ) -> VkResult = match get_inst_fn(next_gipa, 0, c"vkCreateDevice") {
            Some(f) => f,
            None => return -13,
        };
        let res = create(phys, info, alloc, out_dev);
        if res == VK_SUCCESS && !out_dev.is_null() && *out_dev != 0 {
            let dev = *out_dev;
            let adapter = INSTANCES
                .lock()
                .unwrap()
                .get(&dispatch_key(phys))
                .and_then(|idisp| idisp.get_phys_props)
                .map(|get_props| {
                    let mut props = std::mem::zeroed::<VkPhysicalDeviceProperties>();
                    get_props(phys, &mut props);
                    CStr::from_ptr(props.deviceName.as_ptr().cast())
                        .to_string_lossy()
                        .into_owned()
                });
            recorder::set_backend_and_adapter("Vulkan", "Vulkan", adapter);
            let dd = DeviceDispatch {
                next_gdpa,
                destroy_device: get_dev_fn(next_gdpa, dev, c"vkDestroyDevice"),
                get_queue: get_dev_fn(next_gdpa, dev, c"vkGetDeviceQueue"),
                get_queue2: get_dev_fn(next_gdpa, dev, c"vkGetDeviceQueue2"),
                create_buffer: get_dev_fn(next_gdpa, dev, c"vkCreateBuffer"),
                destroy_buffer: get_dev_fn(next_gdpa, dev, c"vkDestroyBuffer"),
                create_image: get_dev_fn(next_gdpa, dev, c"vkCreateImage"),
                destroy_image: get_dev_fn(next_gdpa, dev, c"vkDestroyImage"),
                create_shader_module: get_dev_fn(next_gdpa, dev, c"vkCreateShaderModule"),
                create_gfx_pipelines: get_dev_fn(next_gdpa, dev, c"vkCreateGraphicsPipelines"),
                create_comp_pipelines: get_dev_fn(next_gdpa, dev, c"vkCreateComputePipelines"),
                begin_cb: get_dev_fn(next_gdpa, dev, c"vkBeginCommandBuffer"),
                reset_cb: get_dev_fn(next_gdpa, dev, c"vkResetCommandBuffer"),
                cmd_bind_pipeline: get_dev_fn(next_gdpa, dev, c"vkCmdBindPipeline"),
                cmd_draw: get_dev_fn(next_gdpa, dev, c"vkCmdDraw"),
                cmd_draw_indexed: get_dev_fn(next_gdpa, dev, c"vkCmdDrawIndexed"),
                cmd_draw_indirect: get_dev_fn(next_gdpa, dev, c"vkCmdDrawIndirect"),
                cmd_draw_indexed_indirect: get_dev_fn(next_gdpa, dev, c"vkCmdDrawIndexedIndirect"),
                cmd_dispatch: get_dev_fn(next_gdpa, dev, c"vkCmdDispatch"),
                cmd_dispatch_indirect: get_dev_fn(next_gdpa, dev, c"vkCmdDispatchIndirect"),
                cmd_copy_buffer: get_dev_fn(next_gdpa, dev, c"vkCmdCopyBuffer"),
                cmd_copy_buffer2: get_dev_fn(next_gdpa, dev, c"vkCmdCopyBuffer2"),
                cmd_copy_image: get_dev_fn(next_gdpa, dev, c"vkCmdCopyImage"),
                cmd_copy_b2i: get_dev_fn(next_gdpa, dev, c"vkCmdCopyBufferToImage"),
                cmd_copy_i2b: get_dev_fn(next_gdpa, dev, c"vkCmdCopyImageToBuffer"),
                cmd_barrier: get_dev_fn(next_gdpa, dev, c"vkCmdPipelineBarrier"),
                cmd_barrier2: get_dev_fn(next_gdpa, dev, c"vkCmdPipelineBarrier2"),
                cmd_barrier2_khr: get_dev_fn(next_gdpa, dev, c"vkCmdPipelineBarrier2KHR"),
                queue_submit: get_dev_fn(next_gdpa, dev, c"vkQueueSubmit"),
                queue_submit2: get_dev_fn(next_gdpa, dev, c"vkQueueSubmit2"),
                queue_submit2_khr: get_dev_fn(next_gdpa, dev, c"vkQueueSubmit2KHR"),
                queue_present: get_dev_fn(next_gdpa, dev, c"vkQueuePresentKHR"),
            };
            DEVICES.lock().unwrap().insert(dispatch_key(dev), dd);
        }
        res
    }
}

fn dev_disp(h: VkHandle) -> Option<DeviceDispatch> {
    let key = unsafe { dispatch_key(h) };
    DEVICES.lock().unwrap().get(&key).cloned()
}

unsafe extern "system" fn hooked_vk_destroy_device(dev: VkHandle, alloc: *const c_void) {
    let key = unsafe { dispatch_key(dev) };
    let dd = DEVICES.lock().unwrap().remove(&key);
    if let Some(d) = dd
        && let Some(f) = d.destroy_device
    {
        unsafe { f(dev, alloc) };
    }
}

unsafe extern "system" fn hooked_vk_get_device_queue(
    dev: VkHandle,
    family: u32,
    idx: u32,
    out_q: *mut VkHandle,
) {
    if let Some(dd) = dev_disp(dev)
        && let Some(f) = dd.get_queue
    {
        unsafe { f(dev, family, idx, out_q) };
        if !out_q.is_null() && unsafe { *out_q } != 0 {
            let q = unsafe { *out_q };
            recorder::register_queue(
                q,
                QueueKind::Graphics,
                format!("VkQueue (fam={family}, idx={idx})"),
            );
        }
    }
}

unsafe extern "system" fn hooked_vk_get_device_queue2(
    dev: VkHandle,
    info: *const VkDeviceQueueInfo2,
    out_q: *mut VkHandle,
) {
    if let Some(dd) = dev_disp(dev)
        && let Some(f) = dd.get_queue2
    {
        unsafe { f(dev, info, out_q) };
        if !out_q.is_null() && unsafe { *out_q } != 0 {
            let q = unsafe { *out_q };
            let fam = unsafe { (*info).queueFamilyIndex };
            let idx = unsafe { (*info).queueIndex };
            recorder::register_queue(
                q,
                QueueKind::Graphics,
                format!("VkQueue2 (fam={fam}, idx={idx})"),
            );
        }
    }
}

unsafe extern "system" fn hooked_vk_create_buffer(
    dev: VkHandle,
    info: *const VkBufferCreateInfo,
    alloc: *const c_void,
    out_buf: *mut VkNonDispHandle,
) -> VkResult {
    let Some(dd) = dev_disp(dev) else { return -1 };
    let Some(f) = dd.create_buffer else { return -1 };
    let res = unsafe { f(dev, info, alloc, out_buf) };
    if res == VK_SUCCESS && !out_buf.is_null() && !info.is_null() {
        let h = unsafe { *out_buf } as usize;
        let sz = unsafe { (*info).size };
        recorder::register_resource(h, format!("VkBuffer ({h:#x})"), "buffer".into(), Some(sz));
    }
    res
}

unsafe extern "system" fn hooked_vk_destroy_buffer(
    dev: VkHandle,
    buf: VkNonDispHandle,
    alloc: *const c_void,
) {
    recorder::unregister_resource(buf as usize);
    if let Some(dd) = dev_disp(dev)
        && let Some(f) = dd.destroy_buffer
    {
        unsafe { f(dev, buf, alloc) };
    }
}

unsafe extern "system" fn hooked_vk_create_image(
    dev: VkHandle,
    info: *const VkImageCreateInfo,
    alloc: *const c_void,
    out_img: *mut VkNonDispHandle,
) -> VkResult {
    let Some(dd) = dev_disp(dev) else { return -1 };
    let Some(f) = dd.create_image else { return -1 };
    let res = unsafe { f(dev, info, alloc, out_img) };
    if res == VK_SUCCESS && !out_img.is_null() && !info.is_null() {
        let h = unsafe { *out_img } as usize;
        let d = unsafe { &*info };
        let approx = u64::from(d.extent.width)
            .saturating_mul(u64::from(d.extent.height.max(1)))
            .saturating_mul(4);
        recorder::register_resource(
            h,
            format!("VkImage ({h:#x})"),
            "texture2d".into(),
            Some(approx),
        );
    }
    res
}

unsafe extern "system" fn hooked_vk_destroy_image(
    dev: VkHandle,
    img: VkNonDispHandle,
    alloc: *const c_void,
) {
    recorder::unregister_resource(img as usize);
    if let Some(dd) = dev_disp(dev)
        && let Some(f) = dd.destroy_image
    {
        unsafe { f(dev, img, alloc) };
    }
}

unsafe extern "system" fn hooked_vk_create_shader_module(
    dev: VkHandle,
    info: *const VkShaderModuleCreateInfo,
    alloc: *const c_void,
    out_mod: *mut VkNonDispHandle,
) -> VkResult {
    let Some(dd) = dev_disp(dev) else { return -1 };
    let Some(f) = dd.create_shader_module else {
        return -1;
    };
    let res = unsafe { f(dev, info, alloc, out_mod) };
    if res == VK_SUCCESS && !out_mod.is_null() && !info.is_null() {
        let ci = unsafe { &*info };
        if !ci.pCode.is_null() && ci.codeSize > 0 && ci.codeSize <= 64 * 1024 * 1024 {
            let bytes = unsafe { std::slice::from_raw_parts(ci.pCode.cast::<u8>(), ci.codeSize) };
            recorder::register_shader_hash(
                unsafe { *out_mod } as usize,
                format!("{:x}", Sha256::digest(bytes)),
            );
        }
    }
    res
}

unsafe extern "system" fn hooked_vk_create_gfx_pipelines(
    dev: VkHandle,
    cache: VkNonDispHandle,
    count: u32,
    infos: *const VkGraphicsPipelineCreateInfo,
    alloc: *const c_void,
    out_psos: *mut VkNonDispHandle,
) -> VkResult {
    let Some(dd) = dev_disp(dev) else { return -1 };
    let Some(f) = dd.create_gfx_pipelines else {
        return -1;
    };
    let res = unsafe { f(dev, cache, count, infos, alloc, out_psos) };
    if res == VK_SUCCESS && !infos.is_null() && !out_psos.is_null() {
        for i in 0..count as usize {
            let ci = unsafe { &*infos.add(i) };
            let mut mods = Vec::new();
            if !ci.pStages.is_null() {
                for s in 0..ci.stageCount as usize {
                    mods.push(unsafe { (*ci.pStages.add(s)).module as usize });
                }
            }
            let hashes = recorder::lookup_shader_hashes(&mods);
            let pso = unsafe { *out_psos.add(i) } as usize;
            recorder::register_pipeline(pso, format!("VkGraphicsPipeline ({pso:#x})"), hashes);
        }
    }
    res
}

unsafe extern "system" fn hooked_vk_create_comp_pipelines(
    dev: VkHandle,
    cache: VkNonDispHandle,
    count: u32,
    infos: *const VkComputePipelineCreateInfo,
    alloc: *const c_void,
    out_psos: *mut VkNonDispHandle,
) -> VkResult {
    let Some(dd) = dev_disp(dev) else { return -1 };
    let Some(f) = dd.create_comp_pipelines else {
        return -1;
    };
    let res = unsafe { f(dev, cache, count, infos, alloc, out_psos) };
    if res == VK_SUCCESS && !infos.is_null() && !out_psos.is_null() {
        for i in 0..count as usize {
            let ci = unsafe { &*infos.add(i) };
            let hashes = recorder::lookup_shader_hashes(&[ci.stage.module as usize]);
            let pso = unsafe { *out_psos.add(i) } as usize;
            recorder::register_pipeline(pso, format!("VkComputePipeline ({pso:#x})"), hashes);
        }
    }
    res
}

unsafe extern "system" fn hooked_vk_begin_cb(cb: VkHandle, info: *const c_void) -> VkResult {
    let Some(dd) = dev_disp(cb) else { return -1 };
    let Some(f) = dd.begin_cb else { return -1 };
    recorder::cmd_list_reset(cb, 0);
    unsafe { f(cb, info) }
}

unsafe extern "system" fn hooked_vk_reset_cb(cb: VkHandle, flags: VkFlags) -> VkResult {
    let Some(dd) = dev_disp(cb) else { return -1 };
    let Some(f) = dd.reset_cb else { return -1 };
    recorder::cmd_list_reset(cb, 0);
    unsafe { f(cb, flags) }
}

unsafe extern "system" fn hooked_vk_cmd_bind_pipeline(
    cb: VkHandle,
    bind_point: i32,
    pso: VkNonDispHandle,
) {
    recorder::cmd_list_set_pipeline(cb, pso as usize);
    if let Some(dd) = dev_disp(cb)
        && let Some(f) = dd.cmd_bind_pipeline
    {
        unsafe { f(cb, bind_point, pso) };
    }
}

unsafe extern "system" fn hooked_vk_cmd_draw(cb: VkHandle, vc: u32, ic: u32, fv: u32, fi: u32) {
    if recorder::is_recording() {
        recorder::cmd_list_push(
            cb,
            CommandKind::Draw,
            format!("vkCmdDraw(v={vc}, i={ic})"),
            Vec::new(),
            None,
        );
    }
    if let Some(dd) = dev_disp(cb)
        && let Some(f) = dd.cmd_draw
    {
        unsafe { f(cb, vc, ic, fv, fi) };
    }
}

unsafe extern "system" fn hooked_vk_cmd_draw_indexed(
    cb: VkHandle,
    idxc: u32,
    ic: u32,
    fi: u32,
    vo: i32,
    finst: u32,
) {
    if recorder::is_recording() {
        recorder::cmd_list_push(
            cb,
            CommandKind::Draw,
            format!("vkCmdDrawIndexed(idx={idxc}, i={ic})"),
            Vec::new(),
            None,
        );
    }
    if let Some(dd) = dev_disp(cb)
        && let Some(f) = dd.cmd_draw_indexed
    {
        unsafe { f(cb, idxc, ic, fi, vo, finst) };
    }
}

unsafe extern "system" fn hooked_vk_cmd_draw_indirect(
    cb: VkHandle,
    buf: VkNonDispHandle,
    off: u64,
    dc: u32,
    stride: u32,
) {
    if recorder::is_recording() {
        let acc = vec![Access {
            resource: recorder::get_or_register_resource(buf as usize, "VkBuffer"),
            mode: AccessMode::Read,
        }];
        recorder::cmd_list_push(
            cb,
            CommandKind::Draw,
            format!("vkCmdDrawIndirect(draws={dc})"),
            acc,
            None,
        );
    }
    if let Some(dd) = dev_disp(cb)
        && let Some(f) = dd.cmd_draw_indirect
    {
        unsafe { f(cb, buf, off, dc, stride) };
    }
}

unsafe extern "system" fn hooked_vk_cmd_draw_indexed_indirect(
    cb: VkHandle,
    buf: VkNonDispHandle,
    off: u64,
    dc: u32,
    stride: u32,
) {
    if recorder::is_recording() {
        let acc = vec![Access {
            resource: recorder::get_or_register_resource(buf as usize, "VkBuffer"),
            mode: AccessMode::Read,
        }];
        recorder::cmd_list_push(
            cb,
            CommandKind::Draw,
            format!("vkCmdDrawIndexedIndirect(draws={dc})"),
            acc,
            None,
        );
    }
    if let Some(dd) = dev_disp(cb)
        && let Some(f) = dd.cmd_draw_indexed_indirect
    {
        unsafe { f(cb, buf, off, dc, stride) };
    }
}

unsafe extern "system" fn hooked_vk_cmd_dispatch(cb: VkHandle, x: u32, y: u32, z: u32) {
    if recorder::is_recording() {
        recorder::cmd_list_push(
            cb,
            CommandKind::Dispatch,
            format!("vkCmdDispatch({x}, {y}, {z})"),
            Vec::new(),
            None,
        );
    }
    if let Some(dd) = dev_disp(cb)
        && let Some(f) = dd.cmd_dispatch
    {
        unsafe { f(cb, x, y, z) };
    }
}

unsafe extern "system" fn hooked_vk_cmd_dispatch_indirect(
    cb: VkHandle,
    buf: VkNonDispHandle,
    off: u64,
) {
    if recorder::is_recording() {
        let acc = vec![Access {
            resource: recorder::get_or_register_resource(buf as usize, "VkBuffer"),
            mode: AccessMode::Read,
        }];
        recorder::cmd_list_push(
            cb,
            CommandKind::Dispatch,
            "vkCmdDispatchIndirect".into(),
            acc,
            None,
        );
    }
    if let Some(dd) = dev_disp(cb)
        && let Some(f) = dd.cmd_dispatch_indirect
    {
        unsafe { f(cb, buf, off) };
    }
}

unsafe extern "system" fn hooked_vk_cmd_copy_buffer(
    cb: VkHandle,
    src: VkNonDispHandle,
    dst: VkNonDispHandle,
    rc: u32,
    regs: *const c_void,
) {
    if recorder::is_recording() {
        let acc = vec![
            Access {
                resource: recorder::get_or_register_resource(src as usize, "VkBuffer"),
                mode: AccessMode::Read,
            },
            Access {
                resource: recorder::get_or_register_resource(dst as usize, "VkBuffer"),
                mode: AccessMode::Write,
            },
        ];
        recorder::cmd_list_push(
            cb,
            CommandKind::Copy,
            format!("vkCmdCopyBuffer(regions={rc})"),
            acc,
            None,
        );
    }
    if let Some(dd) = dev_disp(cb)
        && let Some(f) = dd.cmd_copy_buffer
    {
        unsafe { f(cb, src, dst, rc, regs) };
    }
}

unsafe extern "system" fn hooked_vk_cmd_copy_buffer2(cb: VkHandle, info: *const c_void) {
    if recorder::is_recording() {
        recorder::cmd_list_push(
            cb,
            CommandKind::Copy,
            "vkCmdCopyBuffer2".into(),
            Vec::new(),
            None,
        );
    }
    if let Some(dd) = dev_disp(cb)
        && let Some(f) = dd.cmd_copy_buffer2
    {
        unsafe { f(cb, info) };
    }
}

unsafe extern "system" fn hooked_vk_cmd_copy_image(
    cb: VkHandle,
    src: VkNonDispHandle,
    sl: i32,
    dst: VkNonDispHandle,
    dl: i32,
    rc: u32,
    regs: *const c_void,
) {
    if recorder::is_recording() {
        let acc = vec![
            Access {
                resource: recorder::get_or_register_resource(src as usize, "VkImage"),
                mode: AccessMode::Read,
            },
            Access {
                resource: recorder::get_or_register_resource(dst as usize, "VkImage"),
                mode: AccessMode::Write,
            },
        ];
        recorder::cmd_list_push(
            cb,
            CommandKind::Copy,
            format!("vkCmdCopyImage(regions={rc})"),
            acc,
            None,
        );
    }
    if let Some(dd) = dev_disp(cb)
        && let Some(f) = dd.cmd_copy_image
    {
        unsafe { f(cb, src, sl, dst, dl, rc, regs) };
    }
}

unsafe extern "system" fn hooked_vk_cmd_copy_b2i(
    cb: VkHandle,
    src: VkNonDispHandle,
    dst: VkNonDispHandle,
    dl: i32,
    rc: u32,
    regs: *const c_void,
) {
    if recorder::is_recording() {
        let acc = vec![
            Access {
                resource: recorder::get_or_register_resource(src as usize, "VkBuffer"),
                mode: AccessMode::Read,
            },
            Access {
                resource: recorder::get_or_register_resource(dst as usize, "VkImage"),
                mode: AccessMode::Write,
            },
        ];
        recorder::cmd_list_push(
            cb,
            CommandKind::Copy,
            format!("vkCmdCopyBufferToImage(regions={rc})"),
            acc,
            None,
        );
    }
    if let Some(dd) = dev_disp(cb)
        && let Some(f) = dd.cmd_copy_b2i
    {
        unsafe { f(cb, src, dst, dl, rc, regs) };
    }
}

unsafe extern "system" fn hooked_vk_cmd_copy_i2b(
    cb: VkHandle,
    src: VkNonDispHandle,
    sl: i32,
    dst: VkNonDispHandle,
    rc: u32,
    regs: *const c_void,
) {
    if recorder::is_recording() {
        let acc = vec![
            Access {
                resource: recorder::get_or_register_resource(src as usize, "VkImage"),
                mode: AccessMode::Read,
            },
            Access {
                resource: recorder::get_or_register_resource(dst as usize, "VkBuffer"),
                mode: AccessMode::Write,
            },
        ];
        recorder::cmd_list_push(
            cb,
            CommandKind::Copy,
            format!("vkCmdCopyImageToBuffer(regions={rc})"),
            acc,
            None,
        );
    }
    if let Some(dd) = dev_disp(cb)
        && let Some(f) = dd.cmd_copy_i2b
    {
        unsafe { f(cb, src, sl, dst, rc, regs) };
    }
}

unsafe extern "system" fn hooked_vk_cmd_barrier(
    cb: VkHandle,
    sm: u32,
    dm: u32,
    df: u32,
    mc: u32,
    mp: *const c_void,
    bc: u32,
    bp: *const c_void,
    ic: u32,
    ip: *const c_void,
) {
    if recorder::is_recording() {
        recorder::cmd_list_push(
            cb,
            CommandKind::Barrier,
            format!("vkCmdPipelineBarrier(mem={mc}, buf={bc}, img={ic})"),
            Vec::new(),
            None,
        );
    }
    if let Some(dd) = dev_disp(cb)
        && let Some(f) = dd.cmd_barrier
    {
        unsafe { f(cb, sm, dm, df, mc, mp, bc, bp, ic, ip) };
    }
}

unsafe extern "system" fn hooked_vk_cmd_barrier2(cb: VkHandle, dep: *const c_void) {
    if recorder::is_recording() {
        recorder::cmd_list_push(
            cb,
            CommandKind::Barrier,
            "vkCmdPipelineBarrier2".into(),
            Vec::new(),
            None,
        );
    }
    if let Some(dd) = dev_disp(cb)
        && let Some(f) = dd.cmd_barrier2
    {
        unsafe { f(cb, dep) };
    }
}

unsafe extern "system" fn hooked_vk_cmd_barrier2_khr(cb: VkHandle, dep: *const c_void) {
    if recorder::is_recording() {
        recorder::cmd_list_push(
            cb,
            CommandKind::Barrier,
            "vkCmdPipelineBarrier2KHR".into(),
            Vec::new(),
            None,
        );
    }
    if let Some(dd) = dev_disp(cb)
        && let Some(f) = dd.cmd_barrier2_khr
    {
        unsafe { f(cb, dep) };
    }
}

unsafe extern "system" fn hooked_vk_queue_submit(
    q: VkHandle,
    count: u32,
    submits: *const VkSubmitInfo,
    fence: VkNonDispHandle,
) -> VkResult {
    if recorder::is_capturing() && !submits.is_null() {
        for i in 0..count as usize {
            let si = unsafe { &*submits.add(i) };
            if !si.pWaitSemaphores.is_null() {
                for w in 0..si.waitSemaphoreCount as usize {
                    recorder::record_fence_wait(
                        q,
                        unsafe { *si.pWaitSemaphores.add(w) } as usize,
                        1,
                    );
                }
            }
            if !si.pCommandBuffers.is_null() && si.commandBufferCount > 0 {
                let cbs = unsafe {
                    std::slice::from_raw_parts(si.pCommandBuffers, si.commandBufferCount as usize)
                };
                recorder::record_queue_submit(q, QueueKind::Graphics, cbs);
            }
            if !si.pSignalSemaphores.is_null() {
                for s in 0..si.signalSemaphoreCount as usize {
                    recorder::record_fence_signal(
                        q,
                        unsafe { *si.pSignalSemaphores.add(s) } as usize,
                        1,
                    );
                }
            }
        }
        if fence != 0 {
            recorder::record_fence_signal(q, fence as usize, 1);
        }
    }
    let Some(dd) = dev_disp(q) else { return -1 };
    let Some(f) = dd.queue_submit else { return -1 };
    unsafe { f(q, count, submits, fence) }
}

unsafe extern "system" fn hooked_vk_queue_submit2(
    q: VkHandle,
    count: u32,
    submits: *const VkSubmitInfo2,
    fence: VkNonDispHandle,
) -> VkResult {
    record_submit2_batch(q, count, submits, fence);
    let Some(dd) = dev_disp(q) else { return -1 };
    let Some(f) = dd.queue_submit2 else { return -1 };
    unsafe { f(q, count, submits, fence) }
}

unsafe extern "system" fn hooked_vk_queue_submit2_khr(
    q: VkHandle,
    count: u32,
    submits: *const VkSubmitInfo2,
    fence: VkNonDispHandle,
) -> VkResult {
    record_submit2_batch(q, count, submits, fence);
    let Some(dd) = dev_disp(q) else { return -1 };
    let Some(f) = dd.queue_submit2_khr else {
        return -1;
    };
    unsafe { f(q, count, submits, fence) }
}

fn record_submit2_batch(
    q: VkHandle,
    count: u32,
    submits: *const VkSubmitInfo2,
    fence: VkNonDispHandle,
) {
    if !recorder::is_capturing() || submits.is_null() {
        return;
    }
    for i in 0..count as usize {
        let si = unsafe { &*submits.add(i) };
        if !si.pWaitSemaphoreInfos.is_null() {
            for w in 0..si.waitSemaphoreInfoCount as usize {
                let ws = unsafe { &*si.pWaitSemaphoreInfos.add(w) };
                recorder::record_fence_wait(q, ws.semaphore as usize, ws.value.max(1));
            }
        }
        if !si.pCommandBufferInfos.is_null() && si.commandBufferInfoCount > 0 {
            let mut cbs = Vec::with_capacity(si.commandBufferInfoCount as usize);
            for c in 0..si.commandBufferInfoCount as usize {
                cbs.push(unsafe { (*si.pCommandBufferInfos.add(c)).commandBuffer });
            }
            recorder::record_queue_submit(q, QueueKind::Graphics, &cbs);
        }
        if !si.pSignalSemaphoreInfos.is_null() {
            for s in 0..si.signalSemaphoreInfoCount as usize {
                let ss = unsafe { &*si.pSignalSemaphoreInfos.add(s) };
                recorder::record_fence_signal(q, ss.semaphore as usize, ss.value.max(1));
            }
        }
    }
    if fence != 0 {
        recorder::record_fence_signal(q, fence as usize, 1);
    }
}

unsafe extern "system" fn hooked_vk_queue_present(
    q: VkHandle,
    info: *const VkPresentInfoKHR,
) -> VkResult {
    recorder::on_present_boundary(q, "vkQueuePresentKHR");
    let Some(dd) = dev_disp(q) else { return -1 };
    let Some(f) = dd.queue_present else { return -1 };
    unsafe { f(q, info) }
}

/// # Safety
/// Vulkan explicit layer `vkGetInstanceProcAddr` entrypoint called by the Khronos loader or app.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn vkGetInstanceProcAddr(
    inst: VkHandle,
    p_name: *const c_char,
) -> Option<PfnVoid> {
    if p_name.is_null() {
        return None;
    }
    let name = unsafe { CStr::from_ptr(p_name) }.to_bytes();
    match name {
        b"vkCreateInstance" => Some(unsafe {
            std::mem::transmute::<*const (), PfnVoid>(hooked_vk_create_instance as *const ())
        }),
        b"vkDestroyInstance" => Some(unsafe {
            std::mem::transmute::<*const (), PfnVoid>(hooked_vk_destroy_instance as *const ())
        }),
        b"vkCreateDevice" => Some(unsafe {
            std::mem::transmute::<*const (), PfnVoid>(hooked_vk_create_device as *const ())
        }),
        b"vkGetInstanceProcAddr" => Some(unsafe {
            std::mem::transmute::<*const (), PfnVoid>(vkGetInstanceProcAddr as *const ())
        }),
        b"vkGetDeviceProcAddr" => Some(unsafe {
            std::mem::transmute::<*const (), PfnVoid>(vkGetDeviceProcAddr as *const ())
        }),
        _ => {
            let disp = INSTANCES
                .lock()
                .unwrap()
                .get(&unsafe { dispatch_key(inst) })
                .cloned()?;
            unsafe { (disp.next_gipa)(inst, p_name) }
        }
    }
}

/// # Safety
/// Vulkan explicit layer `vkGetDeviceProcAddr` entrypoint called by the Khronos loader or app.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn vkGetDeviceProcAddr(
    dev: VkHandle,
    p_name: *const c_char,
) -> Option<PfnVoid> {
    if p_name.is_null() {
        return None;
    }
    let name = unsafe { CStr::from_ptr(p_name) }.to_bytes();
    let hooked: Option<*const ()> = match name {
        b"vkGetDeviceProcAddr" => Some(vkGetDeviceProcAddr as *const ()),
        b"vkDestroyDevice" => Some(hooked_vk_destroy_device as *const ()),
        b"vkGetDeviceQueue" => Some(hooked_vk_get_device_queue as *const ()),
        b"vkGetDeviceQueue2" => Some(hooked_vk_get_device_queue2 as *const ()),
        b"vkCreateBuffer" => Some(hooked_vk_create_buffer as *const ()),
        b"vkDestroyBuffer" => Some(hooked_vk_destroy_buffer as *const ()),
        b"vkCreateImage" => Some(hooked_vk_create_image as *const ()),
        b"vkDestroyImage" => Some(hooked_vk_destroy_image as *const ()),
        b"vkCreateShaderModule" => Some(hooked_vk_create_shader_module as *const ()),
        b"vkCreateGraphicsPipelines" => Some(hooked_vk_create_gfx_pipelines as *const ()),
        b"vkCreateComputePipelines" => Some(hooked_vk_create_comp_pipelines as *const ()),
        b"vkBeginCommandBuffer" => Some(hooked_vk_begin_cb as *const ()),
        b"vkResetCommandBuffer" => Some(hooked_vk_reset_cb as *const ()),
        b"vkCmdBindPipeline" => Some(hooked_vk_cmd_bind_pipeline as *const ()),
        b"vkCmdDraw" => Some(hooked_vk_cmd_draw as *const ()),
        b"vkCmdDrawIndexed" => Some(hooked_vk_cmd_draw_indexed as *const ()),
        b"vkCmdDrawIndirect" => Some(hooked_vk_cmd_draw_indirect as *const ()),
        b"vkCmdDrawIndexedIndirect" => Some(hooked_vk_cmd_draw_indexed_indirect as *const ()),
        b"vkCmdDispatch" => Some(hooked_vk_cmd_dispatch as *const ()),
        b"vkCmdDispatchIndirect" => Some(hooked_vk_cmd_dispatch_indirect as *const ()),
        b"vkCmdCopyBuffer" => Some(hooked_vk_cmd_copy_buffer as *const ()),
        b"vkCmdCopyBuffer2" => Some(hooked_vk_cmd_copy_buffer2 as *const ()),
        b"vkCmdCopyImage" => Some(hooked_vk_cmd_copy_image as *const ()),
        b"vkCmdCopyBufferToImage" => Some(hooked_vk_cmd_copy_b2i as *const ()),
        b"vkCmdCopyImageToBuffer" => Some(hooked_vk_cmd_copy_i2b as *const ()),
        b"vkCmdPipelineBarrier" => Some(hooked_vk_cmd_barrier as *const ()),
        b"vkCmdPipelineBarrier2" => Some(hooked_vk_cmd_barrier2 as *const ()),
        b"vkCmdPipelineBarrier2KHR" => Some(hooked_vk_cmd_barrier2_khr as *const ()),
        b"vkQueueSubmit" => Some(hooked_vk_queue_submit as *const ()),
        b"vkQueueSubmit2" => Some(hooked_vk_queue_submit2 as *const ()),
        b"vkQueueSubmit2KHR" => Some(hooked_vk_queue_submit2_khr as *const ()),
        b"vkQueuePresentKHR" => Some(hooked_vk_queue_present as *const ()),
        _ => None,
    };
    if let Some(fn_ptr) = hooked {
        return Some(unsafe { std::mem::transmute::<*const (), PfnVoid>(fn_ptr) });
    }
    let dd = dev_disp(dev)?;
    unsafe { (dd.next_gdpa)(dev, p_name) }
}

/// # Safety
/// Vulkan Loader-Layer negotiation entrypoint (`vk_layer.h` v2).
#[unsafe(no_mangle)]
pub unsafe extern "system" fn vkNegotiateLoaderLayerInterfaceVersion(
    p_version_struct: *mut VkNegotiateLayerInterface,
) -> VkResult {
    if p_version_struct.is_null() {
        return -1;
    }
    let ver = unsafe { &mut *p_version_struct };
    if ver.sType != VK_LAYER_NEGOTIATE_INTERFACE_STRUCT {
        return -1;
    }
    if ver.loaderLayerInterfaceVersion > 2 {
        ver.loaderLayerInterfaceVersion = 2;
    }
    ver.pfnGetInstanceProcAddr = Some(vkGetInstanceProcAddr);
    ver.pfnGetDeviceProcAddr = Some(vkGetDeviceProcAddr);
    ver.pfnGetPhysicalDeviceProcAddr = None;
    let _: VkBool32 = 1;
    recorder::note_detected_api("Vulkan");
    VK_SUCCESS
}
