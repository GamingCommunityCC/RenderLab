#![cfg(windows)]

use renderlab_core::{analysis, binary, capture::CommandKind, live_capture, settings};
use std::path::{Path, PathBuf};
use std::process::{Child, Command};
use std::time::{Duration, Instant};

fn ensure_hook_dll_built() {
    if live_capture::find_capture_hook_dll().is_ok() {
        return;
    }
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .to_path_buf();
    let out = Command::new("cargo")
        .args(["build", "-p", "renderlab-capture", "--manifest-path"])
        .arg(root.join("Cargo.toml"))
        .output()
        .expect("build renderlab-capture");
    assert!(
        out.status.success(),
        "failed to build renderlab-capture:\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
}

fn find_vcvars64() -> Option<PathBuf> {
    [
        r"C:\Program Files\Microsoft Visual Studio\18\Community\VC\Auxiliary\Build\vcvars64.bat",
        r"C:\Program Files\Microsoft Visual Studio\2022\Community\VC\Auxiliary\Build\vcvars64.bat",
        r"C:\Program Files\Microsoft Visual Studio\2022\BuildTools\VC\Auxiliary\Build\vcvars64.bat",
    ]
    .iter()
    .map(PathBuf::from)
    .find(|p| p.exists())
}

fn compile_msvc_cpp(vcvars: &Path, src: &Path, out_exe: &Path, libs: &str) {
    let bat = src.with_extension("compile.bat");
    let obj = src.with_extension("obj");
    std::fs::write(
        &bat,
        format!(
            "@echo off\r\ncall \"{}\" >nul 2>&1\r\ncl.exe /nologo /EHsc /O2 \"{}\" /Fo\"{}\" /Fe\"{}\" /link {libs}\r\n",
            vcvars.display(),
            src.display(),
            obj.display(),
            out_exe.display()
        ),
    )
    .unwrap();
    let out = Command::new("cmd")
        .args(["/C", &bat.to_string_lossy()])
        .output()
        .expect("run cl.exe");
    assert!(
        out.status.success(),
        "Failed compiling {}:\n{}\n{}",
        src.display(),
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}

const STANDALONE_D3D12_CPP: &str = r#"
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <d3d12.h>
#include <dxgi1_4.h>
#include <d3dcompiler.h>
#include <wrl/client.h>
#include <stdint.h>

using Microsoft::WRL::ComPtr;

static LRESULT CALLBACK WndProc(HWND h, UINT m, WPARAM w, LPARAM l) {
    return DefWindowProcW(h, m, w, l);
}

static const char* kComputeHlsl =
    "RWByteAddressBuffer dst : register(u0);\n"
    "[numthreads(64,1,1)] void CSMain(uint3 id : SV_DispatchThreadID) { dst.Store(id.x * 4, id.x); }\n";

static const char* kVsHlsl =
    "float4 VSMain(uint id : SV_VertexID) : SV_Position { return float4(0,0,0,1); }\n";

static const char* kPsHlsl =
    "float4 PSMain() : SV_Target { return float4(0.1,0.5,0.9,1); }\n";

int main() {
    WNDCLASSW wc = {};
    wc.lpfnWndProc = WndProc;
    wc.lpszClassName = L"RenderLabStandaloneD3D12";
    RegisterClassW(&wc);
    HWND hwnd = CreateWindowExW(0, wc.lpszClassName, L"StandaloneD3D12", WS_OVERLAPPEDWINDOW,
        0, 0, 64, 64, nullptr, nullptr, nullptr, nullptr);

    ComPtr<IDXGIFactory4> factory;
    if (FAILED(CreateDXGIFactory2(0, IID_PPV_ARGS(&factory)))) return 1;
    ComPtr<ID3D12Device> device;
    if (FAILED(D3D12CreateDevice(nullptr, D3D_FEATURE_LEVEL_11_0, IID_PPV_ARGS(&device)))) return 2;

    D3D12_COMMAND_QUEUE_DESC qd = {};
    qd.Type = D3D12_COMMAND_LIST_TYPE_DIRECT;
    ComPtr<ID3D12CommandQueue> queue;
    if (FAILED(device->CreateCommandQueue(&qd, IID_PPV_ARGS(&queue)))) return 3;

    DXGI_SWAP_CHAIN_DESC1 scd = {};
    scd.Width = 64; scd.Height = 64; scd.Format = DXGI_FORMAT_R8G8B8A8_UNORM;
    scd.SampleDesc.Count = 1; scd.BufferUsage = DXGI_USAGE_RENDER_TARGET_OUTPUT;
    scd.BufferCount = 2; scd.SwapEffect = DXGI_SWAP_EFFECT_FLIP_DISCARD;
    ComPtr<IDXGISwapChain1> sc;
    if (FAILED(factory->CreateSwapChainForHwnd(queue.Get(), hwnd, &scd, nullptr, nullptr, &sc))) return 4;

    D3D12_HEAP_PROPERTIES upHeap = { D3D12_HEAP_TYPE_UPLOAD };
    D3D12_HEAP_PROPERTIES defHeap = { D3D12_HEAP_TYPE_DEFAULT };
    D3D12_RESOURCE_DESC bufDesc = {};
    bufDesc.Dimension = D3D12_RESOURCE_DIMENSION_BUFFER;
    bufDesc.Width = 4096; bufDesc.Height = 1; bufDesc.DepthOrArraySize = 1; bufDesc.MipLevels = 1;
    bufDesc.SampleDesc.Count = 1; bufDesc.Layout = D3D12_TEXTURE_LAYOUT_ROW_MAJOR;

    ComPtr<ID3D12Resource> upBuf, workBuf;
    device->CreateCommittedResource(&upHeap, D3D12_HEAP_FLAG_NONE, &bufDesc, D3D12_RESOURCE_STATE_GENERIC_READ, nullptr, IID_PPV_ARGS(&upBuf));
    bufDesc.Flags = D3D12_RESOURCE_FLAG_ALLOW_UNORDERED_ACCESS;
    device->CreateCommittedResource(&defHeap, D3D12_HEAP_FLAG_NONE, &bufDesc, D3D12_RESOURCE_STATE_COMMON, nullptr, IID_PPV_ARGS(&workBuf));

    D3D12_ROOT_PARAMETER rp = {};
    rp.ParameterType = D3D12_ROOT_PARAMETER_TYPE_UAV;
    D3D12_ROOT_SIGNATURE_DESC rsd = { 1, &rp, 0, nullptr, D3D12_ROOT_SIGNATURE_FLAG_NONE };
    ComPtr<ID3DBlob> rsBlob, errBlob;
    D3D12SerializeRootSignature(&rsd, D3D_ROOT_SIGNATURE_VERSION_1, &rsBlob, &errBlob);
    ComPtr<ID3D12RootSignature> rs;
    device->CreateRootSignature(0, rsBlob->GetBufferPointer(), rsBlob->GetBufferSize(), IID_PPV_ARGS(&rs));

    ComPtr<ID3DBlob> csBlob, vsBlob, psBlob;
    D3DCompile(kComputeHlsl, strlen(kComputeHlsl), nullptr, nullptr, nullptr, "CSMain", "cs_5_0", 0, 0, &csBlob, nullptr);
    D3DCompile(kVsHlsl, strlen(kVsHlsl), nullptr, nullptr, nullptr, "VSMain", "vs_5_0", 0, 0, &vsBlob, nullptr);
    D3DCompile(kPsHlsl, strlen(kPsHlsl), nullptr, nullptr, nullptr, "PSMain", "ps_5_0", 0, 0, &psBlob, nullptr);

    D3D12_COMPUTE_PIPELINE_STATE_DESC cpsoDesc = {};
    cpsoDesc.pRootSignature = rs.Get();
    cpsoDesc.CS = { csBlob->GetBufferPointer(), csBlob->GetBufferSize() };
    ComPtr<ID3D12PipelineState> compPso;
    device->CreateComputePipelineState(&cpsoDesc, IID_PPV_ARGS(&compPso));

    D3D12_GRAPHICS_PIPELINE_STATE_DESC gpsoDesc = {};
    gpsoDesc.pRootSignature = rs.Get();
    gpsoDesc.VS = { vsBlob->GetBufferPointer(), vsBlob->GetBufferSize() };
    gpsoDesc.PS = { psBlob->GetBufferPointer(), psBlob->GetBufferSize() };
    gpsoDesc.RasterizerState.FillMode = D3D12_FILL_MODE_SOLID;
    gpsoDesc.RasterizerState.CullMode = D3D12_CULL_MODE_NONE;
    gpsoDesc.BlendState.RenderTarget[0].RenderTargetWriteMask = D3D12_COLOR_WRITE_ENABLE_ALL;
    gpsoDesc.SampleMask = UINT_MAX;
    gpsoDesc.PrimitiveTopologyType = D3D12_PRIMITIVE_TOPOLOGY_TYPE_TRIANGLE;
    gpsoDesc.NumRenderTargets = 1;
    gpsoDesc.RTVFormats[0] = DXGI_FORMAT_R8G8B8A8_UNORM;
    gpsoDesc.SampleDesc.Count = 1;
    ComPtr<ID3D12PipelineState> gfxPso;
    device->CreateGraphicsPipelineState(&gpsoDesc, IID_PPV_ARGS(&gfxPso));

    ComPtr<ID3D12CommandAllocator> alloc;
    ComPtr<ID3D12GraphicsCommandList> cl;
    device->CreateCommandAllocator(D3D12_COMMAND_LIST_TYPE_DIRECT, IID_PPV_ARGS(&alloc));
    device->CreateCommandList(0, D3D12_COMMAND_LIST_TYPE_DIRECT, alloc.Get(), compPso.Get(), IID_PPV_ARGS(&cl));
    cl->Close();

    ComPtr<ID3D12Fence> fence;
    device->CreateFence(0, D3D12_FENCE_FLAG_NONE, IID_PPV_ARGS(&fence));
    HANDLE ev = CreateEventW(nullptr, FALSE, FALSE, nullptr);

    for (uint64_t f = 1; f <= 300; ++f) {
        alloc->Reset();
        cl->Reset(alloc.Get(), compPso.Get());

        D3D12_RESOURCE_BARRIER b1 = {};
        b1.Type = D3D12_RESOURCE_BARRIER_TYPE_TRANSITION;
        b1.Transition.pResource = workBuf.Get();
        b1.Transition.StateBefore = D3D12_RESOURCE_STATE_COMMON;
        b1.Transition.StateAfter = D3D12_RESOURCE_STATE_COPY_DEST;
        cl->ResourceBarrier(1, &b1);

        cl->CopyBufferRegion(workBuf.Get(), 0, upBuf.Get(), 0, 1024);

        D3D12_RESOURCE_BARRIER b2 = {};
        b2.Type = D3D12_RESOURCE_BARRIER_TYPE_TRANSITION;
        b2.Transition.pResource = workBuf.Get();
        b2.Transition.StateBefore = D3D12_RESOURCE_STATE_COPY_DEST;
        b2.Transition.StateAfter = D3D12_RESOURCE_STATE_UNORDERED_ACCESS;
        cl->ResourceBarrier(1, &b2);

        cl->SetComputeRootSignature(rs.Get());
        cl->SetComputeRootUnorderedAccessView(0, workBuf->GetGPUVirtualAddress());
        cl->SetPipelineState(compPso.Get());
        cl->Dispatch(4, 1, 1);

        cl->SetGraphicsRootSignature(rs.Get());
        cl->SetPipelineState(gfxPso.Get());
        cl->IASetPrimitiveTopology(D3D_PRIMITIVE_TOPOLOGY_TRIANGLELIST);
        cl->DrawInstanced(3, 1, 0, 0);

        D3D12_RESOURCE_BARRIER b3 = {};
        b3.Type = D3D12_RESOURCE_BARRIER_TYPE_TRANSITION;
        b3.Transition.pResource = workBuf.Get();
        b3.Transition.StateBefore = D3D12_RESOURCE_STATE_UNORDERED_ACCESS;
        b3.Transition.StateAfter = D3D12_RESOURCE_STATE_COMMON;
        cl->ResourceBarrier(1, &b3);

        cl->Close();
        ID3D12CommandList* lists[] = { cl.Get() };
        queue->ExecuteCommandLists(1, lists);
        queue->Signal(fence.Get(), f);
        if (fence->GetCompletedValue() < f) {
            fence->SetEventOnCompletion(f, ev);
            WaitForSingleObject(ev, 5000);
        }
        sc->Present(0, 0);
        Sleep(16);
    }
    CloseHandle(ev);
    DestroyWindow(hwnd);
    return 0;
}
"#;

const STANDALONE_VULKAN_CPP: &str = r#"
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

typedef uint32_t VkFlags;
typedef uint32_t VkBool32;
typedef uint64_t VkDeviceSize;
typedef void* VkInstance;
typedef void* VkPhysicalDevice;
typedef void* VkDevice;
typedef void* VkQueue;
typedef void* VkCommandBuffer;
typedef uint64_t VkCommandPool;
typedef uint64_t VkBuffer;
typedef uint64_t VkShaderModule;
typedef uint64_t VkPipelineLayout;
typedef uint64_t VkPipeline;
typedef uint64_t VkSurfaceKHR;
typedef uint64_t VkSwapchainKHR;
typedef uint64_t VkSemaphore;
typedef uint64_t VkFence;
typedef void (*PFN_vkVoidFunction)(void);

struct VkApplicationInfo {
    int sType; const void* pNext; const char* pApplicationName; uint32_t appVersion;
    const char* pEngineName; uint32_t engineVersion; uint32_t apiVersion;
};
struct VkInstanceCreateInfo {
    int sType; const void* pNext; VkFlags flags; const VkApplicationInfo* pApplicationInfo;
    uint32_t enabledLayerCount; const char* const* ppEnabledLayerNames;
    uint32_t enabledExtensionCount; const char* const* ppEnabledExtensionNames;
};
struct VkDeviceQueueCreateInfo {
    int sType; const void* pNext; VkFlags flags; uint32_t queueFamilyIndex;
    uint32_t queueCount; const float* pQueuePriorities;
};
struct VkDeviceCreateInfo {
    int sType; const void* pNext; VkFlags flags; uint32_t queueCreateInfoCount;
    const VkDeviceQueueCreateInfo* pQueueCreateInfos;
    uint32_t enabledLayerCount; const char* const* ppEnabledLayerNames;
    uint32_t enabledExtensionCount; const char* const* ppEnabledExtensionNames;
    const void* pEnabledFeatures;
};
struct VkWin32SurfaceCreateInfoKHR {
    int sType; const void* pNext; VkFlags flags; HINSTANCE hinstance; HWND hwnd;
};
struct VkSurfaceCapabilitiesKHR {
    uint32_t minImageCount, maxImageCount;
    uint32_t curW, curH, minW, minH, maxW, maxH;
    uint32_t maxImageArrayLayers, supportedTransforms, currentTransform, supportedCompositeAlpha, supportedUsageFlags;
};
struct VkExtent2D { uint32_t width, height; };
struct VkSwapchainCreateInfoKHR {
    int sType; const void* pNext; VkFlags flags; VkSurfaceKHR surface;
    uint32_t minImageCount; int imageFormat; int imageColorSpace; VkExtent2D imageExtent;
    uint32_t imageArrayLayers; VkFlags imageUsage; int imageSharingMode;
    uint32_t queueFamilyIndexCount; const uint32_t* pQueueFamilyIndices;
    uint32_t preTransform; uint32_t compositeAlpha; int presentMode; VkBool32 clipped; VkSwapchainKHR oldSwapchain;
};
struct VkCommandPoolCreateInfo { int sType; const void* pNext; VkFlags flags; uint32_t queueFamilyIndex; };
struct VkCommandBufferAllocateInfo { int sType; const void* pNext; VkCommandPool pool; int level; uint32_t count; };
struct VkCommandBufferBeginInfo { int sType; const void* pNext; VkFlags flags; const void* pInheritanceInfo; };
struct VkBufferCreateInfo {
    int sType; const void* pNext; VkFlags flags; VkDeviceSize size; VkFlags usage;
    int sharingMode; uint32_t queueFamilyIndexCount; const uint32_t* pQueueFamilyIndices;
};
struct VkShaderModuleCreateInfo {
    int sType; const void* pNext; VkFlags flags; size_t codeSize; const uint32_t* pCode;
};
struct VkPipelineLayoutCreateInfo {
    int sType; const void* pNext; VkFlags flags;
    uint32_t setLayoutCount; const void* pSetLayouts;
    uint32_t pushConstantRangeCount; const void* pPushConstantRanges;
};
struct VkPipelineShaderStageCreateInfo {
    int sType; const void* pNext; VkFlags flags; uint32_t stage;
    VkShaderModule module; const char* pName; const void* pSpecializationInfo;
};
struct VkComputePipelineCreateInfo {
    int sType; const void* pNext; VkFlags flags;
    VkPipelineShaderStageCreateInfo stage; VkPipelineLayout layout;
    VkPipeline basePipelineHandle; int32_t basePipelineIndex;
};
struct VkSubmitInfo {
    int sType; const void* pNext; uint32_t waitCount; const VkSemaphore* waits; const uint32_t* waitStages;
    uint32_t cbCount; const VkCommandBuffer* cbs; uint32_t sigCount; const VkSemaphore* sigs;
};
struct VkPresentInfoKHR {
    int sType; const void* pNext; uint32_t waitCount; const VkSemaphore* waits;
    uint32_t scCount; const VkSwapchainKHR* scs; const uint32_t* indices; int* results;
};
struct VkSemaphoreCreateInfo { int sType; const void* pNext; VkFlags flags; };

// Minimal valid SPIR-V 1.0 GLCompute empty main()
static const uint32_t kMinimalSpirv[] = {
    0x07230203, 0x00010000, 0x00080001, 6, 0,
    (2 << 16) | 17, 1, // OpCapability Shader
    (3 << 16) | 14, 0, 1, // OpMemoryModel Logical GLSL450
    (5 << 16) | 15, 5, 4, 0x6E69616D, 0, // OpEntryPoint GLCompute %4 "main"
    (6 << 16) | 16, 4, 17, 1, 1, 1, // OpExecutionMode %4 LocalSize 1 1 1
    (2 << 16) | 19, 1, // OpTypeVoid %1
    (3 << 16) | 33, 2, 1, // OpTypeFunction %2 %1
    (5 << 16) | 54, 1, 4, 0, 2, // OpFunction %1 None %2 -> %4
    (2 << 16) | 248, 5, // OpLabel %5
    (1 << 16) | 253, // OpReturn
    (1 << 16) | 56 // OpFunctionEnd
};

static LRESULT CALLBACK VkWndProc(HWND h, UINT m, WPARAM w, LPARAM l) { return DefWindowProcW(h, m, w, l); }

int main() {
    HMODULE vk = LoadLibraryA("vulkan-1.dll");
    if (!vk) return 10;
    auto vkGetInstanceProcAddr = (PFN_vkVoidFunction(__stdcall*)(VkInstance, const char*))GetProcAddress(vk, "vkGetInstanceProcAddr");
    auto vkCreateInstance = (int(__stdcall*)(const VkInstanceCreateInfo*, const void*, VkInstance*))vkGetInstanceProcAddr(nullptr, "vkCreateInstance");

    const char* instExts[] = { "VK_KHR_surface", "VK_KHR_win32_surface" };
    VkApplicationInfo ai = { 0, nullptr, "RenderLabStandaloneVk", 1, "RenderLab", 1, (1u << 22) | (1u << 12) };
    VkInstanceCreateInfo ici = { 1, nullptr, 0, &ai, 0, nullptr, 2, instExts };
    VkInstance inst = nullptr;
    if (vkCreateInstance(&ici, nullptr, &inst) != 0) return 11;

    auto vkEnumPhys = (int(__stdcall*)(VkInstance, uint32_t*, VkPhysicalDevice*))vkGetInstanceProcAddr(inst, "vkEnumeratePhysicalDevices");
    auto vkCreateDevice = (int(__stdcall*)(VkPhysicalDevice, const VkDeviceCreateInfo*, const void*, VkDevice*))vkGetInstanceProcAddr(inst, "vkCreateDevice");
    auto vkCreateWin32SurfaceKHR = (int(__stdcall*)(VkInstance, const VkWin32SurfaceCreateInfoKHR*, const void*, VkSurfaceKHR*))vkGetInstanceProcAddr(inst, "vkCreateWin32SurfaceKHR");
    auto vkGetDeviceProcAddr = (PFN_vkVoidFunction(__stdcall*)(VkDevice, const char*))vkGetInstanceProcAddr(inst, "vkGetDeviceProcAddr");

    uint32_t physCount = 1;
    VkPhysicalDevice phys = nullptr;
    vkEnumPhys(inst, &physCount, &phys);
    if (!phys) return 12;

    float prio = 1.0f;
    VkDeviceQueueCreateInfo qci = { 2, nullptr, 0, 0, 1, &prio };
    const char* devExts[] = { "VK_KHR_swapchain" };
    VkDeviceCreateInfo dci = { 3, nullptr, 0, 1, &qci, 0, nullptr, 1, devExts, nullptr };
    VkDevice dev = nullptr;
    if (vkCreateDevice(phys, &dci, nullptr, &dev) != 0) return 13;

    auto vkGetDeviceQueue = (void(__stdcall*)(VkDevice, uint32_t, uint32_t, VkQueue*))vkGetDeviceProcAddr(dev, "vkGetDeviceQueue");
    auto vkCreateCommandPool = (int(__stdcall*)(VkDevice, const VkCommandPoolCreateInfo*, const void*, VkCommandPool*))vkGetDeviceProcAddr(dev, "vkCreateCommandPool");
    auto vkAllocateCommandBuffers = (int(__stdcall*)(VkDevice, const VkCommandBufferAllocateInfo*, VkCommandBuffer*))vkGetDeviceProcAddr(dev, "vkAllocateCommandBuffers");
    auto vkBeginCommandBuffer = (int(__stdcall*)(VkCommandBuffer, const VkCommandBufferBeginInfo*))vkGetDeviceProcAddr(dev, "vkBeginCommandBuffer");
    auto vkEndCommandBuffer = (int(__stdcall*)(VkCommandBuffer))vkGetDeviceProcAddr(dev, "vkEndCommandBuffer");
    auto vkCmdPipelineBarrier = (void(__stdcall*)(VkCommandBuffer, uint32_t, uint32_t, uint32_t, uint32_t, const void*, uint32_t, const void*, uint32_t, const void*))vkGetDeviceProcAddr(dev, "vkCmdPipelineBarrier");
    auto vkCmdDispatch = (void(__stdcall*)(VkCommandBuffer, uint32_t, uint32_t, uint32_t))vkGetDeviceProcAddr(dev, "vkCmdDispatch");
    auto vkCreateBuffer = (int(__stdcall*)(VkDevice, const VkBufferCreateInfo*, const void*, VkBuffer*))vkGetDeviceProcAddr(dev, "vkCreateBuffer");
    auto vkCreateShaderModule = (int(__stdcall*)(VkDevice, const VkShaderModuleCreateInfo*, const void*, VkShaderModule*))vkGetDeviceProcAddr(dev, "vkCreateShaderModule");
    auto vkCreatePipelineLayout = (int(__stdcall*)(VkDevice, const VkPipelineLayoutCreateInfo*, const void*, VkPipelineLayout*))vkGetDeviceProcAddr(dev, "vkCreatePipelineLayout");
    auto vkCreateComputePipelines = (int(__stdcall*)(VkDevice, uint64_t, uint32_t, const VkComputePipelineCreateInfo*, const void*, VkPipeline*))vkGetDeviceProcAddr(dev, "vkCreateComputePipelines");
    auto vkCmdBindPipeline = (void(__stdcall*)(VkCommandBuffer, int, VkPipeline))vkGetDeviceProcAddr(dev, "vkCmdBindPipeline");
    auto vkCreateSemaphore = (int(__stdcall*)(VkDevice, const VkSemaphoreCreateInfo*, const void*, VkSemaphore*))vkGetDeviceProcAddr(dev, "vkCreateSemaphore");
    auto vkCreateSwapchainKHR = (int(__stdcall*)(VkDevice, const VkSwapchainCreateInfoKHR*, const void*, VkSwapchainKHR*))vkGetDeviceProcAddr(dev, "vkCreateSwapchainKHR");
    auto vkAcquireNextImageKHR = (int(__stdcall*)(VkDevice, VkSwapchainKHR, uint64_t, VkSemaphore, VkFence, uint32_t*))vkGetDeviceProcAddr(dev, "vkAcquireNextImageKHR");
    auto vkQueueSubmit = (int(__stdcall*)(VkQueue, uint32_t, const VkSubmitInfo*, VkFence))vkGetDeviceProcAddr(dev, "vkQueueSubmit");
    auto vkQueuePresentKHR = (int(__stdcall*)(VkQueue, const VkPresentInfoKHR*))vkGetDeviceProcAddr(dev, "vkQueuePresentKHR");
    auto vkQueueWaitIdle = (int(__stdcall*)(VkQueue))vkGetDeviceProcAddr(dev, "vkQueueWaitIdle");

    VkQueue q = nullptr;
    vkGetDeviceQueue(dev, 0, 0, &q);

    WNDCLASSW wc = {}; wc.lpfnWndProc = VkWndProc; wc.lpszClassName = L"RenderLabStandaloneVk";
    RegisterClassW(&wc);
    HWND hwnd = CreateWindowExW(0, wc.lpszClassName, L"StandaloneVk", WS_OVERLAPPEDWINDOW, 0, 0, 64, 64, nullptr, nullptr, nullptr, nullptr);

    VkSurfaceKHR surface = 0;
    VkWin32SurfaceCreateInfoKHR sci = { 1000009000, nullptr, 0, GetModuleHandleW(nullptr), hwnd };
    int rSurf = vkCreateWin32SurfaceKHR(inst, &sci, nullptr, &surface);
    if (rSurf != 0) { fprintf(stderr, "rSurf=%d\n", rSurf); return 21; }

    auto vkGetPhysicalDeviceSurfaceSupportKHR = (int(__stdcall*)(VkPhysicalDevice, uint32_t, VkSurfaceKHR, VkBool32*))vkGetInstanceProcAddr(inst, "vkGetPhysicalDeviceSurfaceSupportKHR");
    VkBool32 supported = 0;
    if (vkGetPhysicalDeviceSurfaceSupportKHR) vkGetPhysicalDeviceSurfaceSupportKHR(phys, 0, surface, &supported);

    VkSwapchainCreateInfoKHR swci = {};
    swci.sType = 1000001000; swci.surface = surface; swci.minImageCount = 2;
    swci.imageFormat = 44; // VK_FORMAT_B8G8R8A8_UNORM
    swci.imageColorSpace = 0; swci.imageExtent = { 64, 64 }; swci.imageArrayLayers = 1;
    swci.imageUsage = 16; // VK_IMAGE_USAGE_COLOR_ATTACHMENT_BIT
    swci.imageSharingMode = 0; swci.preTransform = 1; swci.compositeAlpha = 1; swci.presentMode = 2; swci.clipped = 1;
    VkSwapchainKHR sc = 0;
    int scRes = vkCreateSwapchainKHR(dev, &swci, nullptr, &sc);
    if (scRes != 0) { fprintf(stderr, "scRes=%d sup=%u\n", scRes, supported); return 22; }

    VkBuffer buf = 0;
    VkBufferCreateInfo bci = { 12, nullptr, 0, 4096, 0x20 | 0x2, 0, 0, nullptr };
    vkCreateBuffer(dev, &bci, nullptr, &buf);

    VkShaderModule mod = 0;
    VkShaderModuleCreateInfo smci = { 16, nullptr, 0, sizeof(kMinimalSpirv), kMinimalSpirv };
    if (vkCreateShaderModule(dev, &smci, nullptr, &mod) != 0) return 26;

    VkPipelineLayout layout = 0;
    VkPipelineLayoutCreateInfo plci = { 30, nullptr, 0, 0, nullptr, 0, nullptr };
    if (vkCreatePipelineLayout(dev, &plci, nullptr, &layout) != 0) return 27;

    VkComputePipelineCreateInfo cpInfo = {};
    cpInfo.sType = 29;
    cpInfo.stage.sType = 18;
    cpInfo.stage.stage = 0x20; // VK_SHADER_STAGE_COMPUTE_BIT
    cpInfo.stage.module = mod;
    cpInfo.stage.pName = "main";
    cpInfo.layout = layout;
    VkPipeline pipe = 0;
    if (vkCreateComputePipelines(dev, 0, 1, &cpInfo, nullptr, &pipe) != 0) return 28;

    VkCommandPool pool = 0;
    VkCommandPoolCreateInfo cpci = { 39, nullptr, 0x2, 0 };
    vkCreateCommandPool(dev, &cpci, nullptr, &pool);
    VkCommandBuffer cb = nullptr;
    VkCommandBufferAllocateInfo cbai = { 40, nullptr, pool, 0, 1 };
    vkAllocateCommandBuffers(dev, &cbai, &cb);

    VkSemaphore sem = 0;
    VkSemaphoreCreateInfo semci = { 9, nullptr, 0 };
    vkCreateSemaphore(dev, &semci, nullptr, &sem);

    for (int f = 0; f < 300; ++f) {
        uint32_t imgIdx = 0;
        int acq = vkAcquireNextImageKHR(dev, sc, UINT64_MAX, sem, 0, &imgIdx);
        if (acq != 0) { fprintf(stderr, "acq=%d\n", acq); return 23; }
        VkCommandBufferBeginInfo bi = { 42, nullptr, 0, nullptr };
        vkBeginCommandBuffer(cb, &bi);
        vkCmdBindPipeline(cb, 1, pipe); // VK_PIPELINE_BIND_POINT_COMPUTE
        vkCmdPipelineBarrier(cb, 0x800, 0x800, 0, 0, nullptr, 0, nullptr, 0, nullptr);
        vkCmdDispatch(cb, 2, 1, 1);
        vkEndCommandBuffer(cb);

        uint32_t waitStage = 0x800;
        VkSubmitInfo si = { 4, nullptr, 1, &sem, &waitStage, 1, &cb, 0, nullptr };
        int sub = vkQueueSubmit(q, 1, &si, 0);
        if (sub != 0) { fprintf(stderr, "sub=%d\n", sub); return 24; }

        VkPresentInfoKHR pi = { 1000001001, nullptr, 0, nullptr, 1, &sc, &imgIdx, nullptr };
        int pr = vkQueuePresentKHR(q, &pi);
        if (pr != 0 && pr != 1000001003) { fprintf(stderr, "pr=%d\n", pr); return 25; }
        vkQueueWaitIdle(q);
        Sleep(16);
    }
    DestroyWindow(hwnd);
    return 0;
}
"#;

struct KillChild(Child);
impl Drop for KillChild {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn wait_for_capture(pid: u32, trigger: bool) -> (live_capture::CaptureSessionStatus, PathBuf) {
    let deadline = Instant::now() + Duration::from_secs(12);
    let mut armed_sent = !trigger;
    while Instant::now() < deadline {
        let st = live_capture::poll_status(pid);
        if !armed_sent && st.present_count >= 4 {
            live_capture::trigger_capture(pid).expect("trigger capture");
            armed_sent = true;
        }
        if let Some(ref p) = st.last_capture_path {
            let pb = PathBuf::from(p);
            if pb.is_file() {
                return (st, pb);
            }
        }
        std::thread::sleep(Duration::from_millis(40));
    }
    let last = live_capture::poll_status(pid);
    panic!("Timed out waiting for live capture from PID {pid}. Last status: {last:?}");
}

#[test]
fn standalone_d3d12_launch_and_attach_live_capture() {
    if std::env::var_os("CI").is_some() {
        eprintln!("Skipping physical-GPU D3D12 live capture test on headless CI.");
        return;
    }
    ensure_hook_dll_built();
    let Some(vcvars) = find_vcvars64() else {
        eprintln!("Skipping MSVC live capture test: vcvars64.bat missing.");
        return;
    };

    let tmp = tempfile::tempdir().unwrap();
    let src = tmp.path().join("standalone_d3d12.cpp");
    let exe = tmp.path().join("standalone_d3d12.exe");
    let cap_dir = tmp.path().join("captures");
    std::fs::write(&src, STANDALONE_D3D12_CPP).unwrap();
    compile_msvc_cpp(
        &vcvars,
        &src,
        &exe,
        "d3d12.lib dxgi.lib d3dcompiler.lib user32.lib",
    );

    // Static probe confirms D3D12 + DXGI before launch.
    let probe = binary::quick_probe(&exe).expect("quick_probe");
    assert!(probe.is_64bit);
    assert!(probe.detected_apis.contains(&"D3D12".to_owned()));

    // 1. Launch-through-RenderLab D3D12 capture
    let started = live_capture::launch_and_arm(&live_capture::SessionLaunchRequest {
        host_exe: exe.to_string_lossy().into_owned(),
        args: String::new(),
        working_dir: tmp.path().to_string_lossy().into_owned(),
        guest_exe: None,
        output_dir: cap_dir.to_string_lossy().into_owned(),
        backend_mode: "d3d12".into(),
        hotkey: "F11".into(),
        max_commands: 100_000,
        max_tracked_objects: 250_000,
    })
    .expect("launch_and_arm d3d12");

    let (st, rlc_path) = wait_for_capture(started.pid, true);
    let _ = live_capture::stop_session(started.pid, true);
    assert_eq!(st.active_backend, "D3D12");

    let report = analysis::analyze(&rlc_path, None).expect("valid launched d3d12 .rlc");
    assert_eq!(report.metadata.graphics_api, "D3D12");
    assert!(!report.queues.is_empty(), "expected queues");
    assert!(!report.pipelines.is_empty(), "expected PSOs");
    assert!(
        report.pipelines.iter().any(|p| !p.shader_hashes.is_empty()),
        "expected shader hashes in PSO"
    );
    let frame = report.frame.as_ref().expect("captured frame");
    assert!(
        frame
            .commands
            .iter()
            .any(|c| c.kind == CommandKind::Dispatch)
    );
    assert!(frame.commands.iter().any(|c| c.kind == CommandKind::Draw));
    assert!(
        frame
            .commands
            .iter()
            .any(|c| c.kind == CommandKind::Barrier)
    );
    assert!(frame.commands.iter().any(|c| c.kind == CommandKind::Copy));
    assert!(
        frame
            .commands
            .iter()
            .any(|c| c.kind == CommandKind::Present)
    );

    // 2. Attach to already-running standalone D3D12 process
    let child = Command::new(&exe)
        .current_dir(tmp.path())
        .spawn()
        .expect("spawn external d3d12");
    let pid = child.id();
    let _guard = KillChild(child);

    let mut attach_ready = None;
    for _ in 0..40 {
        std::thread::sleep(Duration::from_millis(100));
        let procs = live_capture::list_processes().expect("list_processes");
        if let Some(p) = procs.into_iter().find(|p| p.pid == pid)
            && p.detected_apis.iter().any(|a| a == "D3D12")
        {
            attach_ready = Some(p);
            break;
        }
    }
    let pinfo = attach_ready.expect("running standalone_d3d12.exe detected with D3D12");
    assert!(
        pinfo.attach_supported,
        "expected attach supported: {}",
        pinfo.attach_reason
    );

    let att = live_capture::attach_process(&live_capture::SessionAttachRequest {
        pid,
        guest_exe: None,
        output_dir: cap_dir.to_string_lossy().into_owned(),
        backend_mode: "d3d12".into(),
        hotkey: "F11".into(),
        max_commands: 100_000,
        max_tracked_objects: 250_000,
    })
    .expect("attach_process d3d12");

    let (_st2, rlc_attach) = wait_for_capture(att.pid, true);
    let att_report = analysis::analyze(&rlc_attach, None).expect("valid attached d3d12 .rlc");
    assert!(
        !att_report.metadata.omitted.is_empty(),
        "attach capture should declare mid-run omissions"
    );
    let att_frame = att_report.frame.as_ref().expect("attached frame");
    assert!(
        att_frame
            .commands
            .iter()
            .any(|c| c.kind == CommandKind::Dispatch)
    );
    assert!(
        att_frame
            .commands
            .iter()
            .any(|c| c.kind == CommandKind::Draw)
    );
}

#[test]
fn standalone_vulkan_explicit_layer_live_capture() {
    if std::env::var_os("CI").is_some() {
        eprintln!("Skipping physical-GPU Vulkan live capture test on headless CI.");
        return;
    }
    ensure_hook_dll_built();
    let Some(vcvars) = find_vcvars64() else {
        eprintln!("Skipping MSVC Vulkan capture test: vcvars64.bat missing.");
        return;
    };

    let tmp = tempfile::tempdir().unwrap();
    let src = tmp.path().join("standalone_vk.cpp");
    let exe = tmp.path().join("standalone_vk.exe");
    let cap_dir = tmp.path().join("vk_captures");
    std::fs::write(&src, STANDALONE_VULKAN_CPP).unwrap();
    compile_msvc_cpp(&vcvars, &src, &exe, "user32.lib");

    let started = live_capture::launch_and_arm(&live_capture::SessionLaunchRequest {
        host_exe: exe.to_string_lossy().into_owned(),
        args: String::new(),
        working_dir: tmp.path().to_string_lossy().into_owned(),
        guest_exe: None,
        output_dir: cap_dir.to_string_lossy().into_owned(),
        backend_mode: "vulkan".into(),
        hotkey: "F11".into(),
        max_commands: 100_000,
        max_tracked_objects: 250_000,
    })
    .expect("launch_and_arm vulkan");

    let (st, rlc_path) = wait_for_capture(started.pid, true);
    let _ = live_capture::stop_session(started.pid, true);
    assert_eq!(st.active_backend, "Vulkan");

    let report = analysis::analyze(&rlc_path, None).expect("valid vulkan .rlc");
    assert_eq!(report.metadata.graphics_api, "Vulkan");
    assert!(!report.queues.is_empty(), "expected VkQueue");
    assert!(!report.pipelines.is_empty(), "expected VkPipeline");
    assert!(
        report.pipelines.iter().any(|p| !p.shader_hashes.is_empty()),
        "expected SPIR-V shader hash in VkPipeline"
    );
    let frame = report.frame.as_ref().expect("vulkan frame");
    assert!(
        frame
            .commands
            .iter()
            .any(|c| c.kind == CommandKind::Dispatch)
    );
    assert!(
        frame
            .commands
            .iter()
            .any(|c| c.kind == CommandKind::Barrier)
    );
    assert!(
        frame
            .commands
            .iter()
            .any(|c| c.kind == CommandKind::Present)
    );
}

#[test]
fn settings_and_mcp_snippet_roundtrip() {
    let s = settings::AppSettings {
        capture_hotkey: "F12".into(),
        mcp_protocol_version: "2025-11-25".into(),
        ..Default::default()
    };
    let snippet = settings::mcp_snippet(&s, Some(Path::new("C:/captures/frame1.rlc")));
    let parsed: serde_json::Value = serde_json::from_str(&snippet).unwrap();
    assert!(
        parsed["mcpServers"]["renderlab"]["args"]
            .to_string()
            .contains("frame1.rlc")
    );
}
