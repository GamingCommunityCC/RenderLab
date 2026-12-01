# Generic Live Capture Architecture (D3D12 & Vulkan)

RenderLab supports runtime-independent one-frame capture on Windows x86-64 without patching game binaries or third-party translation ports.

## Backends

| Backend | Delivery Mechanism | Launch Mode | Attach Mode | Captured Events |
| --- | --- | --- | --- | --- |
| **D3D12** | `renderlab_capture.dll` (`crates/capture-hook`) via safe EntryPoint spin-wait loader + `iced-x86` trampoline & COM VTable hooks | Full support (`D3D12CreateDevice`, `CreateDXGIFactory*`, dynamic `LoadLibraryW`) | Supported on accessible running x64 D3D12 processes (pre-attach resources/PSOs flagged in `metadata.omitted`) | `BeginFrame`/`EndFrame`, `Present`/`Present1`, Queues (`Graphics`/`Compute`/`Copy`), `ResourceCreate`/`Destroy`, `Pipeline` + shader SHA-256, `DrawInstanced`, `DrawIndexedInstanced`, `ExecuteIndirect`, `Dispatch`, `DispatchRays`, `BuildRaytracingAccelerationStructure`, `Copy*`, `ResourceBarrier`/`Barrier`, `FenceSignal`/`FenceWait` |
| **Vulkan** | `renderlab_capture.dll` acting as `VK_LAYER_RENDERLAB_capture` via `VK_LAYER_PATH` + `VK_INSTANCE_LAYERS` | Full support via Vulkan Loader Layer Interface v2 | Explicitly reports unavailable if `VkInstance` initialized without layer; offers pre-filled **Launch** | `BeginFrame`/`EndFrame`, `vkQueuePresentKHR`, `VkQueue`, `VkBuffer`/`VkImage`, `VkShaderModule` SPIR-V SHA-256 + Pipelines, `vkCmdDraw*`, `vkCmdDispatch*`, `vkCmdCopy*`, `vkCmdPipelineBarrier*`, `vkQueueSubmit*`, semaphores |
| **D3D11 / OpenGL / Protected** | Module/process probe | Not supported | Explicitly reports detected API or privilege boundary reason | None (non-invasive detection only) |

## Host vs Guest Separation
- **Host Executable**: The process that owns the graphics device, swapchain, and queues (e.g., standalone D3D12/Vulkan apps or external runtime hosts).
- **Guest Executable** *(optional)*: Identifies the guest title binary (`game_scarlett_master.exe`) for static SHA-256 recording (`metadata.guest_sha256`) and static correlation without requiring host edits or fabricated `GuestLink` records.

## Session Control & Bounded Guarantees
- Control & status IPC lives in `%LOCALAPPDATA%\RenderLab\sessions\pid_<PID>\` alongside Win32 named event `Local\RenderLabTrigger_<PID>`.
- Configurable hotkey (default `F11`) or UI **"Capture 1 Frame"** button arms the next `[Present N .. Present N+1]` window cleanly.
- Bounded by `max_frame_commands` (default `100,000`) and `max_tracked_objects` (default `250,000`); any dropped commands or omitted pre-attach registrations are declared in `metadata.omitted`.
- Captures publish atomically via temporary file rename to valid `.rlc` v1 archives (not PIX `.wpix` alone).

## CLI Subcommands

```powershell
renderlab probe path\to\host.exe
renderlab processes
renderlab capture-launch path\to\host.exe --args "..." --workdir "..." --guest path\to\game_scarlett_master.exe --backend auto --hotkey F11
renderlab capture-trigger <PID>
renderlab capture-status <PID>
```
