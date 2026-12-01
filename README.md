# RenderLab

RenderLab is a local graphics reverse-engineering workbench combining static binary inspection with generic live frame capture (D3D12 & Vulkan) into versioned `.rlc` captures.

**Workspaces:**
- **Architecture** inspects graphics-related code in an executable.
- **Live capture** records a frame from a supported host.
- **Frame explorer** shows draws and other commands, their dependencies, and queue timing.
- **Compare** puts matched commands and observed output differences side by side.
- **Settings** configures capture defaults and MCP.

## Build and run

The CLI builds on Windows and Linux. The desktop workbench and live Windows capture hook target Windows x86-64. Build from the repository root with Rust stable and Node 24:

```powershell
npm --prefix desktop ci
npm --prefix desktop run build
cargo build --locked --workspace --release
cargo test --locked --workspace
```

Outputs in `target/release/`:
- `renderlab.exe` (CLI + MCP stdio server)
- `renderlab-desktop.exe` (Desktop GUI)
- `renderlab_capture.dll` (Generic D3D12 hook + Vulkan explicit capture layer)

Double-click `target/release/renderlab-desktop.exe` to open the GUI. A GitHub
source ZIP contains source files. For a ready-to-run Windows build, download
**RenderLab-Windows-x64** from a successful [CI run](https://github.com/GamingCommunityCC/RenderLab/actions/workflows/ci.yml),
extract all three files together, and open `renderlab-desktop.exe`.
The Windows desktop requires WebView2.

## Inspect and compare frames

1. Open a capture or select **Explore a sample frame** on the home screen.
2. Select a command to see its trace pseudocode, recorded fence waits, pipeline,
   and resources. The frame graph shows command order on queue lanes. Drag empty
   space to pan, scroll to zoom, and drag nodes to reposition them. Use **Fit frame**
   for an overview or **Find selection** to center an inspected command. Resize panels
   by dragging the dividers, or choose **Expand** for a larger canvas. **GPU timeline**
   shows timed work on each queue.
3. Choose **Compare with…** to select a candidate against the current frame.
   Click a matched command for side-by-side pseudocode, or enable **Timing
   changes only** to show pairs with measured timing differences. **Compare →
   Try sample comparison** loads two authored frames with a deliberate change.

Trace pseudocode summarizes recorded operations. Shader hashes identify recorded
shaders, while shaders and parameters absent from the capture remain unavailable.
Queue gap is the measured interval between immediately adjacent captured commands
with timestamps on the same queue and clock. Recorded fence waits show the
requested value and any resolved signaling command. Their duration remains unknown.
The GPU timeline uses a separate time origin for each queue.

Comparison uses shared guest operation IDs, unique labels and command types, or
position in identical command sequences on uniquely identified queues. Queue
sequence matches indicate the same recorded order. Output comparison requires
comparable recorded digests.

## CLI workflows

```powershell
# Static inspection & live capture workflows
renderlab probe path\to\host.exe
renderlab processes
renderlab capture-launch path\to\host.exe --guest path\to\game_scarlett_master.exe --backend auto --hotkey F11
renderlab capture-trigger <PID>
renderlab capture-status <PID>

# Offline RLC analysis, comparison, projects & MCP
renderlab static path\to\binary.exe --json
renderlab analyze trace.rlc --frame 1
renderlab compare left.rlc right.rlc
renderlab validate trace.rlc
renderlab mcp trace.rlc --frame 1
```

## Capabilities

| Workstream | Current support |
| --- | --- |
| Static analysis | PE32/PE32+ and supported ELF metadata, SHA-256, imports/exports, x64 unwind + `iced-x86` graphics references/callers, embedded DXBC candidates. |
| Live capture (D3D12) | Generic Launch + Attach backends (`renderlab_capture.dll`), Present frame boundaries, queues, PSOs + shader SHA-256, draws, dispatches, raytracing, copies, barriers, fences. |
| Live capture (Vulkan) | Separate explicit layer backend (`VK_LAYER_RENDERLAB_capture`) via `VK_LAYER_PATH` + `VK_INSTANCE_LAYERS`, queues, buffers/images, SPIR-V hashes, draws, dispatches, barriers, submits, `vkQueuePresentKHR`. |
| Capture format | Versioned chunked `.rlc`, Zstandard compression, CRC32 validation, bounded budgets, atomic write, declared omissions. |
| Desktop & Settings | ShaderLab-inspired dark workbench, live session controls, host/guest separation, Settings page, and stdio MCP config/verification. |
| Agents (MCP) | Read-only stdio MCP server (`2025-11-25`) exposing overview, paged frames/commands, dependency inspector, and critical path estimates. |

## Documentation

- [Generic live capture guide (D3D12 & Vulkan)](docs/LIVE_CAPTURE.md)
- [Capture format and instrumentation contract](docs/CAPTURE_FORMAT.md)
- [Static research workflow](docs/STATIC_RESEARCH.md)
- [Local MCP configuration and tool schemas](docs/MCP.md)
- [Verification, benchmarks, and limitations](docs/VALIDATION.md)

Use synthetic fixtures or standalone test apps for public examples. Keep proprietary game executables, extracted assets, and private captures out of Git.

GPL-3.0-or-later. See [LICENSE](LICENSE).
