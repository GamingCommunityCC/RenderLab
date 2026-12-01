# RenderLab

RenderLab is a local graphics reverse-engineering workbench combining static binary inspection with generic live frame capture (D3D12 & Vulkan) into versioned `.rlc` captures.

**Workspaces:**
- **1 Architecture**: Static PE32/PE32+/ELF inspection on disk (`renderlab static`, `renderlab research`), graphics API references, call edges, disassembly, and embedded DXBC shader candidates without launching executables.
- **2 Capture game**: Runtime-independent live capture launcher and process attacher supporting **D3D12** (`renderlab_capture.dll` COM vtable + API hooks) and **Vulkan** (`VK_LAYER_RENDERLAB_capture`), separate host/guest selection (`game_scarlett_master.exe`), clear API/attach diagnostics, one-frame capture trigger (`F11` / UI button), and automatic `.rlc` opening.
- **3 Runtime captures**: Command dependency graph, frame/queue timeline, resource bindings, pipeline/shader hashes, barriers, fences, and declared omissions.
- **4 Frame comparison**: Cross-capture pass/digest comparison using guest executable SHA-256 and command matching.
- **5 Settings & MCP**: Persistent settings (`%LOCALAPPDATA%\RenderLab\settings.json`), capture hotkeys/budgets/theme switcher (ShaderLab Dark, Teal Dark, Light), and interactive stdio MCP server setup + live handshake verification.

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
