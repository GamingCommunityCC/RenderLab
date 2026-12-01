
# RenderLab

RenderLab is a local graphics reverse-engineering workbench. Its primary workflow opens a compiled executable, indexes CPU functions, and connects them to graphics imports, caller evidence, and embedded shader candidates. Runtime captures remain available in a separate workspace.

**Start with Analyze executable.** You do not need an RLC file for this workflow. See [Static research](docs/STATIC_RESEARCH.md) for the function inspector, saved projects, and ways to generate an RLC.

## Build and run

The CLI builds on Windows and Linux. The desktop currently targets Windows with WebView2. Build from the repository root with Rust stable and Node 24.

    npm --prefix desktop ci
    npm --prefix desktop run build
    cargo build --locked --workspace --release
    cargo test --locked --workspace

The executables are target/release/renderlab and target/release/renderlab-desktop, with an .exe suffix on Windows. The desktop opens in Architecture. Use Runtime captures to open or generate an RLC. Both workspaces use the same Rust engine as the CLI.

## Analysis workflows

    renderlab static path/to/binary.exe --json
    renderlab fixture left.rlc
    renderlab fixture right.rlc --alternate
    renderlab analyze left.rlc --frame 1
    renderlab compare left.rlc right.rlc
    renderlab profile left.rlc
    renderlab validate left.rlc
    renderlab export left.rlc --format dot > frame.dot
    renderlab export left.rlc --format chrome-trace > cpu-trace.json
    renderlab init research.rlab
    renderlab import left.rlc --project research.rlab
    renderlab list research.rlab --capture 1
    renderlab mcp left.rlc --frame 1

On Windows, run an opt-in D3D12 test on a physical adapter.

    renderlab capture-d3d12 hardware.rlc
    renderlab analyze hardware.rlc --json

The hardware fixture uploads data on a copy queue, waits on that queue from a direct queue, runs a compute shader, and reads back and verifies all 1,024 results. It captures the actual dispatch and readback GPU timestamps. It executes only its own bounded workload.

## Capabilities

| Workstream | Current support |
| --- | --- |
| Static analysis | PE32/PE32+ and supported ELF metadata, SHA-256, imports/exports, symbols, and structurally checked embedded DXBC candidates. The PE x64 pass uses unwind ranges and iced-x86 for graphics IAT references and candidate direct callers. |
| Capture | Versioned chunked RLC, Zstandard compression, CRC validation, bounded streaming read/write, and atomic publication. |
| Runtime | Verified D3D12 capture from an explicitly instrumented synthetic workload. Additional producers can record the same events using the capture library. |
| Frame analysis | Command and queue inspection, observed fence and submission dependencies, inferred resource producers, resource lifetimes, logical copy bytes, and per-queue GPU timings. |
| Cross-runtime comparison | Match comparable snapshots using guest executable SHA-256 and guest operation IDs, with a unique command label fallback. |
| Desktop | Tauri and TypeScript frame explorer, command inspector, dependency graph, per-queue timing lanes, binary scan, and comparison. |
| Projects and agents | SQLite capture and frame metadata index and a bounded read-only MCP stdio server. |

## Development

- [Capture format and instrumentation contract](docs/CAPTURE_FORMAT.md)
- [Local MCP configuration and tool schemas](docs/MCP.md)
- [Verification, benchmarks, and limitations](docs/VALIDATION.md)

Use synthetic fixtures for tests and public examples. Keep game executables, extracted assets, private traces, and runtime credentials outside Git. Run formatting, Clippy, tests, and the frontend build before sending changes.

GPL-3.0-or-later. See [LICENSE](LICENSE).
