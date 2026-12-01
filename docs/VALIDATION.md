
# Verification and remaining work

## Reproduce the checks

    npm --prefix desktop ci
    npm --prefix desktop run build
    npm --prefix desktop audit --audit-level=high
    cargo fmt --all -- --check
    cargo clippy --locked --workspace --all-targets -- -D warnings
    cargo test --locked --workspace
    cargo build --locked --workspace --release

The regression suite exercises multi-chunk round trips, malformed and truncated captures, project transaction behavior, timestamp validation, synthetic cross-runtime comparison, real PE import metadata, and the MCP stdio handshake. The desktop was opened in the bundled release build and loaded the generated sample into the frame table, inspector, dependency graph, and timeline.

Physical hardware execution is separate from CI. On Windows 10 19045 with a GeForce RTX 4070 SUPER and driver 621.40, the D3D12 fixture readback matched all 1,024 CPU-reference words. The capture records copy-queue submission, a fence and direct-queue wait, a compute dispatch, and a readback copy. GPU timestamp intervals are captured for the dispatch and readback copy. The upload timing is unavailable in this fixture.

## Benchmark procedure

    renderlab benchmark million.rlc --frames 5000 --commands-per-frame 200

Use a fresh output path for each run. The generator writes 1,010,001 events across 5,000 frames. Command labels repeat deliberately. The analysis validates the entire stream and constructs the graph for the first frame. The first read immediately follows the write. It does not represent a cold cache. The second read is a warm repeat. Reported times exclude process startup and CLI argument parsing. This benchmark measures metadata throughput rather than hardware execution, desktop frame rate, or the costs of decoding full snapshots.

Release measurement on Intel Core i5-14600KF, 32 GB RAM, Windows 10 19045, and Rust 1.98.1.

| Metric | Measurement |
| --- | ---: |
| Compressed file | 1,748,999 bytes |
| Generate and write | 82.3 ms |
| First analysis after writing | 84.5 ms |
| Warm repeat analysis | 84.7 ms |

One run was recorded. No UI, shader, or game performance claim follows from it.

## Boundaries and next work

| Area | Remaining work |
| --- | --- |
| Static analysis | Raw instruction regions, richer ELF analysis, relocations and strings, Ghidra imports, indirect call recovery, and stronger subsystem classification. The current PE x64 pass uses linear decoding of file-backed unwind ranges and labels matches as candidates. |
| Runtime | General instrumentation helpers for D3D12 producers, Vulkan instrumentation, descriptor and barrier detail, heap and residency events, clock calibration, and independent comparison to PIX or RenderDoc. The current hardware producer is an explicitly integrated copy/compute workload. |
| Analysis | Native and imported capture adapters, full resource snapshots, texture and geometry viewers, graphics-API pipeline decoding, shader export to ShaderLab, DXR/BVH analysis, DRED imports, workload replay, and optimization simulation. |
| Data | Indexed/random-access capture chunks, interrupted write recovery, advanced queries, and a dedicated cancellation API. Projects index metadata and retain paths to local traces. |
| Desktop | The dependency graph uses a full-frame queue overview and viewport-limited drawing when zoomed in. GPU timelines and comparison tables use paged data. Installer packaging and measured interactive performance targets remain open. |
| Integrations | The capture producer API and read-only MCP are available. General-purpose plugin isolation, proprietary capture import, and end-to-end integrations with named compatibility runtimes remain open. |

The frame comparator uses metadata and output digests provided by the producer. Matching executable hashes identify the declared guest build. They do not authenticate the trace or prove that a digest used an equivalent resource layout.
