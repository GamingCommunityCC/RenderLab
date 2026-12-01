
# Static research workflow

Open the desktop and choose **Analyze executable**. Select a PE executable or DLL for the x64 graphics workflow. RenderLab reads it from disk without starting it. The Architecture workspace opens with detected graphics API families. Choose a family, search by hexadecimal RVA, or switch to **All functions**. Select a row to see instructions, reference sites, callers, and any direct references to discovered shader containers.

Use **Save project** to create a local static .rlab archive, or **Open project** to reopen an existing one without decoding the entire binary again. The archive stores evidence and a path to the source file. It contains no copy of the binary and no extracted shader bytes. Assembly requires the original file and checks its SHA-256 before decoding it.

## CLI

    renderlab research program.exe analysis.rlab
    renderlab functions analysis.rlab --family Direct3D
    renderlab functions analysis.rlab --rva 0x1234
    renderlab function analysis.rlab 0x1234

The function command expects an indexed function start RVA. The functions command accepts a hexadecimal substring and pages in groups of 100. Use --code-mib with research to adjust the instruction scanning budget, up to 256 MiB.

## Evidence and bounds

- Function ranges come from valid, file-backed x64 PE unwind records. The project keeps all discovered unique starts within the 1.25 million entry budget. Leaf functions and code outside those ranges may be missing.
- A graphics IAT reference records the instruction and import slot. A direct caller edge records a decoded branch target. Research follows two caller levels from graphics import references. API families are groups of observed import evidence.
- Embedded DXBC candidates are checked structurally and hashed. The lightweight CPU-to-shader pass reports RIP-relative operands that point exactly at a mapped candidate's first byte. Indirect shader tables and pointers propagated through registers remain unresolved.
- The assembly inspector decodes up to 512 instructions and 8 KiB per function. It renders Intel syntax and labels addresses as RVAs.
- The project archive is a versioned SQLite snapshot. The desktop builds and queries a bounded in-memory function index from that snapshot. Incremental checkpoints, Ghidra imports, pseudocode, P-code data flow, structure recovery, and a hierarchical architecture graph are future work.

## Runtime traces

A .rlc is a RenderLab capture produced by the instrumentation library or the CLI fixtures. It is not a game file and is optional for static research. For a demo, choose **Runtime captures → Save sample .rlc** or run renderlab fixture sample.rlc. For a real D3D12 capture of the built-in test workload, run renderlab capture-d3d12 hardware.rlc. A real game capture requires an instrumented runtime that emits RenderLab events.
