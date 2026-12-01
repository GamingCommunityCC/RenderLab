
# RLC version 1

RLC records a trace produced by an explicitly instrumented application or translation runtime. The header records the application, producing adapter, graphics API, optional adapter name, optional guest executable SHA-256, and declared capture omissions. Resource, queue, pipeline, and command identifiers are producer-assigned. Use a unique resource identifier across the capture even when an address or allocation is reused. Command identifiers must be unique within a frame.

## Wire format

Fixed-width values use little-endian order. Postcard encodes typed metadata and events. Schema order and enum discriminants are defined in the versioned types in crates/core/src/capture.rs.

| Part | Encoding |
| --- | --- |
| Magic | Eight bytes, 52 4C 43 1A 0D 0A 00 00 |
| Version | u16, currently 1 |
| Metadata | u32 byte count, u32 CRC32, then the Postcard Metadata record |
| Repeating chunks | u32 stored size, u32 raw size, u32 CRC32 of uncompressed data, then the bytes |
| Chunk records | Repeated u32 event size followed by a Postcard Event |
| Footer | Three zero u32 values followed by a u64 event count. EOF must follow. |

A chunk is uncompressed if stored size equals raw size. A smaller stored size signals a standalone Zstandard frame. Raw chunks are at most 1 MiB and records at most 128 KiB. Readers enforce size, decompression size, CRC, footer and record limits. Writers flush to a temporary file and publish only completed traces. The reader streams chunks sequentially. There is currently no on-disk seek table or recovery of an interrupted write.

## Instrumentation contract

1. Give each queue a stable ID and declare its kind before recording commands. Capture command records in their submission order on each queue. Explicit signal/wait events are recorded after the corresponding API call succeeds.
2. Emit resource lifetime events when possible. A missing lifetime is diagnostic evidence about the capture. A GPU address is insufficient to identify a resource across lifetimes.
3. Bracket logical frames with BeginFrame and EndFrame. Frames may contain work on multiple queues. Host CPU timestamps are monotonic within a clock domain and use nanoseconds. GPU timings retain start tick, end tick and that queue's frequency. Different queue clocks remain separate without explicit clock calibration.
4. Record resource reads and writes wherever the producer can establish them. RenderLab adds a candidate producer edge from the last recorded writer to the reader. These edges are hypotheses and do not establish synchronization.
5. Associate SnapshotDigest with the command that produced the observed output and use SHA-256 of a documented, comparable byte representation. Digests do not embed bytes and can be compared only when the producer chose the same format, size and layout.
6. For translations, set guest_sha256 to the hash of the analyzed executable. Emit a GuestLink per guest-to-host pair. A command may have several guest origins and each guest origin may map to several commands. A guest key should be stable across both adapters and meaningful for a particular operation or pass.

A producer can use renderlab_core::capture::Writer or capture::write_file directly. See the authored examples in crates/core/src/sample.rs and the D3D12 instrumentation in crates/cli/src/d3d12.rs. The API accepts native, host-only and guest+host traces through the same format. Capture hooks and any native command recording stay in the producer's process. RenderLab reads completed traces offline.

## Dependency and comparison evidence

Queue ordering comes from the declared submission sequence. A fence wait can resolve to a captured signal with a matching or greater value only if a preceding command on the signaling queue is available. The current analyzer assumes captured signal values for a fence monotonically increase. Cross-frame and CPU-signaled synchronization may remain unresolved.

The critical-path report uses measured command times along explicit queue and fence edges. The report represents captured work and excludes unobserved timing, dependency latency, and clock-domain offsets. It can return missing timing or a cycle instead of an estimate.

Comparison uses unambiguous guest keys when both captures match by executable SHA-256. Unique command labels serve as a fallback. Resource labels and matching byte counts identify comparable digests. The first difference is the earliest observed mismatch in the left trace. A digest mismatch at a downstream pass can reflect an earlier unrecorded difference.
