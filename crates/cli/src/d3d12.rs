use renderlab_core::capture::{
    self, Access, AccessMode, CommandKind, Event, Metadata, Payload, QueueKind, Timestamps,
};
use renderlab_core::{Error, Result};
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::mem::ManuallyDrop;
use std::path::Path;
use std::time::Instant;
use windows::Win32::Foundation::{CloseHandle, WAIT_OBJECT_0};
use windows::Win32::Graphics::Direct3D::{D3D_FEATURE_LEVEL_11_0, Fxc::D3DCompile, ID3DBlob};
use windows::Win32::Graphics::Direct3D12::*;
use windows::Win32::Graphics::Dxgi::Common::{DXGI_FORMAT_UNKNOWN, DXGI_SAMPLE_DESC};
use windows::Win32::Graphics::Dxgi::{
    CreateDXGIFactory1, DXGI_ADAPTER_FLAG_SOFTWARE, DXGI_ERROR_NOT_FOUND, IDXGIFactory1,
};
use windows::Win32::System::Threading::{CreateEventW, WaitForSingleObject};
use windows::core::{Interface, PCSTR, s};

const WORDS: usize = 1024;
const BYTES: u64 = (WORDS * size_of::<u32>()) as u64;
const SOURCE: &[u8] = b"
RWStructuredBuffer<uint> values : register(u0);
[numthreads(64, 1, 1)]
void Main(uint3 id : SV_DispatchThreadID) {
    values[id.x] = (values[id.x] ^ 0x531fe08bu) + id.x;
}";

#[derive(Serialize)]
pub struct Run {
    adapter: String,
    compared_words: usize,
    output_sha256: String,
    copy_gpu_ns: u64,
    compute_gpu_ns: u64,
}

pub fn capture(path: &Path) -> Result<Run> {
    if path.exists() {
        return Err(Error::Invalid("capture output already exists".into()));
    }
    // The program executes only its authored bounded fixture. No binary or shader is loaded from the user.
    let (run, metadata, events) = unsafe { execute() }?;
    capture::write_file(path, &metadata, |writer| {
        for event in &events {
            writer.event(event)?;
        }
        Ok(())
    })?;
    Ok(run)
}

fn note(events: &mut Vec<Event>, start: Instant, payload: Payload) {
    events.push(Event {
        cpu_ns: Some(start.elapsed().as_nanos().min(u128::from(u64::MAX)) as u64),
        cpu_thread: Some(1),
        payload,
    });
}

unsafe fn execute() -> Result<(Run, Metadata, Vec<Event>)> {
    unsafe {
        let start = Instant::now();
        let mut events = Vec::new();
        let (adapter, device) = device()?;
        let copy_queue = queue(&device, D3D12_COMMAND_LIST_TYPE_COPY)?;
        note(
            &mut events,
            start,
            Payload::Queue {
                id: 1,
                kind: QueueKind::Copy,
                label: "Upload queue".into(),
            },
        );
        let direct = queue(&device, D3D12_COMMAND_LIST_TYPE_DIRECT)?;
        note(
            &mut events,
            start,
            Payload::Queue {
                id: 2,
                kind: QueueKind::Graphics,
                label: "Direct queue".into(),
            },
        );

        let upload = buffer(
            &device,
            BYTES,
            D3D12_HEAP_TYPE_UPLOAD,
            D3D12_RESOURCE_STATE_GENERIC_READ,
            D3D12_RESOURCE_FLAG_NONE,
        )?;
        note(
            &mut events,
            start,
            Payload::ResourceCreate {
                id: 10,
                label: "Upload buffer".into(),
                kind: "upload".into(),
                bytes: Some(BYTES),
            },
        );
        let work = buffer(
            &device,
            BYTES,
            D3D12_HEAP_TYPE_DEFAULT,
            D3D12_RESOURCE_STATE_COMMON,
            D3D12_RESOURCE_FLAG_ALLOW_UNORDERED_ACCESS,
        )?;
        note(
            &mut events,
            start,
            Payload::ResourceCreate {
                id: 11,
                label: "Compute UAV".into(),
                kind: "buffer".into(),
                bytes: Some(BYTES),
            },
        );
        let output = buffer(
            &device,
            BYTES + 32,
            D3D12_HEAP_TYPE_READBACK,
            D3D12_RESOURCE_STATE_COPY_DEST,
            D3D12_RESOURCE_FLAG_NONE,
        )?;
        note(
            &mut events,
            start,
            Payload::ResourceCreate {
                id: 12,
                label: "Output and query readback".into(),
                kind: "readback".into(),
                bytes: Some(BYTES + 32),
            },
        );

        let original: [u32; WORDS] = std::array::from_fn(|i| (i as u32).wrapping_mul(0x9e37_79b9));
        let empty = D3D12_RANGE { Begin: 0, End: 0 };
        let mut mapped = std::ptr::null_mut();
        upload.Map(0, Some(&empty), Some(&mut mapped)).map_err(dx)?;
        std::ptr::copy_nonoverlapping(
            original.as_ptr().cast::<u8>(),
            mapped.cast(),
            BYTES as usize,
        );
        upload.Unmap(
            0,
            Some(&D3D12_RANGE {
                Begin: 0,
                End: BYTES as usize,
            }),
        );

        let shader = compile_shader()?;
        let shader_hash = format!("{:x}", Sha256::digest(blob(&shader)));
        let root = root_signature(&device)?;
        let mut desc = D3D12_COMPUTE_PIPELINE_STATE_DESC {
            pRootSignature: ManuallyDrop::new(Some(root.clone())),
            CS: D3D12_SHADER_BYTECODE {
                pShaderBytecode: shader.GetBufferPointer(),
                BytecodeLength: shader.GetBufferSize(),
            },
            ..Default::default()
        };
        let pipeline = device.CreateComputePipelineState::<ID3D12PipelineState>(&desc);
        ManuallyDrop::drop(&mut desc.pRootSignature);
        let pipeline = pipeline.map_err(dx)?;
        note(
            &mut events,
            start,
            Payload::Pipeline {
                id: 20,
                label: "Transform input words".into(),
                shader_hashes: vec![shader_hash],
            },
        );

        let copy_alloc: ID3D12CommandAllocator = device
            .CreateCommandAllocator(D3D12_COMMAND_LIST_TYPE_COPY)
            .map_err(dx)?;
        let copy_list: ID3D12GraphicsCommandList = device
            .CreateCommandList(0, D3D12_COMMAND_LIST_TYPE_COPY, &copy_alloc, None)
            .map_err(dx)?;
        copy_list.CopyBufferRegion(&work, 0, &upload, 0, BYTES);
        copy_list.Close().map_err(dx)?;

        let alloc: ID3D12CommandAllocator = device
            .CreateCommandAllocator(D3D12_COMMAND_LIST_TYPE_DIRECT)
            .map_err(dx)?;
        let list: ID3D12GraphicsCommandList = device
            .CreateCommandList(0, D3D12_COMMAND_LIST_TYPE_DIRECT, &alloc, &pipeline)
            .map_err(dx)?;
        let mut heap = None;
        device
            .CreateQueryHeap::<ID3D12QueryHeap>(
                &D3D12_QUERY_HEAP_DESC {
                    Type: D3D12_QUERY_HEAP_TYPE_TIMESTAMP,
                    Count: 4,
                    NodeMask: 0,
                },
                &mut heap,
            )
            .map_err(dx)?;
        let heap = heap.ok_or_else(|| Error::Invalid("missing timestamp query heap".into()))?;
        let frequency_hz = direct.GetTimestampFrequency().map_err(dx)?;
        transition(
            &list,
            &work,
            D3D12_RESOURCE_STATE_COMMON,
            D3D12_RESOURCE_STATE_UNORDERED_ACCESS,
        );
        list.SetComputeRootSignature(&root);
        list.SetComputeRootUnorderedAccessView(0, work.GetGPUVirtualAddress());
        list.EndQuery(&heap, D3D12_QUERY_TYPE_TIMESTAMP, 0);
        list.Dispatch((WORDS / 64) as u32, 1, 1);
        list.EndQuery(&heap, D3D12_QUERY_TYPE_TIMESTAMP, 1);
        transition(
            &list,
            &work,
            D3D12_RESOURCE_STATE_UNORDERED_ACCESS,
            D3D12_RESOURCE_STATE_COPY_SOURCE,
        );
        list.EndQuery(&heap, D3D12_QUERY_TYPE_TIMESTAMP, 2);
        list.CopyBufferRegion(&output, 0, &work, 0, BYTES);
        list.EndQuery(&heap, D3D12_QUERY_TYPE_TIMESTAMP, 3);
        list.ResolveQueryData(&heap, D3D12_QUERY_TYPE_TIMESTAMP, 0, 4, &output, BYTES);
        list.Close().map_err(dx)?;

        let uploaded: ID3D12Fence = device.CreateFence(0, D3D12_FENCE_FLAG_NONE).map_err(dx)?;
        let finished: ID3D12Fence = device.CreateFence(0, D3D12_FENCE_FLAG_NONE).map_err(dx)?;
        let copy_exec = Some(copy_list.cast::<ID3D12CommandList>().map_err(dx)?);
        let direct_exec = Some(list.cast::<ID3D12CommandList>().map_err(dx)?);
        let completion = CreateEventW(None, false, false, None).map_err(dx)?;
        if let Err(error) = finished.SetEventOnCompletion(1, completion) {
            let _ = CloseHandle(completion);
            return Err(dx(error));
        }
        note(
            &mut events,
            start,
            Payload::BeginFrame {
                id: 1,
                label: "Upload, transform, read back".into(),
            },
        );
        copy_queue.ExecuteCommandLists(&[copy_exec]);
        note(
            &mut events,
            start,
            command(
                101,
                1,
                CommandKind::Copy,
                "Upload input",
                None,
                &[(10, AccessMode::Read), (11, AccessMode::Write)],
                Some(BYTES),
            ),
        );
        if let Err(error) = copy_queue.Signal(&uploaded, 1) {
            fail_in_flight(&device, &error.to_string());
        }
        note(
            &mut events,
            start,
            Payload::FenceSignal {
                queue: 1,
                fence: 1,
                value: 1,
            },
        );
        if let Err(error) = direct.Wait(&uploaded, 1) {
            fail_in_flight(&device, &error.to_string());
        }
        note(
            &mut events,
            start,
            Payload::FenceWait {
                queue: 2,
                fence: 1,
                value: 1,
            },
        );
        direct.ExecuteCommandLists(&[direct_exec]);
        note(
            &mut events,
            start,
            command(
                102,
                2,
                CommandKind::Dispatch,
                "Transform words",
                Some(20),
                &[(11, AccessMode::ReadWrite)],
                None,
            ),
        );
        note(
            &mut events,
            start,
            command(
                103,
                2,
                CommandKind::Copy,
                "Read transformed output",
                None,
                &[(11, AccessMode::Read), (12, AccessMode::Write)],
                Some(BYTES),
            ),
        );
        if let Err(error) = direct.Signal(&finished, 1) {
            fail_in_flight(&device, &error.to_string());
        }
        note(
            &mut events,
            start,
            Payload::FenceSignal {
                queue: 2,
                fence: 2,
                value: 1,
            },
        );
        let wait = WaitForSingleObject(completion, 5000);
        let _ = CloseHandle(completion);
        if wait != WAIT_OBJECT_0 || finished.GetCompletedValue() != 1 {
            fail_in_flight(
                &device,
                "GPU fence did not complete successfully within 5 seconds",
            );
        }

        output
            .Map(
                0,
                Some(&D3D12_RANGE {
                    Begin: 0,
                    End: BYTES as usize + 32,
                }),
                Some(&mut mapped),
            )
            .map_err(dx)?;
        let bytes = std::slice::from_raw_parts(mapped.cast::<u8>(), BYTES as usize + 32);
        let mismatch = bytes[..BYTES as usize]
            .as_chunks::<4>()
            .0
            .iter()
            .enumerate()
            .find_map(|(i, word)| {
                let actual = u32::from_le_bytes(*word);
                let expected = (original[i] ^ 0x531f_e08b).wrapping_add(i as u32);
                (expected != actual).then_some((i, expected, actual))
            });
        let digest = format!("{:x}", Sha256::digest(&bytes[..BYTES as usize]));
        let mut ticks = [0u64; 4];
        for (tick, chunk) in ticks
            .iter_mut()
            .zip(bytes[BYTES as usize..].as_chunks::<8>().0.iter())
        {
            *tick = u64::from_le_bytes(*chunk);
        }
        output.Unmap(0, Some(&empty));
        if let Some((index, expected, actual)) = mismatch {
            return Err(Error::Invalid(format!(
                "GPU readback differed at word {index}: {expected:#x} vs {actual:#x}"
            )));
        }
        let dispatch = Timestamps {
            begin: ticks[0],
            end: ticks[1],
            frequency_hz,
        };
        let readback = Timestamps {
            begin: ticks[2],
            end: ticks[3],
            frequency_hz,
        };
        for event in &mut events {
            if let Payload::Command { id, gpu, .. } = &mut event.payload {
                *gpu = match id {
                    102 => Some(dispatch),
                    103 => Some(readback),
                    _ => None,
                };
            }
        }
        note(
            &mut events,
            start,
            Payload::SnapshotDigest {
                resource: 12,
                command: 103,
                sha256: digest.clone(),
                byte_count: BYTES,
            },
        );
        note(&mut events, start, Payload::EndFrame { id: 1 });
        drop((upload, work, output));
        for id in 10..=12 {
            note(&mut events, start, Payload::ResourceDestroy { id });
        }
        let meta = Metadata {
            application: "RenderLab compute and copy fixture".into(),
            producer: "RenderLab explicit D3D12 instrumentation".into(),
            graphics_api: "Direct3D 12".into(),
            guest_sha256: None,
            adapter: Some(adapter.clone()),
            omitted: vec![
                "Upload-queue GPU timestamps".into(),
                "Cross-queue clock calibration".into(),
                "Resource bytes (digest only)".into(),
                "Command-list barrier detail".into(),
            ],
        };
        let run = Run {
            adapter,
            compared_words: WORDS,
            output_sha256: digest,
            compute_gpu_ns: dispatch.duration_ns()?,
            copy_gpu_ns: readback.duration_ns()?,
        };
        Ok((run, meta, events))
    }
}

fn command(
    id: u64,
    queue: u64,
    kind: CommandKind,
    label: &str,
    pipeline: Option<u64>,
    resources: &[(u64, AccessMode)],
    logical_bytes: Option<u64>,
) -> Payload {
    Payload::Command {
        id,
        queue,
        kind,
        label: label.into(),
        pipeline,
        accesses: resources
            .iter()
            .map(|&(resource, mode)| Access { resource, mode })
            .collect(),
        logical_bytes,
        gpu: None,
    }
}

unsafe fn device() -> Result<(String, ID3D12Device)> {
    unsafe {
        let factory: IDXGIFactory1 = CreateDXGIFactory1().map_err(dx)?;
        for index in 0.. {
            let adapter = match factory.EnumAdapters1(index) {
                Ok(adapter) => adapter,
                Err(error) if error.code() == DXGI_ERROR_NOT_FOUND => break,
                Err(error) => return Err(dx(error)),
            };
            let desc = adapter.GetDesc1().map_err(dx)?;
            if desc.Flags & DXGI_ADAPTER_FLAG_SOFTWARE.0 as u32 != 0 {
                continue;
            }
            let mut device = None;
            if D3D12CreateDevice(&adapter, D3D_FEATURE_LEVEL_11_0, &mut device).is_ok()
                && let Some(device) = device
            {
                let name = String::from_utf16_lossy(
                    desc.Description.split(|&v| v == 0).next().unwrap_or(&[]),
                );
                return Ok((name, device));
            }
        }
        Err(Error::Invalid("no hardware D3D12 adapter".into()))
    }
}

unsafe fn queue(
    device: &ID3D12Device,
    kind: D3D12_COMMAND_LIST_TYPE,
) -> Result<ID3D12CommandQueue> {
    unsafe {
        device
            .CreateCommandQueue(&D3D12_COMMAND_QUEUE_DESC {
                Type: kind,
                ..Default::default()
            })
            .map_err(dx)
    }
}

unsafe fn blob(value: &ID3DBlob) -> &[u8] {
    unsafe { std::slice::from_raw_parts(value.GetBufferPointer().cast(), value.GetBufferSize()) }
}

unsafe fn compile_shader() -> Result<ID3DBlob> {
    unsafe {
        let mut shader = None;
        let mut errors = None;
        D3DCompile(
            SOURCE.as_ptr().cast(),
            SOURCE.len(),
            PCSTR::null(),
            None,
            None,
            s!("Main"),
            s!("cs_5_1"),
            0,
            0,
            &mut shader,
            Some(&mut errors),
        )
        .map_err(|error| {
            errors
                .as_ref()
                .map(|messages| {
                    Error::Invalid(String::from_utf8_lossy(blob(messages)).into_owned())
                })
                .unwrap_or_else(|| dx(error))
        })?;
        shader.ok_or_else(|| Error::Invalid("D3DCompile returned no shader".into()))
    }
}

unsafe fn root_signature(device: &ID3D12Device) -> Result<ID3D12RootSignature> {
    unsafe {
        let parameter = D3D12_ROOT_PARAMETER {
            ParameterType: D3D12_ROOT_PARAMETER_TYPE_UAV,
            Anonymous: D3D12_ROOT_PARAMETER_0 {
                Descriptor: D3D12_ROOT_DESCRIPTOR::default(),
            },
            ShaderVisibility: D3D12_SHADER_VISIBILITY_ALL,
        };
        let desc = D3D12_ROOT_SIGNATURE_DESC {
            NumParameters: 1,
            pParameters: &parameter,
            ..Default::default()
        };
        let mut data = None;
        D3D12SerializeRootSignature(&desc, D3D_ROOT_SIGNATURE_VERSION_1, &mut data, None)
            .map_err(dx)?;
        let data =
            data.ok_or_else(|| Error::Invalid("missing serialized root signature".into()))?;
        device.CreateRootSignature(0, blob(&data)).map_err(dx)
    }
}

unsafe fn buffer(
    device: &ID3D12Device,
    bytes: u64,
    heap: D3D12_HEAP_TYPE,
    state: D3D12_RESOURCE_STATES,
    flags: D3D12_RESOURCE_FLAGS,
) -> Result<ID3D12Resource> {
    unsafe {
        let properties = D3D12_HEAP_PROPERTIES {
            Type: heap,
            CreationNodeMask: 1,
            VisibleNodeMask: 1,
            ..Default::default()
        };
        let desc = D3D12_RESOURCE_DESC {
            Dimension: D3D12_RESOURCE_DIMENSION_BUFFER,
            Width: bytes,
            Height: 1,
            DepthOrArraySize: 1,
            MipLevels: 1,
            Format: DXGI_FORMAT_UNKNOWN,
            SampleDesc: DXGI_SAMPLE_DESC {
                Count: 1,
                Quality: 0,
            },
            Layout: D3D12_TEXTURE_LAYOUT_ROW_MAJOR,
            Flags: flags,
            ..Default::default()
        };
        let mut resource = None;
        device
            .CreateCommittedResource(
                &properties,
                D3D12_HEAP_FLAG_NONE,
                &desc,
                state,
                None,
                &mut resource,
            )
            .map_err(dx)?;
        resource.ok_or_else(|| Error::Invalid("missing D3D12 buffer resource".into()))
    }
}

unsafe fn transition(
    list: &ID3D12GraphicsCommandList,
    resource: &ID3D12Resource,
    before: D3D12_RESOURCE_STATES,
    after: D3D12_RESOURCE_STATES,
) {
    unsafe {
        let mut barrier = D3D12_RESOURCE_BARRIER {
            Type: D3D12_RESOURCE_BARRIER_TYPE_TRANSITION,
            Flags: D3D12_RESOURCE_BARRIER_FLAG_NONE,
            Anonymous: D3D12_RESOURCE_BARRIER_0 {
                Transition: ManuallyDrop::new(D3D12_RESOURCE_TRANSITION_BARRIER {
                    pResource: ManuallyDrop::new(Some(resource.clone())),
                    Subresource: D3D12_RESOURCE_BARRIER_ALL_SUBRESOURCES,
                    StateBefore: before,
                    StateAfter: after,
                }),
            },
        };
        list.ResourceBarrier(std::slice::from_ref(&barrier));
        ManuallyDrop::drop(&mut (*barrier.Anonymous.Transition).pResource);
    }
}

fn dx(error: windows::core::Error) -> Error {
    Error::Invalid(format!("D3D12: {error}"))
}

fn fail_in_flight(device: &ID3D12Device, reason: &str) -> ! {
    let removed = unsafe { device.GetDeviceRemovedReason() }.err();
    eprintln!("renderlab: {reason}. D3D12 removal status: {removed:?}");
    // One-shot fixture process exits without releasing potentially pending GPU objects.
    std::process::exit(4);
}
