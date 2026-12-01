use crate::Result;
use crate::capture::{
    self, Access, AccessMode, CommandKind, Event, Metadata, Payload, QueueKind, Timestamps,
};
use sha2::{Digest, Sha256};
use std::path::Path;

pub fn write(path: &Path, alternate: bool) -> Result<()> {
    let metadata = Metadata {
        application: "Synthetic shadow and water workload".into(),
        producer: if alternate {
            "Reference trace B"
        } else {
            "Reference trace A"
        }
        .into(),
        graphics_api: "Synthetic / authored".into(),
        guest_sha256: Some(format!(
            "{:x}",
            Sha256::digest(b"renderlab canonical guest workload v1")
        )),
        adapter: None,
        omitted: vec![
            "GPU hardware execution and GPU clock calibration".into(),
            "Resource bytes (digests only)".into(),
        ],
    };
    capture::write_file(path, &metadata, |writer| {
        let start = 1_000_000;
        let command =
            |id, queue, kind, label: &str, pipeline, accesses, begin, end| Payload::Command {
                id,
                queue,
                kind,
                label: label.into(),
                pipeline,
                accesses,
                gpu: Some(Timestamps {
                    begin,
                    end,
                    frequency_hz: 1_000_000_000,
                }),
                logical_bytes: None,
            };
        let q = if alternate { 11 } else { 1 };
        let gfx = q + 1;
        let shadow = if alternate { 102 } else { 10 };
        let water = shadow + 1;
        let output = shadow + 2;
        let calculate_shadow: Vec<u8> = (0..256_u16)
            .map(|i| {
                let base = ((i * 13 + 19) & 255) as u8;
                if alternate && i % 16 < 4 {
                    base / 4
                } else {
                    base
                }
            })
            .collect();
        let calculate_water: Vec<u8> = calculate_shadow
            .iter()
            .map(|&shadow| 48 + shadow / 2)
            .collect();
        let calculate_output: Vec<u8> = calculate_water
            .iter()
            .map(|&value| value.saturating_add(12))
            .collect();
        let snapshot = |resource, command, bytes: &[u8]| Payload::SnapshotDigest {
            resource,
            command,
            sha256: format!("{:x}", Sha256::digest(bytes)),
            byte_count: bytes.len() as u64,
        };
        let access = |resource, mode| Access { resource, mode };
        let extra_water_ns = if alternate { 150_000 } else { 0 };
        let first = if alternate { 403 } else { 101 };
        let payloads = [
            Payload::Queue {
                id: q,
                kind: QueueKind::Compute,
                label: "Async compute".into(),
            },
            Payload::Queue {
                id: gfx,
                kind: QueueKind::Graphics,
                label: "Graphics".into(),
            },
            Payload::ResourceCreate {
                id: shadow,
                label: "Shadow mask".into(),
                kind: "texture".into(),
                bytes: Some(256),
            },
            Payload::ResourceCreate {
                id: water,
                label: "Water colour".into(),
                kind: "texture".into(),
                bytes: Some(256),
            },
            Payload::ResourceCreate {
                id: output,
                label: "Composited frame".into(),
                kind: "texture".into(),
                bytes: Some(256),
            },
            Payload::Pipeline {
                id: q,
                label: "Mask generation".into(),
                shader_hashes: Vec::new(),
            },
            Payload::BeginFrame {
                id: 1,
                label: "Water and shadows".into(),
            },
            command(
                first,
                q,
                CommandKind::Dispatch,
                if alternate {
                    "Build occlusion"
                } else {
                    "Build shadow mask"
                },
                Some(q),
                vec![access(shadow, AccessMode::Write)],
                1_050_000,
                1_450_000,
            ),
            Payload::GuestLink {
                command: first,
                guest_operation: "shadow/mask".into(),
            },
            snapshot(shadow, first, &calculate_shadow),
            Payload::FenceSignal {
                queue: q,
                fence: 1,
                value: 1,
            },
            Payload::FenceWait {
                queue: gfx,
                fence: 1,
                value: 1,
            },
            command(
                first + 1,
                gfx,
                CommandKind::Draw,
                "Shade water",
                None,
                vec![
                    access(shadow, AccessMode::Read),
                    access(water, AccessMode::Write),
                ],
                1_500_000,
                2_500_000 + extra_water_ns,
            ),
            Payload::GuestLink {
                command: first + 1,
                guest_operation: "water/surface".into(),
            },
            snapshot(water, first + 1, &calculate_water),
            command(
                first + 2,
                gfx,
                CommandKind::Draw,
                "Compose frame",
                None,
                vec![
                    access(water, AccessMode::Read),
                    access(output, AccessMode::Write),
                ],
                2_550_000 + extra_water_ns,
                3_150_000 + extra_water_ns,
            ),
            snapshot(output, first + 2, &calculate_output),
            Payload::EndFrame { id: 1 },
            Payload::ResourceDestroy { id: shadow },
        ];
        for (i, payload) in payloads.into_iter().enumerate() {
            writer.event(&Event {
                cpu_ns: Some(start + i as u64 * 150_000),
                cpu_thread: Some(1),
                payload,
            })?;
        }
        Ok(())
    })
}

pub fn write_batch(path: &Path, frames: u64, commands_per_frame: u64) -> Result<()> {
    capture::write_file(
        path,
        &Metadata {
            application: "RenderLab ingestion benchmark".into(),
            producer: "benchmark generator".into(),
            graphics_api: "Synthetic / authored".into(),
            guest_sha256: None,
            adapter: None,
            omitted: vec!["hardware timing and resource contents".into()],
        },
        |writer| {
            writer.event(
                &Payload::Queue {
                    id: 1,
                    kind: QueueKind::Graphics,
                    label: "Graphics".into(),
                }
                .into(),
            )?;
            let mut id = 0;
            for frame in 1..=frames {
                writer.event(
                    &Payload::BeginFrame {
                        id: frame,
                        label: format!("Frame {frame}"),
                    }
                    .into(),
                )?;
                for _ in 0..commands_per_frame {
                    id += 1;
                    writer.event(
                        &Payload::Command {
                            id,
                            queue: 1,
                            kind: CommandKind::Draw,
                            label: "Draw primitive".into(),
                            pipeline: None,
                            accesses: Vec::new(),
                            logical_bytes: None,
                            gpu: None,
                        }
                        .into(),
                    )?;
                }
                writer.event(&Payload::EndFrame { id: frame }.into())?;
            }
            Ok(())
        },
    )
}
