use renderlab_core::{analysis, binary, capture, project, review, sample};
use std::io::Cursor;

fn meta() -> capture::Metadata {
    capture::Metadata {
        application: "fixture".into(),
        producer: "test".into(),
        graphics_api: "synthetic".into(),
        guest_sha256: None,
        adapter: None,
        omitted: vec![],
    }
}

#[test]
fn compressed_multi_chunk_roundtrip() {
    let count = 1101;
    let input = "repeat".repeat(180);
    let mut writer = capture::Writer::new(Vec::new(), &meta()).unwrap();
    for _ in 0..count {
        writer
            .event(
                &capture::Payload::Marker {
                    label: input.clone(),
                }
                .into(),
            )
            .unwrap();
    }
    let bytes = writer.finish().unwrap();
    assert!(bytes.len() < 12_000);
    let mut reader = capture::Reader::new(Cursor::new(&bytes)).unwrap();
    assert_eq!(reader.metadata, meta());
    for _ in 0..count {
        let event = reader.next_event().unwrap().unwrap();
        assert_eq!(
            event.payload,
            capture::Payload::Marker {
                label: input.clone()
            }
        );
    }
    assert!(reader.next_event().unwrap().is_none());
    assert!(reader.next_event().unwrap().is_none());
}

#[test]
fn rejects_truncated_corrupted_and_overlong_captures() {
    let mut writer = capture::Writer::new(Vec::new(), &meta()).unwrap();
    writer
        .event(
            &capture::Payload::Marker {
                label: "known-content".repeat(200),
            }
            .into(),
        )
        .unwrap();
    let bytes = writer.finish().unwrap();
    fn valid(bytes: &[u8]) -> renderlab_core::Result<()> {
        let mut reader = capture::Reader::new(Cursor::new(bytes))?;
        while reader.next_event()?.is_some() {}
        Ok(())
    }
    assert!(valid(&bytes).is_ok());
    for size in 0..bytes.len() {
        assert!(valid(&bytes[..size]).is_err(), "accepted prefix at {size}");
    }
    let mut trailer = bytes.clone();
    trailer.push(42);
    assert!(valid(&trailer).is_err());
    let mut bad = bytes.clone();
    bad[18] ^= 0x80;
    assert!(valid(&bad).unwrap_err().to_string().contains("checksum"));
    let metadata_size = u32::from_le_bytes(bytes[10..14].try_into().unwrap()) as usize;
    let first_chunk = 18 + metadata_size;
    let mut limit = bytes;
    limit[first_chunk + 4..first_chunk + 8].copy_from_slice(&u32::MAX.to_le_bytes());
    assert!(
        valid(&limit)
            .unwrap_err()
            .to_string()
            .contains("chunk size")
    );
}

#[test]
fn graph_and_comparison_preserve_guest_provenance_across_runtime_ids() {
    let root = tempfile::tempdir().unwrap();
    let left = root.path().join("a.rlc");
    let right = root.path().join("b.rlc");
    sample::write(&left, false).unwrap();
    sample::write(&right, true).unwrap();
    let a = analysis::analyze(&left, Some(1)).unwrap();
    let b = analysis::analyze(&right, None).unwrap();
    assert_eq!(a.events, 19);
    assert_eq!(a.peak_known_live_resource_bytes, 768);
    assert!(analysis::analyze(&left, Some(2)).is_err());
    let frame = a.frame.as_ref().unwrap();
    assert_eq!(frame.commands.len(), 3);
    let waits = &frame.fence_waits[&102];
    assert_eq!(waits.len(), 1);
    assert_eq!(
        (waits[0].fence, waits[0].value, waits[0].signaling_command),
        (1, 1, Some(101))
    );
    assert_eq!(
        review::queue_gaps(frame).into_iter().collect::<Vec<_>>(),
        [(103, 50_000)]
    );
    let pairs = review::command_pairs(&a, &b);
    assert_eq!(pairs.len(), 3);
    assert_eq!(pairs[0].basis, review::MatchBasis::GuestOperation);
    assert_eq!(pairs[2].basis, review::MatchBasis::UniqueLabel);
    let candidate = b.frame.as_ref().unwrap();
    assert_eq!(
        candidate.commands[pairs[1].candidate].gpu_duration_ns,
        Some(1_150_000)
    );

    assert!(
        frame.dependencies.iter().any(|e| e.before == 101
            && e.after == 102
            && e.kind == analysis::DependencyKind::Fence)
    );
    assert!(frame.dependencies.iter().any(|e| e.resource == Some(10) && e.kind == analysis::DependencyKind::ResourceProducer));
    let path = analysis::critical_path(frame);
    assert_eq!(path.commands, [101, 102, 103]);
    assert_eq!(path.work_ns, Some(2_000_000));
    let difference = analysis::compare(&a, &b).unwrap();
    assert_eq!(difference.same_guest_binary, Some(true));
    assert_eq!(difference.comparable_snapshots, 3);
    let first = difference.first_observed_difference.unwrap();
    assert_eq!(first.correspondence, "guest/shadow/mask");
    assert_eq!((first.left_command, first.right_command), (101, 403));
    assert!(
        analysis::compare(&a, &a)
            .unwrap()
            .first_observed_difference
            .is_none()
    );
}

#[test]
fn command_review_handles_repeated_draws_and_incomplete_timing() {
    let root = tempfile::tempdir().unwrap();
    let left = root.path().join("a.rlc");
    let right = root.path().join("b.rlc");
    sample::write(&left, false).unwrap();
    sample::write(&right, true).unwrap();
    let mut a = analysis::analyze(&left, None).unwrap();
    let mut b = analysis::analyze(&right, None).unwrap();
    let draw = |f: &mut analysis::Frame| {
        f.guest_links.clear();
        for c in &mut f.commands[1..] {
            c.label = "Repeated draw".into();
        }
    };
    draw(a.frame.as_mut().unwrap());
    draw(b.frame.as_mut().unwrap());
    let pairs = review::command_pairs(&a, &b);
    assert_eq!(pairs.len(), 2);
    assert!(
        pairs
            .iter()
            .all(|p| p.basis == review::MatchBasis::QueueSequence)
    );
    assert_eq!(
        pairs
            .iter()
            .map(|p| (p.baseline, p.candidate))
            .collect::<Vec<_>>(),
        [(1, 1), (2, 2)]
    );

    let candidate = b.frame.as_mut().unwrap();
    candidate.commands[2]
        .label
        .push_str(" with a different signature");
    candidate.commands[1].gpu_end = None;
    assert!(review::queue_gaps(candidate).is_empty());
    assert!(review::command_pairs(&a, &b).is_empty());
}

#[test]
fn export_preserves_inferred_and_observed_edges_and_cpu_events() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("fixture.rlc");
    sample::write(&path, false).unwrap();
    let frame = analysis::analyze(&path, None).unwrap();
    let mut dot = Vec::new();
    renderlab_core::export::dot(&frame, &mut dot).unwrap();
    let dot = String::from_utf8(dot).unwrap();
    assert!(dot.contains("c101 -> c102 [style=bold"));
    assert!(dot.contains("c101 -> c102 [style=dashed"));
    let mut trace = Vec::new();
    renderlab_core::export::chrome_trace(&frame, &mut trace).unwrap();
    let trace: serde_json::Value = serde_json::from_slice(&trace).unwrap();
    assert_eq!(trace["traceEvents"].as_array().unwrap().len(), 3);
    assert_eq!(trace["traceEvents"][0]["args"]["command"], 101);
}

#[test]
fn project_import_is_atomic_and_idempotent() {
    let root = tempfile::tempdir().unwrap();
    let file = root.path().join("trace.rlc");
    let database = root.path().join("workspace.rlab");
    sample::write(&file, false).unwrap();
    let mut project = project::Project::create(&database).unwrap();
    let id = project.import(&file).unwrap();
    assert_eq!(project.import(&file).unwrap(), id);
    assert_eq!(project.captures(0, 10).unwrap().len(), 1);
    assert_eq!(project.frames(id, 0, 10).unwrap()[0].commands, 3);
    std::fs::write(&file, [0; 16]).unwrap();
    assert!(project.import(&file).is_err());
    assert_eq!(project.frames(id, 0, 10).unwrap()[0].commands, 3);
    assert!(project::Project::create(&database).is_err());
}

#[test]
fn reversed_or_unknown_timestamp_domains_are_rejected() {
    let timestamp = |begin, end, frequency_hz| capture::Timestamps {
        begin,
        end,
        frequency_hz,
    };
    assert_eq!(timestamp(2, 6, 2_000_000).duration_ns().unwrap(), 2000);
    assert!(timestamp(6, 2, 2_000_000).duration_ns().is_err());
    assert!(timestamp(2, 6, 0).duration_ns().is_err());
    assert!(timestamp(0, u64::MAX, 1).duration_ns().is_err());
}

#[test]
fn executable_loader_rejects_malformed_pe_inputs() {
    for size in 0..256 {
        let mut bytes = vec![0x5a; size];
        if bytes.len() > 2 {
            bytes[0] = b'M';
        }
        assert!(binary::analyze_bytes(&bytes, Default::default()).is_err());
    }
}

#[test]
fn existing_capture_is_not_overwritten() {
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("existing.rlc");
    std::fs::write(&path, "original").unwrap();
    assert!(sample::write(&path, false).is_err());
    assert_eq!(std::fs::read_to_string(path).unwrap(), "original");
}
