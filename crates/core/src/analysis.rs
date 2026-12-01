use crate::capture::{Access, AccessMode, CommandKind, Metadata, Payload, QueueKind, Reader};
use crate::{Result, invalid};
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
use std::path::Path;

pub const MAX_FRAME_COMMANDS: usize = 100_000;
const MAX_FRAME_SUMMARIES: usize = 50_000;
const MAX_LEDGER_OBJECTS: usize = 250_000;
const MAX_EDGES: usize = 500_000;
const MAX_ACCESS_RECORDS: usize = 500_000;
const MAX_DIAGNOSTICS: usize = 500;

#[derive(Debug, Default, Clone, Serialize)]
pub struct FrameSummary {
    pub id: u64,
    pub label: String,
    pub commands: u64,
    pub draws: u64,
    pub dispatches: u64,
    pub copies: u64,
    pub timed_commands: u64,
    pub logical_copy_bytes: u64,
    pub cpu_duration_ns: Option<u64>,
}

#[derive(Debug, Clone, Serialize)]
pub struct QueueInfo {
    pub id: u64,
    pub label: String,
    pub kind: QueueKind,
}

#[derive(Debug, Clone, Serialize)]
pub struct ResourceInfo {
    pub id: u64,
    pub label: String,
    pub kind: String,
    pub bytes: Option<u64>,
    pub created_sequence: u64,
    pub destroyed_sequence: Option<u64>,
}

#[derive(Debug, Clone, Serialize)]
pub struct Command {
    pub id: u64,
    pub sequence: u64,
    pub queue: u64,
    pub kind: CommandKind,
    pub label: String,
    pub pipeline: Option<u64>,
    pub accesses: Vec<Access>,
    pub cpu_ns: Option<u64>,
    pub cpu_thread: Option<u64>,
    pub gpu_begin: Option<u64>,
    pub gpu_end: Option<u64>,
    pub gpu_frequency_hz: Option<u64>,
    pub gpu_duration_ns: Option<u64>,
    pub logical_bytes: Option<u64>,
}

#[derive(Debug, Clone, Serialize)]
pub struct PipelineInfo {
    pub id: u64,
    pub label: String,
    pub shader_hashes: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum DependencyKind {
    QueueOrder,
    Fence,
    ResourceProducer,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
pub struct Dependency {
    pub before: u64,
    pub after: u64,
    pub kind: DependencyKind,
    pub resource: Option<u64>,
}

#[derive(Debug, Clone, Serialize)]
pub struct Snapshot {
    pub resource: u64,
    pub command: u64,
    pub sha256: String,
    pub byte_count: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct Diagnostic {
    pub sequence: u64,
    pub label: String,
    pub details: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct FenceWait {
    pub fence: u64,
    pub value: u64,
    pub signaling_command: Option<u64>,
}

#[derive(Debug, Default, Serialize)]
pub struct Frame {
    pub id: u64,
    pub commands: Vec<Command>,
    pub dependencies: Vec<Dependency>,
    pub guest_links: BTreeMap<u64, Vec<String>>,
    pub snapshots: Vec<Snapshot>,
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub fence_waits: BTreeMap<u64, Vec<FenceWait>>,
}

#[derive(Debug, Serialize)]
pub struct Report {
    pub metadata: Metadata,
    pub frames: Vec<FrameSummary>,
    pub frame: Option<Frame>,
    pub queues: Vec<QueueInfo>,
    pub resources: Vec<ResourceInfo>,
    pub pipelines: Vec<PipelineInfo>,
    pub diagnostics: Vec<Diagnostic>,
    pub diagnostics_omitted: u64,
    pub peak_known_live_resource_bytes: u64,
    pub live_resources_without_size_at_end: u64,
    pub events: u64,
}

#[derive(Default)]
struct FrameBuilder {
    frame: Frame,
    last_queue_command: HashMap<u64, u64>,
    last_writer: HashMap<u64, u64>,
    seen_commands: BTreeSet<u64>,
    edges: BTreeSet<Dependency>,
    waits: HashMap<u64, Vec<(u64, u64)>>,
    // (consumer, fence, requested value)
    pending_fences: Vec<(u64, u64, u64)>,
    // Captured signals carry their preceding queue command, if available in this frame.
    signals: HashMap<u64, BTreeMap<u64, Option<u64>>>,
    details: usize,
}

impl FrameBuilder {
    fn edge(
        &mut self,
        before: u64,
        after: u64,
        kind: DependencyKind,
        resource: Option<u64>,
    ) -> Result<()> {
        if self.edges.len() >= MAX_EDGES {
            return Err(invalid("frame dependency budget exceeded"));
        }
        if before != after || kind == DependencyKind::Fence {
            self.edges.insert(Dependency {
                before,
                after,
                kind,
                resource,
            });
        }
        Ok(())
    }

    fn detail_count(&mut self, count: usize) -> Result<()> {
        self.details = self.details.saturating_add(count);
        if self.details > MAX_ACCESS_RECORDS {
            return Err(invalid("frame detail budget exceeded"));
        }
        Ok(())
    }

    fn command(&mut self, command: Command) -> Result<()> {
        if self.frame.commands.len() >= MAX_FRAME_COMMANDS {
            return Err(invalid("frame command budget exceeded"));
        }
        if !self.seen_commands.insert(command.id) {
            return Err(invalid(format!("duplicate command {}", command.id)));
        }
        self.detail_count(command.accesses.len())?;
        if let Some(previous) = self.last_queue_command.insert(command.queue, command.id) {
            self.edge(previous, command.id, DependencyKind::QueueOrder, None)?;
        }
        if let Some(waits) = self.waits.remove(&command.queue) {
            self.pending_fences.extend(
                waits
                    .into_iter()
                    .map(|(fence, value)| (command.id, fence, value)),
            );
        }
        for Access { resource, mode } in &command.accesses {
            if matches!(mode, AccessMode::Read | AccessMode::ReadWrite)
                && let Some(&writer) = self.last_writer.get(resource)
            {
                self.edge(
                    writer,
                    command.id,
                    DependencyKind::ResourceProducer,
                    Some(*resource),
                )?;
            }
        }
        for Access { resource, mode } in &command.accesses {
            if *mode != AccessMode::Read {
                self.last_writer.insert(*resource, command.id);
            }
        }
        self.frame.commands.push(command);
        Ok(())
    }

    fn finish(mut self, report: &mut Report, sequence: u64) -> Result<Frame> {
        for (command, fence, value) in std::mem::take(&mut self.pending_fences) {
            let signal = self
                .signals
                .get(&fence)
                .and_then(|values| values.range(value..).next())
                .and_then(|(_, &producer)| producer);
            self.frame
                .fence_waits
                .entry(command)
                .or_default()
                .push(FenceWait {
                    fence,
                    value,
                    signaling_command: signal,
                });
            if let Some(before) = signal {
                self.edge(before, command, DependencyKind::Fence, None)?;
            } else {
                diagnostic(
                    report,
                    sequence,
                    "Unresolved fence dependency",
                    format!(
                        "Command {command} waits on fence {fence} value {value}. Its signaling command was unavailable in the selected frame."
                    ),
                );
            }
        }
        if self
            .frame
            .guest_links
            .keys()
            .any(|id| !self.seen_commands.contains(id))
            || self
                .frame
                .snapshots
                .iter()
                .any(|snapshot| !self.seen_commands.contains(&snapshot.command))
        {
            return Err(invalid(
                "guest link or snapshot refers to a command outside its frame",
            ));
        }
        self.frame.dependencies = self.edges.into_iter().collect();
        Ok(self.frame)
    }
}

pub fn analyze(path: &Path, selected: Option<u64>) -> Result<Report> {
    let mut reader = Reader::open(path)?;
    let mut report = Report {
        metadata: reader.metadata.clone(),
        frames: Vec::new(),
        frame: None,
        queues: Vec::new(),
        resources: Vec::new(),
        pipelines: Vec::new(),
        diagnostics: Vec::new(),
        diagnostics_omitted: 0,
        peak_known_live_resource_bytes: 0,
        live_resources_without_size_at_end: 0,
        events: 0,
    };
    let mut queues = BTreeMap::<u64, QueueInfo>::new();
    let mut resources = BTreeMap::<u64, ResourceInfo>::new();
    let mut pipelines = BTreeMap::<u64, PipelineInfo>::new();
    let mut frame_ids = BTreeSet::new();
    let mut current: Option<(FrameSummary, Option<u64>)> = None;
    let mut builder: Option<FrameBuilder> = None;
    let mut live_bytes = 0u64;
    let mut frame_sequence = 0u64;
    let mut retained_text = 0usize;
    let mut charge = |len: usize| {
        retained_text = retained_text.saturating_add(len);
        if retained_text > 64 * 1024 * 1024 {
            Err(invalid("analysis retained text exceeds 64 MiB"))
        } else {
            Ok(())
        }
    };
    while let Some(event) = reader.next_event()? {
        let sequence = report.events;
        report.events += 1;
        match event.payload {
            Payload::BeginFrame { id, label } => {
                charge(label.len())?;
                if current.is_some() || !frame_ids.insert(id) {
                    return Err(invalid("nested frame or duplicate frame ID"));
                }
                if report.frames.len() >= MAX_FRAME_SUMMARIES {
                    return Err(invalid("frame count budget exceeded"));
                }
                current = Some((
                    FrameSummary {
                        id,
                        label,
                        ..Default::default()
                    },
                    event.cpu_ns,
                ));
                frame_sequence = 0;
                if selected.map_or(report.frames.is_empty(), |wanted| id == wanted) {
                    builder = Some(FrameBuilder::default());
                }
            }
            Payload::EndFrame { id } => {
                let (mut summary, start) = current
                    .take()
                    .ok_or_else(|| invalid("frame end without a matching begin"))?;
                if id != summary.id {
                    return Err(invalid("frame ID does not match open frame"));
                }
                summary.cpu_duration_ns = match (start, event.cpu_ns) {
                    (Some(a), Some(b)) => Some(
                        b.checked_sub(a)
                            .ok_or_else(|| invalid("reversed frame CPU timestamps"))?,
                    ),
                    _ => None,
                };
                report.frames.push(summary);
                if let Some(mut frame) = builder.take() {
                    frame.frame.id = id;
                    report.frame = Some(frame.finish(&mut report, sequence)?);
                }
            }
            Payload::Queue { id, kind, label } => {
                charge(label.len())?;
                insert_unique(&mut queues, id, QueueInfo { id, kind, label }, "queue")?;
            }
            Payload::ResourceCreate {
                id,
                label,
                kind,
                bytes,
            } => {
                charge(label.len() + kind.len())?;
                insert_unique(
                    &mut resources,
                    id,
                    ResourceInfo {
                        id,
                        label,
                        kind,
                        bytes,
                        created_sequence: sequence,
                        destroyed_sequence: None,
                    },
                    "resource",
                )?;
                if let Some(bytes) = bytes {
                    live_bytes = live_bytes
                        .checked_add(bytes)
                        .ok_or_else(|| invalid("live resource byte total overflow"))?;
                    report.peak_known_live_resource_bytes =
                        report.peak_known_live_resource_bytes.max(live_bytes);
                } else {
                    report.live_resources_without_size_at_end += 1;
                }
            }
            Payload::ResourceDestroy { id } => match resources.get_mut(&id) {
                Some(info) if info.destroyed_sequence.is_none() => {
                    info.destroyed_sequence = Some(sequence);
                    if let Some(bytes) = info.bytes {
                        live_bytes -= bytes;
                    } else {
                        report.live_resources_without_size_at_end -= 1;
                    }
                }
                _ => diagnostic(
                    &mut report,
                    sequence,
                    "Unpaired resource destruction",
                    format!("Resource {id} had no live creation record."),
                ),
            },
            Payload::Pipeline {
                id,
                label,
                shader_hashes,
            } => {
                charge(
                    label.len()
                        + shader_hashes
                            .iter()
                            .map(|hash| hash.len() + 24)
                            .sum::<usize>(),
                )?;
                insert_unique(
                    &mut pipelines,
                    id,
                    PipelineInfo {
                        id,
                        label,
                        shader_hashes,
                    },
                    "pipeline",
                )?;
            }
            Payload::Command {
                id,
                queue,
                kind,
                label,
                pipeline,
                accesses,
                gpu,
                logical_bytes,
            } => {
                let Some((summary, _)) = &mut current else {
                    return Err(invalid("command outside a frame"));
                };
                frame_sequence += 1;
                if frame_sequence > MAX_FRAME_COMMANDS as u64 {
                    return Err(invalid("frame command budget exceeded"));
                }
                summary.commands += 1;
                let duration = gpu.map(|timestamps| timestamps.duration_ns()).transpose()?;
                summary.timed_commands += u64::from(duration.is_some());
                match kind {
                    CommandKind::Draw => summary.draws += 1,
                    CommandKind::Dispatch | CommandKind::DispatchRays => summary.dispatches += 1,
                    CommandKind::Copy => {
                        summary.copies += 1;
                        summary.logical_copy_bytes = summary
                            .logical_copy_bytes
                            .checked_add(logical_bytes.unwrap_or(0))
                            .ok_or_else(|| invalid("logical copy size overflow"))?;
                    }
                    _ => {}
                }
                if !queues.contains_key(&queue) {
                    diagnostic(
                        &mut report,
                        sequence,
                        "Missing queue metadata",
                        format!("Command {id} references queue {queue}."),
                    );
                }
                for access in &accesses {
                    match resources.get(&access.resource) {
                        Some(resource) if resource.destroyed_sequence.is_none() => {}
                        _ => diagnostic(
                            &mut report,
                            sequence,
                            "Resource access outside observed lifetime",
                            format!(
                                "Command {id} references resource {} without a live record.",
                                access.resource
                            ),
                        ),
                    }
                }
                if let Some(frame) = &mut builder {
                    charge(label.len())?;
                    frame.command(Command {
                        id,
                        sequence,
                        queue,
                        kind,
                        label,
                        pipeline,
                        accesses,
                        cpu_ns: event.cpu_ns,
                        cpu_thread: event.cpu_thread,
                        gpu_begin: gpu.map(|t| t.begin),
                        gpu_end: gpu.map(|t| t.end),
                        gpu_frequency_hz: gpu.map(|t| t.frequency_hz),
                        gpu_duration_ns: duration,
                        logical_bytes,
                    })?;
                }
            }
            Payload::FenceSignal {
                queue,
                fence,
                value,
            } => {
                if let Some(frame) = &mut builder {
                    frame.detail_count(1)?;
                    let prior = frame.last_queue_command.get(&queue).copied();
                    let signals = frame.signals.entry(fence).or_default();
                    if signals
                        .last_key_value()
                        .is_some_and(|(&old, _)| value <= old)
                    {
                        return Err(invalid(
                            "selected-frame fence signals must increase per fence",
                        ));
                    }
                    signals.insert(value, prior);
                }
            }
            Payload::FenceWait {
                queue,
                fence,
                value,
            } => {
                if let Some(frame) = &mut builder {
                    frame.detail_count(1)?;
                    frame.waits.entry(queue).or_default().push((fence, value));
                }
            }
            Payload::GuestLink {
                command,
                guest_operation,
            } => {
                if let Some(frame) = &mut builder {
                    frame.detail_count(1)?;
                    charge(guest_operation.len())?;
                    frame
                        .frame
                        .guest_links
                        .entry(command)
                        .or_default()
                        .push(guest_operation);
                }
            }
            Payload::SnapshotDigest {
                resource,
                command,
                sha256,
                byte_count,
            } => {
                if sha256.len() != 64 || !sha256.bytes().all(|byte| byte.is_ascii_hexdigit()) {
                    return Err(invalid("invalid snapshot SHA-256"));
                }
                if let Some(frame) = &mut builder {
                    frame.detail_count(1)?;
                    frame.frame.snapshots.push(Snapshot {
                        resource,
                        command,
                        sha256: sha256.to_ascii_lowercase(),
                        byte_count,
                    });
                }
            }
            Payload::Diagnostic { label, details } => {
                diagnostic(&mut report, sequence, label, details)
            }
            Payload::Marker { .. } => {}
        }
    }
    if current.is_some() {
        return Err(invalid("capture ends with an open frame"));
    }
    if selected.is_some() && report.frame.is_none() {
        return Err(invalid("requested frame was not found"));
    }
    report.queues = queues.into_values().collect();
    report.resources = resources.into_values().collect();
    report.pipelines = pipelines.into_values().collect();
    Ok(report)
}

fn insert_unique<T>(map: &mut BTreeMap<u64, T>, id: u64, value: T, kind: &str) -> Result<()> {
    if map.len() >= MAX_LEDGER_OBJECTS {
        return Err(invalid(format!("{kind} ledger budget exceeded")));
    }
    if map.insert(id, value).is_some() {
        return Err(invalid(format!(
            "{kind} {id} was reused within the capture"
        )));
    }
    Ok(())
}

fn diagnostic(
    report: &mut Report,
    sequence: u64,
    label: impl Into<String>,
    details: impl Into<String>,
) {
    if report.diagnostics.len() < MAX_DIAGNOSTICS {
        report.diagnostics.push(Diagnostic {
            sequence,
            label: label.into(),
            details: details.into(),
        });
    } else {
        report.diagnostics_omitted += 1;
    }
}

#[derive(Debug, Serialize)]
pub struct CriticalPath {
    pub status: &'static str,
    pub work_ns: Option<u64>,
    pub commands: Vec<u64>,
}

/// Estimate only from explicit queue and fence edges. Resource edges are hypotheses.
pub fn critical_path(frame: &Frame) -> CriticalPath {
    let incomplete = |status| CriticalPath {
        status,
        work_ns: None,
        commands: Vec::new(),
    };
    if frame.commands.is_empty()
        || frame
            .commands
            .iter()
            .any(|cmd| cmd.gpu_duration_ns.is_none())
    {
        return incomplete("missing_timing");
    }
    let indices: HashMap<_, _> = frame
        .commands
        .iter()
        .enumerate()
        .map(|(i, cmd)| (cmd.id, i))
        .collect();
    let mut outgoing = vec![Vec::new(); frame.commands.len()];
    let mut incoming = vec![0usize; frame.commands.len()];
    for edge in &frame.dependencies {
        if edge.kind == DependencyKind::ResourceProducer {
            continue;
        }
        let (Some(&before), Some(&after)) = (indices.get(&edge.before), indices.get(&edge.after))
        else {
            return incomplete("missing_dependency_target");
        };
        incoming[after] += 1;
        outgoing[before].push(after);
    }
    let mut pending: VecDeque<_> = (0..incoming.len()).filter(|&i| incoming[i] == 0).collect();
    let mut sums = vec![0u64; incoming.len()];
    let mut predecessors = vec![None; incoming.len()];
    let mut processed = 0;
    while let Some(index) = pending.pop_front() {
        let own = frame.commands[index].gpu_duration_ns.unwrap();
        let Some(cost) = sums[index].checked_add(own) else {
            return incomplete("duration_overflow");
        };
        sums[index] = cost;
        processed += 1;
        for &next in &outgoing[index] {
            if cost > sums[next] {
                sums[next] = cost;
                predecessors[next] = Some(index);
            }
            incoming[next] -= 1;
            if incoming[next] == 0 {
                pending.push_back(next);
            }
        }
    }
    if processed != incoming.len() {
        return incomplete("observed_dependency_cycle");
    }
    let (mut index, &duration) = sums
        .iter()
        .enumerate()
        .max_by_key(|&(_, value)| value)
        .unwrap();
    let mut commands = vec![frame.commands[index].id];
    while let Some(previous) = predecessors[index] {
        commands.push(frame.commands[previous].id);
        index = previous;
    }
    commands.reverse();
    CriticalPath {
        status: "observed_dependency_lower_bound",
        work_ns: Some(duration),
        commands,
    }
}

#[derive(Debug, Serialize)]
pub struct Difference {
    pub correspondence: String,
    pub left_command: u64,
    pub right_command: u64,
    pub resource: String,
    pub left_digest: String,
    pub right_digest: String,
}

#[derive(Debug, Serialize)]
pub struct Comparison {
    pub same_guest_binary: Option<bool>,
    pub comparable_snapshots: usize,
    pub first_observed_difference: Option<Difference>,
}

pub fn compare(left: &Report, right: &Report) -> Result<Comparison> {
    let a = left
        .frame
        .as_ref()
        .ok_or_else(|| invalid("left capture has no selected frame"))?;
    let b = right
        .frame
        .as_ref()
        .ok_or_else(|| invalid("right capture has no selected frame"))?;
    let same_guest_binary = left
        .metadata
        .guest_sha256
        .as_ref()
        .zip(right.metadata.guest_sha256.as_ref())
        .map(|(a, b)| a.eq_ignore_ascii_case(b));
    let use_guest = same_guest_binary == Some(true);
    let ai = snapshot_index(left, a, use_guest);
    let bi = snapshot_index(right, b, use_guest);
    let mut comparable_snapshots = 0;
    let mut differences = Vec::new();
    let mut matched = BTreeSet::new();
    for (key, &left_sample) in &ai {
        let Some(&right_sample) = bi.get(key) else {
            continue;
        };
        let (Some(a), Some(b)) = (left_sample, right_sample) else {
            continue;
        };
        if a.1.byte_count != b.1.byte_count
            || !matched.insert((a.1.command, a.1.resource, b.1.command, b.1.resource))
        {
            continue;
        }
        comparable_snapshots += 1;
        if a.1.sha256 != b.1.sha256 {
            differences.push((
                a.0,
                Difference {
                    correspondence: key.0.clone(),
                    left_command: a.1.command,
                    right_command: b.1.command,
                    resource: key.1.clone(),
                    left_digest: a.1.sha256.clone(),
                    right_digest: b.1.sha256.clone(),
                },
            ));
        }
    }
    let first_observed_difference = differences
        .into_iter()
        .min_by_key(|(sequence, _)| *sequence)
        .map(|(_, diff)| diff);
    Ok(Comparison {
        same_guest_binary,
        comparable_snapshots,
        first_observed_difference,
    })
}

type SnapshotIndex<'a> = BTreeMap<(String, String), Option<(u64, &'a Snapshot)>>;

fn snapshot_index<'a>(report: &'a Report, frame: &'a Frame, use_guest: bool) -> SnapshotIndex<'a> {
    let resources: HashMap<_, _> = report
        .resources
        .iter()
        .map(|res| (res.id, res.label.as_str()))
        .collect();
    let commands: HashMap<_, _> = frame.commands.iter().map(|cmd| (cmd.id, cmd)).collect();
    let mut names = HashMap::new();
    for command in &frame.commands {
        if !command.label.is_empty() {
            *names.entry(command.label.as_str()).or_insert(0u32) += 1;
        }
    }
    let mut index = BTreeMap::new();
    for snapshot in &frame.snapshots {
        let (Some(&resource), Some(&command)) = (
            resources.get(&snapshot.resource),
            commands.get(&snapshot.command),
        ) else {
            continue;
        };
        let mut keys = BTreeSet::new();
        if use_guest && let Some(links) = frame.guest_links.get(&command.id) {
            keys.extend(
                links
                    .iter()
                    .filter(|link| !link.is_empty())
                    .map(|link| format!("guest/{link}")),
            );
        }
        if names.get(command.label.as_str()) == Some(&1) {
            keys.insert(format!("label/{}", command.label));
        }
        for key in keys {
            index
                .entry((key, resource.into()))
                .and_modify(|sample| *sample = None)
                .or_insert(Some((command.sequence, snapshot)));
        }
    }
    index
}
