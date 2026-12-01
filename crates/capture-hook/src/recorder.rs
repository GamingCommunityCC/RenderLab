use once_cell::sync::Lazy;
use renderlab_core::capture::{self, Access, CommandKind, Event, Metadata, Payload, QueueKind};
use renderlab_core::live_capture::{
    CaptureSessionControl, CaptureSessionStatus, control_path_for_pid, status_path_for_pid,
    trigger_event_name,
};
use std::collections::{BTreeSet, HashMap};
use std::path::PathBuf;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU8, AtomicU64, Ordering};
use std::time::Instant;
use windows::Win32::Foundation::WAIT_OBJECT_0;
use windows::Win32::System::Threading::{CreateEventW, GetCurrentThreadId, WaitForSingleObject};
use windows::Win32::UI::Input::KeyboardAndMouse::GetAsyncKeyState;
use windows::core::PCWSTR;

pub const STATE_IDLE: u8 = 0;
pub const STATE_ARMED: u8 = 1;
pub const STATE_CAPTURING: u8 = 2;

static CAPTURE_STATE: AtomicU8 = AtomicU8::new(STATE_IDLE);
static PRESENT_COUNT: AtomicU64 = AtomicU64::new(0);
static START_TIME: Lazy<Instant> = Lazy::new(Instant::now);

#[inline(always)]
pub fn is_recording() -> bool {
    CAPTURE_STATE.load(Ordering::Relaxed) != STATE_IDLE
}

#[inline(always)]
pub fn is_capturing() -> bool {
    CAPTURE_STATE.load(Ordering::Relaxed) == STATE_CAPTURING
}

fn cpu_ns_now() -> u64 {
    START_TIME.elapsed().as_nanos().min(u128::from(u64::MAX)) as u64
}

fn cpu_tid_now() -> u64 {
    unsafe { u64::from(GetCurrentThreadId()) }
}

#[derive(Clone)]
pub struct PendingCmd {
    pub kind: CommandKind,
    pub label: String,
    pub pipeline_handle: Option<usize>,
    pub accesses: Vec<Access>,
    pub logical_bytes: Option<u64>,
    pub cpu_ns: u64,
    pub cpu_thread: u64,
}

#[derive(Default)]
struct ObjectCatalog {
    next_id: u64,
    queues: HashMap<usize, (u64, QueueKind, String)>,
    resources: HashMap<usize, (u64, String, String, Option<u64>)>,
    pipelines: HashMap<usize, (u64, String, Vec<String>)>,
    fences: HashMap<usize, u64>,
    shaders: HashMap<usize, String>,
    dropped_catalog_entries: u64,
    max_tracked_objects: u64,
}

impl ObjectCatalog {
    fn alloc_id(&mut self) -> u64 {
        if self.next_id == 0 {
            self.next_id = 100;
        }
        let id = self.next_id;
        self.next_id += 1;
        id
    }
}

struct FrameAccumulator {
    frame_id: u64,
    active_backend: String,
    adapter: Option<String>,
    detected_apis: BTreeSet<String>,
    events: Vec<Event>,
    next_cmd_id: u64,
    max_commands: u64,
    commands_recorded: u64,
    commands_dropped: u64,
    omitted: BTreeSet<String>,
    cmd_lists: HashMap<usize, (Option<usize>, Vec<PendingCmd>)>,
    emitted_queues: BTreeSet<u64>,
    emitted_resources: BTreeSet<u64>,
    emitted_pipelines: BTreeSet<u64>,
}

impl FrameAccumulator {
    fn new(max_commands: u64) -> Self {
        Self {
            frame_id: 1,
            active_backend: "waiting".into(),
            adapter: None,
            detected_apis: BTreeSet::new(),
            events: Vec::new(),
            next_cmd_id: 1,
            max_commands,
            commands_recorded: 0,
            commands_dropped: 0,
            omitted: BTreeSet::new(),
            cmd_lists: HashMap::new(),
            emitted_queues: BTreeSet::new(),
            emitted_resources: BTreeSet::new(),
            emitted_pipelines: BTreeSet::new(),
        }
    }
}

struct RecorderState {
    pid: u32,
    control: Option<CaptureSessionControl>,
    last_trigger_seq: u64,
    last_hotkey_down: bool,
    last_control_poll: Instant,
    catalog: ObjectCatalog,
    frame: FrameAccumulator,
    last_capture_seq: u64,
    last_capture_path: Option<String>,
    last_frame_commands: u64,
    last_error: Option<String>,
}

static RECORDER: Lazy<Mutex<RecorderState>> = Lazy::new(|| {
    let pid = std::process::id();
    let control = read_control_sync(pid);
    let max_cmds = control.as_ref().map_or(100_000, |c| c.max_commands);
    let max_objs = control.as_ref().map_or(250_000, |c| c.max_tracked_objects);
    let mut catalog = ObjectCatalog {
        max_tracked_objects: max_objs,
        ..Default::default()
    };
    if let Some(ref c) = control
        && c.is_attach
    {
        catalog.dropped_catalog_entries = 0;
    }
    Mutex::new(RecorderState {
        pid,
        control,
        last_trigger_seq: 0,
        last_hotkey_down: false,
        last_control_poll: Instant::now() - std::time::Duration::from_secs(10),
        catalog,
        frame: FrameAccumulator::new(max_cmds),
        last_capture_seq: 0,
        last_capture_path: None,
        last_frame_commands: 0,
        last_error: None,
    })
});

fn read_control_sync(pid: u32) -> Option<CaptureSessionControl> {
    let path = control_path_for_pid(pid);
    std::fs::read_to_string(path)
        .ok()
        .and_then(|raw| serde_json::from_str(&raw).ok())
}

fn write_status_sync(st: &RecorderState, state_label: &str) {
    let path = status_path_for_pid(st.pid);
    if let Some(p) = path.parent() {
        let _ = std::fs::create_dir_all(p);
    }
    let tmp = path.with_extension("json.tmp");
    let mode = st
        .control
        .as_ref()
        .map_or("launch", |c| if c.is_attach { "attach" } else { "launch" })
        .to_owned();
    let status = CaptureSessionStatus {
        pid: st.pid,
        session_id: st
            .control
            .as_ref()
            .map(|c| c.session_id.clone())
            .unwrap_or_default(),
        state: state_label.to_owned(),
        active_backend: st.frame.active_backend.clone(),
        detected_apis: st.frame.detected_apis.iter().cloned().collect(),
        adapter: st.frame.adapter.clone(),
        present_count: PRESENT_COUNT.load(Ordering::Relaxed),
        last_capture_seq: st.last_capture_seq,
        last_capture_path: st.last_capture_path.clone(),
        last_frame_commands: st.last_frame_commands,
        last_error: st.last_error.clone(),
        omitted: st.frame.omitted.iter().cloned().collect(),
        alive: true,
        mode,
    };
    if let Ok(txt) = serde_json::to_string_pretty(&status) {
        let _ = std::fs::write(&tmp, txt);
        let _ = std::fs::rename(&tmp, &path);
    }
}

pub fn set_backend_and_adapter(backend: &str, api: &str, adapter: Option<String>) {
    let mut st = RECORDER.lock().unwrap();
    st.frame.active_backend = backend.to_owned();
    st.frame.detected_apis.insert(api.to_owned());
    if adapter.is_some() {
        st.frame.adapter = adapter;
    }
    write_status_sync(&st, "idle");
}

pub fn note_detected_api(api: &str) {
    let mut st = RECORDER.lock().unwrap();
    st.frame.detected_apis.insert(api.to_owned());
}

pub fn publish_status(state_label: &str) {
    let st = RECORDER.lock().unwrap();
    write_status_sync(&st, state_label);
}

pub fn register_queue(handle: usize, kind: QueueKind, label: String) -> u64 {
    let mut st = RECORDER.lock().unwrap();
    if let Some((id, _, _)) = st.catalog.queues.get(&handle) {
        return *id;
    }
    let id = st.catalog.alloc_id();
    st.catalog.queues.insert(handle, (id, kind, label));
    id
}

pub fn register_resource(handle: usize, label: String, kind: String, bytes: Option<u64>) -> u64 {
    let mut st = RECORDER.lock().unwrap();
    if let Some((id, _, _, _)) = st.catalog.resources.get(&handle) {
        return *id;
    }
    if (st.catalog.resources.len() as u64) >= st.catalog.max_tracked_objects {
        st.catalog.dropped_catalog_entries += 1;
        return 0;
    }
    let id = st.catalog.alloc_id();
    st.catalog
        .resources
        .insert(handle, (id, label, kind, bytes));
    id
}

pub fn unregister_resource(handle: usize) {
    let mut st = RECORDER.lock().unwrap();
    let removed = st.catalog.resources.remove(&handle);
    if let Some((id, _, _, _)) = removed
        && CAPTURE_STATE.load(Ordering::Relaxed) == STATE_CAPTURING
    {
        st.frame.events.push(Event {
            cpu_ns: Some(cpu_ns_now()),
            cpu_thread: Some(cpu_tid_now()),
            payload: Payload::ResourceDestroy { id },
        });
    }
}

#[allow(dead_code)]
pub fn set_object_name(handle: usize, label: String) {
    let mut st = RECORDER.lock().unwrap();
    if let Some(q) = st.catalog.queues.get_mut(&handle) {
        q.2 = label.clone();
    }
    if let Some(r) = st.catalog.resources.get_mut(&handle) {
        r.1 = label.clone();
    }
    if let Some(p) = st.catalog.pipelines.get_mut(&handle) {
        p.1 = label;
    }
}

pub fn register_shader_hash(handle: usize, sha256: String) {
    let mut st = RECORDER.lock().unwrap();
    if (st.catalog.shaders.len() as u64) < st.catalog.max_tracked_objects {
        st.catalog.shaders.insert(handle, sha256);
    }
}

pub fn register_pipeline(handle: usize, label: String, shader_hashes: Vec<String>) -> u64 {
    let mut st = RECORDER.lock().unwrap();
    if let Some((id, _, _)) = st.catalog.pipelines.get(&handle) {
        return *id;
    }
    if (st.catalog.pipelines.len() as u64) >= st.catalog.max_tracked_objects {
        st.catalog.dropped_catalog_entries += 1;
        return 0;
    }
    let id = st.catalog.alloc_id();
    st.catalog
        .pipelines
        .insert(handle, (id, label, shader_hashes));
    id
}

pub fn lookup_shader_hashes(shader_handles: &[usize]) -> Vec<String> {
    let st = RECORDER.lock().unwrap();
    shader_handles
        .iter()
        .filter_map(|h| st.catalog.shaders.get(h).cloned())
        .collect()
}

pub fn get_or_register_resource(handle: usize, fallback_label: &str) -> u64 {
    let mut st = RECORDER.lock().unwrap();
    if let Some((id, _, _, _)) = st.catalog.resources.get(&handle) {
        return *id;
    }
    st.frame.omitted.insert(
        "Some resources were referenced without prior creation hooks (e.g. attach mode or external shared resources).".into(),
    );
    let id = st.catalog.alloc_id();
    st.catalog.resources.insert(
        handle,
        (
            id,
            format!("{fallback_label} ({handle:#x})"),
            "unknown".into(),
            None,
        ),
    );
    id
}

pub fn cmd_list_reset(cmd_list: usize, initial_pso: usize) {
    if !is_recording() {
        return;
    }
    let mut st = RECORDER.lock().unwrap();
    let entry = st.frame.cmd_lists.entry(cmd_list).or_default();
    entry.0 = (initial_pso != 0).then_some(initial_pso);
    entry.1.clear();
}

pub fn cmd_list_set_pipeline(cmd_list: usize, pso: usize) {
    if !is_recording() {
        return;
    }
    let mut st = RECORDER.lock().unwrap();
    let entry = st.frame.cmd_lists.entry(cmd_list).or_default();
    entry.0 = (pso != 0).then_some(pso);
}

pub fn cmd_list_push(
    cmd_list: usize,
    kind: CommandKind,
    label: String,
    accesses: Vec<Access>,
    logical_bytes: Option<u64>,
) {
    if !is_recording() {
        return;
    }
    let cpu_ns = cpu_ns_now();
    let cpu_thread = cpu_tid_now();
    let mut st = RECORDER.lock().unwrap();
    let max_cmds = st.frame.max_commands as usize;
    let entry = st.frame.cmd_lists.entry(cmd_list).or_default();
    if entry.1.len() >= max_cmds {
        st.frame.commands_dropped += 1;
        return;
    }
    let pipeline_handle = entry.0;
    entry.1.push(PendingCmd {
        kind,
        label,
        pipeline_handle,
        accesses,
        logical_bytes,
        cpu_ns,
        cpu_thread,
    });
}

#[allow(dead_code)]
pub fn record_marker(label: String) {
    if !is_capturing() {
        return;
    }
    let mut st = RECORDER.lock().unwrap();
    st.frame.events.push(Event {
        cpu_ns: Some(cpu_ns_now()),
        cpu_thread: Some(cpu_tid_now()),
        payload: Payload::Marker { label },
    });
}

fn ensure_queue_emitted(
    st: &mut RecorderState,
    queue_handle: usize,
    default_kind: QueueKind,
) -> u64 {
    let (qid, kind, label) = if let Some(q) = st.catalog.queues.get(&queue_handle) {
        q.clone()
    } else {
        let id = st.catalog.alloc_id();
        let lbl = format!("Queue {queue_handle:#x}");
        st.catalog
            .queues
            .insert(queue_handle, (id, default_kind, lbl.clone()));
        (id, default_kind, lbl)
    };
    if st.frame.emitted_queues.insert(qid) {
        st.frame.events.push(Event {
            cpu_ns: Some(cpu_ns_now()),
            cpu_thread: Some(cpu_tid_now()),
            payload: Payload::Queue {
                id: qid,
                kind,
                label,
            },
        });
    }
    qid
}

fn ensure_pipeline_emitted(st: &mut RecorderState, pso_handle: usize) -> Option<u64> {
    if pso_handle == 0 {
        return None;
    }
    let (pid, label, hashes) = if let Some(p) = st.catalog.pipelines.get(&pso_handle) {
        p.clone()
    } else {
        st.frame.omitted.insert(
            "Some pipelines were bound without prior CreatePipelineState capture (e.g. attach mode).".into(),
        );
        let id = st.catalog.alloc_id();
        let lbl = format!("Pipeline {pso_handle:#x}");
        st.catalog
            .pipelines
            .insert(pso_handle, (id, lbl.clone(), Vec::new()));
        (id, lbl, Vec::new())
    };
    if st.frame.emitted_pipelines.insert(pid) {
        st.frame.events.push(Event {
            cpu_ns: Some(cpu_ns_now()),
            cpu_thread: Some(cpu_tid_now()),
            payload: Payload::Pipeline {
                id: pid,
                label,
                shader_hashes: hashes,
            },
        });
    }
    Some(pid)
}

fn ensure_resource_emitted(st: &mut RecorderState, res_id: u64) {
    if res_id == 0 || !st.frame.emitted_resources.insert(res_id) {
        return;
    }
    if let Some((_, label, kind, bytes)) = st
        .catalog
        .resources
        .values()
        .find(|(id, _, _, _)| *id == res_id)
        .cloned()
    {
        st.frame.events.push(Event {
            cpu_ns: Some(cpu_ns_now()),
            cpu_thread: Some(cpu_tid_now()),
            payload: Payload::ResourceCreate {
                id: res_id,
                label,
                kind,
                bytes,
            },
        });
    }
}

pub fn record_queue_submit(queue_handle: usize, default_kind: QueueKind, cmd_lists: &[usize]) {
    if !is_capturing() {
        return;
    }
    let mut st = RECORDER.lock().unwrap();
    let qid = ensure_queue_emitted(&mut st, queue_handle, default_kind);
    for &cl in cmd_lists {
        let taken = st
            .frame
            .cmd_lists
            .get_mut(&cl)
            .map(|e| std::mem::take(&mut e.1));
        if let Some(cmds) = taken
            && !cmds.is_empty()
        {
            for pending in cmds {
                if st.frame.commands_recorded >= st.frame.max_commands {
                    st.frame.commands_dropped += 1;
                    continue;
                }
                let pipeline_id = pending
                    .pipeline_handle
                    .and_then(|h| ensure_pipeline_emitted(&mut st, h));
                for acc in &pending.accesses {
                    ensure_resource_emitted(&mut st, acc.resource);
                }
                let cid = st.frame.next_cmd_id;
                st.frame.next_cmd_id += 1;
                st.frame.commands_recorded += 1;
                st.frame.events.push(Event {
                    cpu_ns: Some(pending.cpu_ns),
                    cpu_thread: Some(pending.cpu_thread),
                    payload: Payload::Command {
                        id: cid,
                        queue: qid,
                        kind: pending.kind,
                        label: pending.label,
                        pipeline: pipeline_id,
                        accesses: pending.accesses,
                        gpu: None,
                        logical_bytes: pending.logical_bytes,
                    },
                });
            }
        } else {
            if st.frame.commands_recorded >= st.frame.max_commands {
                st.frame.commands_dropped += 1;
                continue;
            }
            st.frame.omitted.insert(
                "One or more submitted command lists contained calls recorded before capture armed.".into(),
            );
            let cid = st.frame.next_cmd_id;
            st.frame.next_cmd_id += 1;
            st.frame.commands_recorded += 1;
            st.frame.events.push(Event {
                cpu_ns: Some(cpu_ns_now()),
                cpu_thread: Some(cpu_tid_now()),
                payload: Payload::Command {
                    id: cid,
                    queue: qid,
                    kind: CommandKind::Other,
                    label: format!("SubmitCommandList ({cl:#x}, pre-armed/empty)"),
                    pipeline: None,
                    accesses: Vec::new(),
                    gpu: None,
                    logical_bytes: None,
                },
            });
        }
    }
}

pub fn record_fence_signal(queue_handle: usize, fence_handle: usize, value: u64) {
    if !is_capturing() {
        return;
    }
    let mut st = RECORDER.lock().unwrap();
    let qid = ensure_queue_emitted(&mut st, queue_handle, QueueKind::Graphics);
    let fid = if let Some(&id) = st.catalog.fences.get(&fence_handle) {
        id
    } else {
        let id = st.catalog.alloc_id();
        st.catalog.fences.insert(fence_handle, id);
        id
    };
    st.frame.events.push(Event {
        cpu_ns: Some(cpu_ns_now()),
        cpu_thread: Some(cpu_tid_now()),
        payload: Payload::FenceSignal {
            queue: qid,
            fence: fid,
            value,
        },
    });
}

pub fn record_fence_wait(queue_handle: usize, fence_handle: usize, value: u64) {
    if !is_capturing() {
        return;
    }
    let mut st = RECORDER.lock().unwrap();
    let qid = ensure_queue_emitted(&mut st, queue_handle, QueueKind::Graphics);
    let fid = if let Some(&id) = st.catalog.fences.get(&fence_handle) {
        id
    } else {
        let id = st.catalog.alloc_id();
        st.catalog.fences.insert(fence_handle, id);
        id
    };
    st.frame.events.push(Event {
        cpu_ns: Some(cpu_ns_now()),
        cpu_thread: Some(cpu_tid_now()),
        payload: Payload::FenceWait {
            queue: qid,
            fence: fid,
            value,
        },
    });
}

fn poll_trigger_and_hotkey(st: &mut RecorderState) -> bool {
    let mut triggered = false;
    if st.last_control_poll.elapsed().as_millis() >= 80 {
        st.last_control_poll = Instant::now();
        if let Some(ctrl) = read_control_sync(st.pid) {
            if ctrl.trigger_seq > st.last_trigger_seq {
                st.last_trigger_seq = ctrl.trigger_seq;
                triggered = true;
            }
            st.frame.max_commands = ctrl.max_commands;
            st.control = Some(ctrl);
        }
    }

    // Also poll Win32 named trigger event instantaneously!
    let ev_name: Vec<u16> = trigger_event_name(st.pid)
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();
    unsafe {
        if let Ok(h) = CreateEventW(None, false, false, PCWSTR(ev_name.as_ptr())) {
            let signaled = WaitForSingleObject(h, 0) == WAIT_OBJECT_0;
            let _ = windows::Win32::Foundation::CloseHandle(h);
            if signaled {
                if let Some(ctrl) = read_control_sync(st.pid) {
                    if ctrl.trigger_seq > st.last_trigger_seq {
                        st.last_trigger_seq = ctrl.trigger_seq;
                    }
                    st.control = Some(ctrl);
                }
                triggered = true;
            }
        }
        let vk = st.control.as_ref().map_or(0x7A, |c| c.hotkey_vk) as i32;
        let down = (GetAsyncKeyState(vk) as u16 & 0x8000) != 0;
        if down && !st.last_hotkey_down {
            triggered = true;
        }
        st.last_hotkey_down = down;
    }
    triggered
}

/// Called at SwapChain Present / vkQueuePresentKHR frame boundary.
pub fn on_present_boundary(queue_handle: usize, swap_label: &str) {
    PRESENT_COUNT.fetch_add(1, Ordering::Relaxed);
    let cur = CAPTURE_STATE.load(Ordering::Relaxed);
    let mut st = RECORDER.lock().unwrap();

    match cur {
        STATE_IDLE => {
            if poll_trigger_and_hotkey(&mut st) {
                st.frame.cmd_lists.clear();
                CAPTURE_STATE.store(STATE_ARMED, Ordering::SeqCst);
                write_status_sync(&st, "armed");
            } else if PRESENT_COUNT.load(Ordering::Relaxed).is_multiple_of(30) {
                write_status_sync(&st, "idle");
            }
        }
        STATE_ARMED => {
            // Frame starts right after this Present boundary.
            let next_id = st.last_capture_seq + 1;
            let max_cmds = st.control.as_ref().map_or(100_000, |c| c.max_commands);
            let old_backend = st.frame.active_backend.clone();
            let old_adapter = st.frame.adapter.clone();
            let old_apis = st.frame.detected_apis.clone();
            let existing_lists = std::mem::take(&mut st.frame.cmd_lists);
            st.frame = FrameAccumulator::new(max_cmds);
            st.frame.frame_id = next_id;
            st.frame.active_backend = old_backend;
            st.frame.adapter = old_adapter;
            st.frame.detected_apis = old_apis;
            st.frame.cmd_lists = existing_lists;
            if st.control.as_ref().is_some_and(|c| c.is_attach) {
                st.frame.omitted.insert(
                    "Attached mid-run: resources/pipelines created prior to attach carry placeholder metadata where unobserved.".into(),
                );
            }
            if st.catalog.dropped_catalog_entries > 0 {
                let msg = format!(
                    "{} resource/pipeline registrations omitted due to tracked object budget.",
                    st.catalog.dropped_catalog_entries
                );
                st.frame.omitted.insert(msg);
            }
            st.frame.events.push(Event {
                cpu_ns: Some(cpu_ns_now()),
                cpu_thread: Some(cpu_tid_now()),
                payload: Payload::BeginFrame {
                    id: next_id,
                    label: format!("Live {swap_label} frame #{next_id}"),
                },
            });
            CAPTURE_STATE.store(STATE_CAPTURING, Ordering::SeqCst);
            write_status_sync(&st, "capturing_frame");
        }
        STATE_CAPTURING => {
            // Frame ends at this Present boundary!
            let qid = ensure_queue_emitted(&mut st, queue_handle, QueueKind::Graphics);
            if st.frame.commands_recorded < st.frame.max_commands {
                let cid = st.frame.next_cmd_id;
                st.frame.next_cmd_id += 1;
                st.frame.commands_recorded += 1;
                st.frame.events.push(Event {
                    cpu_ns: Some(cpu_ns_now()),
                    cpu_thread: Some(cpu_tid_now()),
                    payload: Payload::Command {
                        id: cid,
                        queue: qid,
                        kind: CommandKind::Present,
                        label: swap_label.to_owned(),
                        pipeline: None,
                        accesses: Vec::new(),
                        gpu: None,
                        logical_bytes: None,
                    },
                });
            }
            let fid = st.frame.frame_id;
            if st.frame.commands_dropped > 0 {
                let msg = format!(
                    "{} command records dropped due to per-frame command budget ({}).",
                    st.frame.commands_dropped, st.frame.max_commands
                );
                st.frame.omitted.insert(msg);
            }
            st.frame.omitted.insert(
                "GPU timestamps left unset when hardware query calibration was not instrumented by the hook.".into(),
            );
            st.frame.events.push(Event {
                cpu_ns: Some(cpu_ns_now()),
                cpu_thread: Some(cpu_tid_now()),
                payload: Payload::EndFrame { id: fid },
            });

            CAPTURE_STATE.store(STATE_IDLE, Ordering::SeqCst);

            let out_path = st
                .control
                .as_ref()
                .map(|c| PathBuf::from(&c.output_path))
                .unwrap_or_else(|| {
                    renderlab_core::settings::default_capture_dir()
                        .join(format!("capture_{}_seq{fid}.rlc", st.pid))
                });
            if let Some(p) = out_path.parent() {
                let _ = std::fs::create_dir_all(p);
            }

            let metadata = Metadata {
                application: st
                    .control
                    .as_ref()
                    .and_then(|c| {
                        PathBuf::from(&c.host_executable)
                            .file_name()
                            .map(|s| s.to_string_lossy().into_owned())
                    })
                    .unwrap_or_else(|| format!("PID {}", st.pid)),
                producer: format!(
                    "RenderLab Live Hook v{} ({})",
                    env!("CARGO_PKG_VERSION"),
                    st.frame.active_backend
                ),
                graphics_api: st.frame.active_backend.clone(),
                guest_sha256: st.control.as_ref().and_then(|c| c.guest_sha256.clone()),
                adapter: st.frame.adapter.clone(),
                omitted: st.frame.omitted.iter().cloned().collect(),
            };
            let events = std::mem::take(&mut st.frame.events);
            let cmd_count = st.frame.commands_recorded;
            st.frame.cmd_lists.clear();
            st.last_frame_commands = cmd_count;
            st.last_capture_seq = fid;

            let pid = st.pid;
            write_status_sync(&st, "writing_rlc");
            std::thread::spawn(move || {
                // Ensure unique path if user captured multiple frames rapidly without new control update
                let final_path = if out_path.exists() {
                    out_path.with_file_name(format!(
                        "{}_{}.rlc",
                        out_path
                            .file_stem()
                            .and_then(|s| s.to_str())
                            .unwrap_or("capture"),
                        std::time::SystemTime::now()
                            .duration_since(std::time::UNIX_EPOCH)
                            .map(|d| d.as_millis())
                            .unwrap_or(0)
                    ))
                } else {
                    out_path
                };
                let res = capture::write_file(&final_path, &metadata, |writer| {
                    for ev in &events {
                        writer.event(ev)?;
                    }
                    Ok(())
                });
                let mut st = RECORDER.lock().unwrap();
                if st.pid == pid {
                    match res {
                        Ok(()) => {
                            st.last_capture_path = Some(final_path.to_string_lossy().into_owned());
                            st.last_error = None;
                            write_status_sync(&st, "idle");
                        }
                        Err(e) => {
                            st.last_error = Some(e.to_string());
                            write_status_sync(&st, "error");
                        }
                    }
                }
            });
        }
        _ => {}
    }
}
