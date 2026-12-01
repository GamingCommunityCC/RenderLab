#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use renderlab_core::{analysis, binary, live_capture, review, settings};
use serde::Serialize;
use serde_json::{Value, json};
use std::collections::HashMap;
use std::io::{BufRead, BufReader, Write};
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};
use tauri::State;

#[derive(Default)]
struct Workspace(Mutex<Option<Arc<Capture>>>);

struct Capture {
    report: analysis::Report,
    commands: HashMap<u64, usize>,
    edges: HashMap<u64, Vec<usize>>,
    snapshots: HashMap<u64, Vec<usize>>,
    gaps: HashMap<u64, u64>,
}

impl Capture {
    fn new(report: analysis::Report) -> Self {
        let mut capture = Self {
            report,
            commands: HashMap::new(),
            edges: HashMap::new(),
            snapshots: HashMap::new(),
            gaps: HashMap::new(),
        };
        if let Some(frame) = &capture.report.frame {
            capture.gaps = review::queue_gaps(frame);
            capture.commands.extend(
                frame
                    .commands
                    .iter()
                    .enumerate()
                    .map(|(i, cmd)| (cmd.id, i)),
            );
            for (i, edge) in frame.dependencies.iter().enumerate() {
                capture.edges.entry(edge.before).or_default().push(i);
                if edge.after != edge.before {
                    capture.edges.entry(edge.after).or_default().push(i);
                }
            }
            for (i, snapshot) in frame.snapshots.iter().enumerate() {
                capture
                    .snapshots
                    .entry(snapshot.command)
                    .or_default()
                    .push(i);
            }
        }
        capture
    }
}

struct ComparisonSession {
    baseline: Arc<Capture>,
    candidate: Capture,
    pairs: Vec<review::CommandPair>,
}

#[derive(Default)]
struct ComparisonWorkspace(Mutex<Option<Arc<ComparisonSession>>>);

#[derive(Serialize)]
struct CaptureView<'a> {
    metadata: &'a renderlab_core::capture::Metadata,
    frame: Option<String>,
    frames: Vec<Value>,
    frame_count: usize,
    queues: Vec<Value>,
    event_count: u64,
    resource_count: usize,
    peak_bytes: u64,
    diagnostics: &'a [analysis::Diagnostic],
}

fn error(e: impl std::fmt::Display) -> String {
    e.to_string()
}

fn current(workspace: &Workspace) -> Result<Arc<Capture>, String> {
    workspace
        .0
        .lock()
        .map_err(error)?
        .clone()
        .ok_or_else(|| "Open a capture first.".into())
}

#[tauri::command]
async fn open_capture(
    path: String,
    frame: Option<String>,
    workspace: State<'_, Workspace>,
    comparison: State<'_, ComparisonWorkspace>,
) -> Result<Value, String> {
    let frame = frame
        .map(|value| value.parse::<u64>())
        .transpose()
        .map_err(error)?;
    let report = tauri::async_runtime::spawn_blocking(move || {
        analysis::analyze(&PathBuf::from(path), frame).map(Capture::new)
    })
    .await
    .map_err(error)?
    .map_err(error)?;
    install(report, &workspace, &comparison)
}

#[tauri::command]
async fn open_sample(
    workspace: State<'_, Workspace>,
    comparison: State<'_, ComparisonWorkspace>,
) -> Result<Value, String> {
    let report = tauri::async_runtime::spawn_blocking(|| {
        let directory = tempfile::tempdir()?;
        let path = directory.path().join("sample.rlc");
        renderlab_core::sample::write(&path, false)?;
        analysis::analyze(&path, None).map(Capture::new)
    })
    .await
    .map_err(error)?
    .map_err(error)?;
    install(report, &workspace, &comparison)
}

fn install(
    capture: Capture,
    workspace: &Workspace,
    comparison: &ComparisonWorkspace,
) -> Result<Value, String> {
    let report = &capture.report;
    let view = serde_json::to_value(CaptureView {
        metadata: &report.metadata,
        frame: report.frame.as_ref().map(|frame| frame.id.to_string()),
        frames: report
            .frames
            .iter()
            .take(200)
            .map(|frame| {
                json!({
                    "id":frame.id.to_string(),"label":short(&frame.label),"commands":frame.commands,
                    "draws":frame.draws,"dispatches":frame.dispatches,"copies":frame.copies
                })
            })
            .collect(),
        frame_count: report.frames.len(),
        queues: report
            .queues
            .iter()
            .take(128)
            .map(|queue| {
                json!({
                    "id":queue.id.to_string(),"kind":queue.kind,"label":short(&queue.label)
                })
            })
            .collect(),
        event_count: report.events,
        resource_count: report.resources.len(),
        peak_bytes: report.peak_known_live_resource_bytes,
        diagnostics: &report.diagnostics[..report.diagnostics.len().min(50)],
    })
    .map_err(error)?;
    *workspace.0.lock().map_err(error)? = Some(Arc::new(capture));
    *comparison.0.lock().map_err(error)? = None;
    Ok(view)
}

#[tauri::command]
async fn commands(
    workspace: State<'_, Workspace>,
    offset: usize,
    filter: String,
    kind: String,
) -> Result<Value, String> {
    let capture = current(&workspace)?;
    tauri::async_runtime::spawn_blocking(move || {
        let Some(frame) = &capture.report.frame else {
            return json!({"items":[],"count":0});
        };
        let needle = filter
            .chars()
            .take(128)
            .collect::<String>()
            .trim()
            .to_lowercase();
        let id_query = needle.strip_prefix('#');
        let mut items = Vec::new();
        let mut count = 0;
        for command in &frame.commands {
            if !kind.is_empty() && kind != command_kind(command.kind) {
                continue;
            }
            let matches = match id_query {
                Some(id) => command.id.to_string() == id,
                None => {
                    needle.is_empty()
                        || command.label.to_lowercase().contains(&needle)
                        || command.id.to_string() == needle
                        || command_kind(command.kind).contains(&needle)
                }
            };
            if matches {
                if count >= offset && items.len() < 100 {
                    items.push(command_row(command, &capture));
                }
                count += 1;
            }
        }
        json!({"items":items,"count":count})
    })
    .await
    .map_err(error)
}

#[tauri::command]
async fn frame_graph(workspace: State<'_, Workspace>) -> Result<Value, String> {
    let capture = current(&workspace)?;
    tauri::async_runtime::spawn_blocking(move || {
        let Some(frame) = &capture.report.frame else {
            return json!({"nodes":[],"edges":[],"queues":[]});
        };
        let nodes: Vec<_> = frame
            .commands
            .iter()
            .map(|command| {
                (
                    command.id.to_string(),
                    command.queue.to_string(),
                    command_kind(command.kind),
                    command.label.chars().take(96).collect::<String>(),
                )
            })
            .collect();
        let mut edges: Vec<_> = frame
            .dependencies
            .iter()
            .map(|edge| {
                (
                    capture.commands[&edge.before],
                    capture.commands[&edge.after],
                    match edge.kind {
                        analysis::DependencyKind::QueueOrder => 0,
                        analysis::DependencyKind::ResourceProducer => 1,
                        analysis::DependencyKind::Fence => 2,
                    },
                )
            })
            .collect();
        edges.dedup();
        let queues: Vec<_> = capture
            .report
            .queues
            .iter()
            .map(|queue| (queue.id.to_string(), short(&queue.label)))
            .collect();
        json!({"nodes":nodes, "edges":edges, "queues":queues})
    })
    .await
    .map_err(error)
}

fn command_kind(kind: renderlab_core::capture::CommandKind) -> &'static str {
    use renderlab_core::capture::CommandKind::*;
    match kind {
        Draw => "draw",
        Dispatch => "dispatch",
        Copy => "copy",
        Barrier => "barrier",
        DispatchRays => "dispatch_rays",
        BuildAccelerationStructure => "build_acceleration_structure",
        Present => "present",
        Other => "other",
    }
}

#[tauri::command]
fn inspect_command(workspace: State<'_, Workspace>, id: String) -> Result<Value, String> {
    let id: u64 = id.parse().map_err(error)?;
    let capture = current(&workspace)?;
    let index = *capture.commands.get(&id).ok_or("Command unavailable.")?;
    Ok(details(&capture, index))
}

fn details(capture: &Capture, index: usize) -> Value {
    let report = &capture.report;
    let frame = report.frame.as_ref().expect("indexed capture has a frame");
    let command = &frame.commands[index];
    let id = command.id;
    let resources = command.accesses.iter().take(256).map(|access| {
        let resource = report.resources.binary_search_by_key(&access.resource, |info| info.id)
            .ok().map(|i| &report.resources[i]);
        json!({"id":access.resource.to_string(), "access":access.mode, "resource":resource.map(|resource| json!({
            "label":short(&resource.label),"bytes":resource.bytes
        }))})
    }).collect::<Vec<_>>();
    let dependency_indices = capture
        .edges
        .get(&id)
        .map(Vec::as_slice)
        .unwrap_or_default();
    let dependencies = dependency_indices
        .iter()
        .take(128)
        .map(|&i| {
            let edge = &frame.dependencies[i];
            let neighbor = if edge.before == id {
                edge.after
            } else {
                edge.before
            };
            let other = &frame.commands[capture.commands[&neighbor]];
            json!({"before":edge.before.to_string(),"after":edge.after.to_string(),"kind":edge.kind,
            "neighbor":command_row(other, capture)})
        })
        .collect::<Vec<_>>();
    let snapshots = capture
        .snapshots
        .get(&id)
        .into_iter()
        .flatten()
        .take(64)
        .map(|&i| &frame.snapshots[i])
        .collect::<Vec<_>>();
    let pipeline = command
        .pipeline
        .and_then(|id| {
            report
                .pipelines
                .binary_search_by_key(&id, |value| value.id)
                .ok()
        })
        .map(|i| &report.pipelines[i]);
    let waits = frame
        .fence_waits
        .get(&id)
        .into_iter()
        .flatten()
        .take(128)
        .map(|wait| {
            json!({
                "fence":wait.fence.to_string(), "value":wait.value.to_string(),
                "signal":wait.signaling_command.map(|id| id.to_string()),
            })
        })
        .collect::<Vec<_>>();
    json!({
        "command": command_row(command, capture), "resources":resources, "dependencies":dependencies,
        "dependency_count":dependency_indices.len(), "access_count":command.accesses.len(),
        "wait_count":frame.fence_waits.get(&id).map_or(0, Vec::len), "waits":waits,
        "guest_links":frame.guest_links.get(&id).map(|links| &links[..links.len().min(64)]),
        "snapshots":snapshots, "pipeline":pipeline,
    })
}

fn short(text: &str) -> String {
    text.chars().take(512).collect()
}

fn command_row(command: &analysis::Command, capture: &Capture) -> Value {
    let report = &capture.report;
    let queue_label = report
        .queues
        .binary_search_by_key(&command.queue, |q| q.id)
        .ok()
        .map(|i| short(&report.queues[i].label));
    json!({
        "id":command.id.to_string(),"queue":command.queue.to_string(),"kind":command.kind,"label":short(&command.label),
        "queue_label":queue_label,"gpu_gap_ns":capture.gaps.get(&command.id),
        "gpu_frequency_hz":command.gpu_frequency_hz.map(|v| v.to_string()),
        "pipeline_id":command.pipeline.map(|id| id.to_string()),
        "gpu_duration_ns":command.gpu_duration_ns, "cpu_ns":command.cpu_ns, "logical_bytes":command.logical_bytes,
        "gpu_begin":command.gpu_begin.map(|v| v.to_string()),"gpu_end":command.gpu_end.map(|v| v.to_string()),
    })
}

#[derive(Default)]
struct StaticWorkspace(Mutex<Option<Arc<renderlab_core::architecture::Architecture>>>);

fn static_current(
    workspace: &StaticWorkspace,
) -> Result<Arc<renderlab_core::architecture::Architecture>, String> {
    workspace
        .0
        .lock()
        .map_err(error)?
        .clone()
        .ok_or_else(|| "Analyze an executable first.".into())
}

fn install_static(
    index: renderlab_core::architecture::Architecture,
    workspace: &StaticWorkspace,
) -> Result<Value, String> {
    let report = &index.binary;
    let families: Vec<_> = index
        .families
        .iter()
        .map(|(name, functions)| json!({"name":name,"count":functions.len()}))
        .collect();
    let result = json!({
        "name":index.source.file_name().unwrap_or_default().to_string_lossy(),
        "sha256":report.sha256,"format":report.format,"architecture":report.architecture,
        "file_bytes":report.file_bytes,"import_count":report.imports.len(),
        "functions":report.unwind_function_sample.len(),"decoded":report.decoded_functions,
        "references":report.graphics_import_references.len(),"callers":report.direct_calls_to_graphics_functions.len(),
        "shaders":report.shader_containers.iter().take(200).collect::<Vec<_>>(),
        "shader_candidates":report.shader_containers.len(),"notices":report.notices,"families":families
    });
    *workspace.0.lock().map_err(error)? = Some(Arc::new(index));
    Ok(result)
}

#[tauri::command]
async fn static_scan(path: String, workspace: State<'_, StaticWorkspace>) -> Result<Value, String> {
    let report = tauri::async_runtime::spawn_blocking(move || {
        renderlab_core::architecture::Architecture::analyze(&PathBuf::from(path), 128)
    })
    .await
    .map_err(error)?
    .map_err(error)?;
    install_static(report, &workspace)
}

#[tauri::command]
async fn static_open(path: String, workspace: State<'_, StaticWorkspace>) -> Result<Value, String> {
    let index = tauri::async_runtime::spawn_blocking(move || {
        renderlab_core::architecture::Architecture::open(&PathBuf::from(path))
    })
    .await
    .map_err(error)?
    .map_err(error)?;
    install_static(index, &workspace)
}

#[tauri::command]
async fn static_save(path: String, workspace: State<'_, StaticWorkspace>) -> Result<(), String> {
    let index = static_current(&workspace)?;
    tauri::async_runtime::spawn_blocking(move || index.save(&PathBuf::from(path)))
        .await
        .map_err(error)?
        .map_err(error)
}

#[tauri::command]
async fn static_functions(
    family: String,
    query: String,
    offset: usize,
    workspace: State<'_, StaticWorkspace>,
) -> Result<Value, String> {
    let index = static_current(&workspace)?;
    tauri::async_runtime::spawn_blocking(move || {
        let (count, functions) = index.find(&family, &query, offset);
        json!({"count":count,"items":functions})
    })
    .await
    .map_err(error)
}

#[tauri::command]
async fn static_function(rva: u32, workspace: State<'_, StaticWorkspace>) -> Result<Value, String> {
    let index = static_current(&workspace)?;
    tauri::async_runtime::spawn_blocking(move || {
        let detail = index.inspect(rva, true).map_err(error)?;
        serde_json::to_value(detail).map_err(error)
    })
    .await
    .map_err(error)?
}

#[tauri::command]
async fn save_sample(path: String) -> Result<(), String> {
    tauri::async_runtime::spawn_blocking(move || {
        renderlab_core::sample::write(&PathBuf::from(path), false)
    })
    .await
    .map_err(error)?
    .map_err(error)
}

#[tauri::command]
async fn compare_capture(
    path: Option<String>,
    frame: Option<String>,
    workspace: State<'_, Workspace>,
    comparison: State<'_, ComparisonWorkspace>,
) -> Result<Value, String> {
    let baseline = current(&workspace)?;
    let frame = frame
        .map(|value| value.parse::<u64>())
        .transpose()
        .map_err(error)?;
    let (session, info) = tauri::async_runtime::spawn_blocking(move || {
        let candidate = match path {
            Some(path) => analysis::analyze(&PathBuf::from(path), frame),
            None => {
                let folder = tempfile::tempdir().map_err(error)?;
                let file = folder.path().join("candidate.rlc");
                renderlab_core::sample::write(&file, true).map_err(error)?;
                analysis::analyze(&file, frame)
            }
        }.map_err(error)?;
        let summary = analysis::compare(&baseline.report, &candidate).map_err(error)?;
        let pairs = review::command_pairs(&baseline.report, &candidate);
        let info = json!({
            "same_guest_binary":summary.same_guest_binary,"comparable_snapshots":summary.comparable_snapshots,
            "first_observed_difference":summary.first_observed_difference.map(|difference| json!({
                "correspondence":difference.correspondence,"resource":difference.resource,
                "left_command":difference.left_command.to_string(),"right_command":difference.right_command.to_string(),
                "left_digest":difference.left_digest,"right_digest":difference.right_digest,
            })),
            "matches":pairs.len(), "baseline_total":baseline.commands.len(),
            "candidate_total":candidate.frame.as_ref().map_or(0, |f| f.commands.len()),
            "candidate_frame":candidate.frame.as_ref().map(|f| f.id.to_string()),
            "candidate_frames":candidate.frames.iter().take(200).map(|f| json!({
                "id":f.id.to_string(),"label":short(&f.label),
            })).collect::<Vec<_>>(),
        });
        Ok::<_, String>((ComparisonSession { baseline, candidate: Capture::new(candidate), pairs }, info))
    }).await.map_err(error)??;
    *comparison.0.lock().map_err(error)? = Some(Arc::new(session));
    Ok(info)
}

fn current_comparison(comparison: &ComparisonWorkspace) -> Result<Arc<ComparisonSession>, String> {
    comparison
        .0
        .lock()
        .map_err(error)?
        .clone()
        .ok_or_else(|| "Choose a candidate capture first.".into())
}

#[tauri::command]
async fn comparison_page(
    comparison: State<'_, ComparisonWorkspace>,
    offset: usize,
    changed: bool,
) -> Result<Value, String> {
    let session = current_comparison(&comparison)?;
    tauri::async_runtime::spawn_blocking(move || {
    let left_frame = session
        .baseline
        .report
        .frame
        .as_ref()
        .ok_or("Missing baseline frame.")?;
    let right_frame = session
        .candidate
        .report
        .frame
        .as_ref()
        .ok_or("Missing candidate frame.")?;
    let mut count = 0;
    let mut items = Vec::new();
    for (index, pair) in session.pairs.iter().enumerate() {
        let a = &left_frame.commands[pair.baseline];
        let b = &right_frame.commands[pair.candidate];
        let gap_a = session.baseline.gaps.get(&a.id);
        let gap_b = session.candidate.gaps.get(&b.id);
        let differs = a
            .gpu_duration_ns
            .zip(b.gpu_duration_ns)
            .is_some_and(|(x, y)| x != y)
            || gap_a.zip(gap_b).is_some_and(|(x, y)| x != y);
        if changed && !differs {
            continue;
        }
        if count >= offset && items.len() < 50 {
            items.push(json!({"index":index, "basis":pair.basis,
                "left":command_row(a, &session.baseline),"right":command_row(b, &session.candidate)}));
        }
        count += 1;
    }
    Ok(json!({"items":items,"count":count}))
    }).await.map_err(error)?
}

#[tauri::command]
fn compare_commands(
    comparison: State<'_, ComparisonWorkspace>,
    index: usize,
) -> Result<Value, String> {
    let session = current_comparison(&comparison)?;
    let pair = session
        .pairs
        .get(index)
        .ok_or("Matched commands unavailable.")?;
    Ok(json!({"left":details(&session.baseline, pair.baseline),
        "right":details(&session.candidate, pair.candidate)}))
}

#[tauri::command]
async fn probe_binary(path: String) -> Result<Value, String> {
    tauri::async_runtime::spawn_blocking(move || {
        let probe = binary::quick_probe(&PathBuf::from(path)).map_err(error)?;
        serde_json::to_value(probe).map_err(error)
    })
    .await
    .map_err(error)?
}

#[tauri::command]
async fn list_live_processes() -> Result<Value, String> {
    tauri::async_runtime::spawn_blocking(|| {
        let list = live_capture::list_processes().map_err(error)?;
        serde_json::to_value(list).map_err(error)
    })
    .await
    .map_err(error)?
}

#[tauri::command]
async fn launch_capture_session(req: live_capture::SessionLaunchRequest) -> Result<Value, String> {
    tauri::async_runtime::spawn_blocking(move || {
        let started = live_capture::launch_and_arm(&req).map_err(error)?;
        serde_json::to_value(started).map_err(error)
    })
    .await
    .map_err(error)?
}

#[tauri::command]
async fn attach_capture_session(req: live_capture::SessionAttachRequest) -> Result<Value, String> {
    tauri::async_runtime::spawn_blocking(move || {
        let started = live_capture::attach_process(&req).map_err(error)?;
        serde_json::to_value(started).map_err(error)
    })
    .await
    .map_err(error)?
}

#[tauri::command]
fn trigger_capture_session(pid: u32) -> Result<u64, String> {
    live_capture::trigger_capture(pid).map_err(error)
}

#[tauri::command]
async fn poll_capture_session(pid: u32) -> Result<Value, String> {
    tauri::async_runtime::spawn_blocking(move || {
        serde_json::to_value(live_capture::poll_status(pid)).map_err(error)
    })
    .await
    .map_err(error)?
}

#[tauri::command]
fn stop_capture_session(pid: u32, kill_launched: bool) -> Result<(), String> {
    live_capture::stop_session(pid, kill_launched).map_err(error)
}

#[tauri::command]
fn get_settings() -> settings::AppSettings {
    settings::load()
}

#[tauri::command]
fn save_settings(cfg: settings::AppSettings) -> Result<String, String> {
    let p = settings::save(&cfg).map_err(error)?;
    Ok(p.to_string_lossy().into_owned())
}

#[tauri::command]
fn reset_settings() -> Result<settings::AppSettings, String> {
    let def = settings::AppSettings::default();
    settings::save(&def).map_err(error)?;
    Ok(def)
}

#[tauri::command]
fn generate_mcp_config(capture_path: Option<String>, cfg: settings::AppSettings) -> String {
    let p = capture_path.map(PathBuf::from);
    settings::mcp_snippet(&cfg, p.as_deref())
}

#[tauri::command]
async fn test_mcp_server(
    capture_path: String,
    cfg: settings::AppSettings,
) -> Result<Value, String> {
    tauri::async_runtime::spawn_blocking(move || {
        let cap = capture_path.trim();
        let target = if cap.is_empty() {
            cfg.mcp_capture_path.trim()
        } else {
            cap
        };
        if target.is_empty() || !PathBuf::from(target).is_file() {
            return Err("Select or capture an existing .rlc file before testing MCP server.".into());
        }
        let bin = if cfg.mcp_binary_path.trim().is_empty() {
            settings::detect_cli_binary()
        } else {
            cfg.mcp_binary_path.clone()
        };
        let mut cmd = Command::new(&bin);
        cmd.args(["mcp", target]);
        if let Some(frame) = cfg.mcp_frame_id {
            cmd.arg("--frame").arg(frame.to_string());
        }
        let mut child = cmd
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| format!("Failed to spawn '{bin}': {e}"))?;

        let mut stdin = child.stdin.take().ok_or("Missing child stdin")?;
        let stdout = child.stdout.take().ok_or("Missing child stdout")?;
        let mut reader = BufReader::new(stdout);

        let proto = if cfg.mcp_protocol_version.is_empty() {
            "2025-11-25"
        } else {
            cfg.mcp_protocol_version.as_str()
        };
        let req_init = json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":proto,"capabilities":{},"clientInfo":{"name":"RenderLab-Settings","version":"0.1.0"}}});
        let req_inited = json!({"jsonrpc":"2.0","method":"notifications/initialized"});
        let req_tools = json!({"jsonrpc":"2.0","id":2,"method":"tools/list"});
        let req_overview = json!({"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"renderlab_overview","arguments":{}}});

        for msg in [&req_init, &req_inited, &req_tools, &req_overview] {
            writeln!(stdin, "{msg}").map_err(error)?;
        }
        stdin.flush().map_err(error)?;
        drop(stdin);

        let mut line = String::new();
        let mut responses = Vec::new();
        while reader.read_line(&mut line).map_err(error)? > 0 {
            if let Ok(v) = serde_json::from_str::<Value>(line.trim()) {
                responses.push(v);
            }
            line.clear();
            if responses.len() >= 3 {
                break;
            }
        }
        let _ = child.kill();
        let _ = child.wait();

        if responses.len() < 3 {
            return Err("MCP server exited before completing initialize + tools/list + overview".into());
        }
        Ok(json!({
            "ok": true,
            "binary": bin,
            "capture": target,
            "initialize": responses[0]["result"],
            "tools": responses[1]["result"]["tools"],
            "overview": responses[2]["result"]["structuredContent"]
        }))
    })
    .await
    .map_err(error)?
}

#[tauri::command]
fn list_recent_captures(output_dir: String) -> Vec<Value> {
    let dir = if output_dir.trim().is_empty() {
        settings::default_capture_dir()
    } else {
        PathBuf::from(output_dir.trim())
    };
    let Ok(rd) = std::fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut entries: Vec<_> = rd
        .flatten()
        .filter_map(|e| {
            let p = e.path();
            if p.extension().and_then(|s| s.to_str()) == Some("rlc") {
                let meta = e.metadata().ok()?;
                let modified = meta
                    .modified()
                    .ok()
                    .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                    .map(|d| d.as_secs())
                    .unwrap_or(0);
                Some((modified, p, meta.len()))
            } else {
                None
            }
        })
        .collect();
    entries.sort_by_key(|a| std::cmp::Reverse(a.0));
    entries
        .into_iter()
        .take(25)
        .map(|(modified, p, bytes)| {
            json!({
                "name": p.file_name().unwrap_or_default().to_string_lossy(),
                "path": p.to_string_lossy(),
                "bytes": bytes,
                "modified_epoch": modified,
            })
        })
        .collect()
}

fn main() {
    tauri::Builder::default()
        .plugin(tauri_plugin_dialog::init())
        .manage(Workspace::default())
        .manage(ComparisonWorkspace::default())
        .manage(StaticWorkspace::default())
        .invoke_handler(tauri::generate_handler![
            open_capture,
            open_sample,
            commands,
            inspect_command,
            frame_graph,
            static_scan,
            static_open,
            static_save,
            static_functions,
            static_function,
            save_sample,
            compare_capture,
            comparison_page,
            compare_commands,
            probe_binary,
            list_live_processes,
            launch_capture_session,
            attach_capture_session,
            trigger_capture_session,
            poll_capture_session,
            stop_capture_session,
            get_settings,
            save_settings,
            reset_settings,
            generate_mcp_config,
            test_mcp_server,
            list_recent_captures
        ])
        .run(tauri::generate_context!())
        .expect("RenderLab desktop stopped");
}
