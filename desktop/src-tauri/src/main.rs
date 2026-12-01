#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use renderlab_core::{analysis, binary};
use serde::Serialize;
use serde_json::{Value, json};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use tauri::State;

#[derive(Default)]
struct Workspace(Mutex<Option<Arc<analysis::Report>>>);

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

fn current(workspace: &Workspace) -> Result<Arc<analysis::Report>, String> {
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
) -> Result<Value, String> {
    let frame = frame
        .map(|value| value.parse::<u64>())
        .transpose()
        .map_err(error)?;
    let report = tauri::async_runtime::spawn_blocking(move || {
        analysis::analyze(&PathBuf::from(path), frame)
    })
    .await
    .map_err(error)?
    .map_err(error)?;
    install(report, &workspace)
}

#[tauri::command]
async fn open_sample(workspace: State<'_, Workspace>) -> Result<Value, String> {
    let report = tauri::async_runtime::spawn_blocking(|| {
        let directory = tempfile::tempdir()?;
        let path = directory.path().join("sample.rlc");
        renderlab_core::sample::write(&path, false)?;
        analysis::analyze(&path, None)
    })
    .await
    .map_err(error)?
    .map_err(error)?;
    install(report, &workspace)
}

fn install(report: analysis::Report, workspace: &Workspace) -> Result<Value, String> {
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
    *workspace.0.lock().map_err(error)? = Some(Arc::new(report));
    Ok(view)
}

#[tauri::command]
fn commands(
    workspace: State<'_, Workspace>,
    offset: usize,
    filter: String,
) -> Result<Value, String> {
    let report = current(&workspace)?;
    let Some(frame) = &report.frame else {
        return Ok(json!({"items":[],"edges":[],"count":0}));
    };
    let needle = filter.chars().take(128).collect::<String>().to_lowercase();
    let matches = |command: &&analysis::Command| {
        needle.is_empty()
            || command.label.to_lowercase().contains(&needle)
            || command.id.to_string() == needle
            || format!("{:?}", command.kind).to_lowercase() == needle
    };
    let count = frame.commands.iter().filter(matches).count();
    let items: Vec<_> = frame
        .commands
        .iter()
        .filter(matches)
        .skip(offset)
        .take(100)
        .collect();
    let ids: std::collections::BTreeSet<_> = items.iter().map(|cmd| cmd.id).collect();
    let edges: Vec<_> = frame
        .dependencies
        .iter()
        .filter(|edge| ids.contains(&edge.before) && ids.contains(&edge.after))
        .take(1000)
        .collect();
    Ok(json!({
        "items":items.into_iter().map(command_row).collect::<Vec<_>>(),
        "edges":edges.into_iter().map(edge_row).collect::<Vec<_>>(),"count":count
    }))
}

#[tauri::command]
fn inspect_command(workspace: State<'_, Workspace>, id: String) -> Result<Value, String> {
    let id: u64 = id.parse().map_err(error)?;
    let report = current(&workspace)?;
    let frame = report
        .frame
        .as_ref()
        .ok_or("Capture has no selected frame.")?;
    let command = frame
        .commands
        .iter()
        .find(|command| command.id == id)
        .ok_or("Command unavailable.")?;
    let resources = command
        .accesses
        .iter()
        .take(256)
        .filter_map(|access| {
            let index = report
                .resources
                .binary_search_by_key(&access.resource, |info| info.id)
                .ok()?;
            Some(json!({"access":access.mode, "resource":&report.resources[index]}))
        })
        .collect::<Vec<_>>();
    let dependencies = frame
        .dependencies
        .iter()
        .filter(|edge| edge.before == id || edge.after == id)
        .take(128)
        .collect::<Vec<_>>();
    let snapshots = frame
        .snapshots
        .iter()
        .filter(|snapshot| snapshot.command == id)
        .take(64)
        .collect::<Vec<_>>();
    let pipeline = command
        .pipeline
        .and_then(|id| {
            report
                .pipelines
                .binary_search_by_key(&id, |value| value.id)
                .ok()
        })
        .map(|index| &report.pipelines[index]);
    Ok(json!({
        "command": command_row(command), "resources":resources, "dependencies":dependencies.into_iter().map(edge_row).collect::<Vec<_>>(),
        "guest_links":frame.guest_links.get(&id), "snapshots":snapshots, "pipeline": pipeline,
    }))
}

fn short(text: &str) -> String {
    text.chars().take(512).collect()
}

fn command_row(command: &analysis::Command) -> Value {
    json!({
        "id":command.id.to_string(),"queue":command.queue.to_string(),"kind":command.kind,"label":short(&command.label),
        "gpu_duration_ns":command.gpu_duration_ns, "cpu_ns":command.cpu_ns, "logical_bytes":command.logical_bytes,
        "gpu_begin":command.gpu_begin.map(|v| v.to_string()),"gpu_end":command.gpu_end.map(|v| v.to_string()),
    })
}

fn edge_row(edge: &analysis::Dependency) -> Value {
    json!({"before":edge.before.to_string(),"after":edge.after.to_string(),"kind":edge.kind})
}

#[tauri::command]
async fn static_scan(path: String) -> Result<Value, String> {
    let report = tauri::async_runtime::spawn_blocking(move || {
        binary::analyze(&PathBuf::from(path), Default::default())
    })
    .await
    .map_err(error)?
    .map_err(error)?;
    let imports = report
        .imports
        .iter()
        .filter(|entry| entry.graphics_family.is_some())
        .take(200)
        .collect::<Vec<_>>();
    Ok(json!({
        "sha256":report.sha256,"format":report.format,"architecture":report.architecture,
        "file_bytes":report.file_bytes,"sections":report.sections,"import_count":report.imports.len(),
        "imports":imports,"functions":report.unwind_functions,"decoded":report.decoded_functions,
        "references":report.graphics_import_references.len(),"callers":report.direct_calls_to_graphics_functions.len(),
        "shader_candidates":report.shader_containers.len(),"notices":report.notices
    }))
}

#[tauri::command]
async fn compare_capture(path: String, workspace: State<'_, Workspace>) -> Result<Value, String> {
    let left = current(&workspace)?;
    let report = tauri::async_runtime::spawn_blocking(move || {
        let right = analysis::analyze(&PathBuf::from(path), None)?;
        analysis::compare(&left, &right)
    })
    .await
    .map_err(error)?
    .map_err(error)?;
    Ok(json!({
        "same_guest_binary":report.same_guest_binary,"comparable_snapshots":report.comparable_snapshots,
        "first_observed_difference":report.first_observed_difference.map(|difference| json!({
            "correspondence":difference.correspondence,"resource":difference.resource,
            "left_command":difference.left_command.to_string(),"right_command":difference.right_command.to_string()
        }))
    }))
}

fn main() {
    tauri::Builder::default()
        .plugin(tauri_plugin_dialog::init())
        .manage(Workspace::default())
        .invoke_handler(tauri::generate_handler![
            open_capture,
            open_sample,
            commands,
            inspect_command,
            static_scan,
            compare_capture
        ])
        .run(tauri::generate_context!())
        .expect("RenderLab desktop stopped");
}
