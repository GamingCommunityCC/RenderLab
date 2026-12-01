use clap::{Parser, Subcommand};
use renderlab_core::{analysis, binary, live_capture, project, sample, settings};
use std::io::Write;
use std::path::PathBuf;
use std::time::Instant;

#[cfg(windows)]
mod d3d12;
mod mcp;

#[derive(Parser)]
#[command(
    version,
    about = "Graphics capture and static binary analysis workbench"
)]
struct Cli {
    #[command(subcommand)]
    command: Operation,
}

#[derive(Subcommand)]
enum Operation {
    /// Index an executable and save the static research project.
    Research {
        binary: PathBuf,
        project: PathBuf,
        #[arg(long, default_value_t = 128)]
        code_mib: usize,
    },
    /// Query the indexed function list in a saved research project.
    Functions {
        project: PathBuf,
        #[arg(long, default_value = "")]
        family: String,
        #[arg(long, default_value = "")]
        rva: String,
        #[arg(long, default_value_t = 0)]
        offset: usize,
    },
    /// Inspect assembly and graphics evidence for a function start RVA.
    Function { project: PathBuf, rva: String },
    /// Stream a selected frame's dependency graph or CPU event timeline to stdout.
    Export {
        path: PathBuf,
        #[arg(long)]
        frame: Option<u64>,
        #[arg(long, value_enum)]
        format: ExportFormat,
    },
    /// Serve read-only MCP tools for an explicitly selected local capture on stdio.
    Mcp {
        capture: PathBuf,
        #[arg(long)]
        frame: Option<u64>,
    },
    /// Analyze an executable on disk. The executable is never launched.
    Static {
        path: PathBuf,
        #[arg(long, default_value_t = 128)]
        code_mib: usize,
        #[arg(long)]
        json: bool,
    },
    /// Analyze an RLC capture and build the selected frame's dependency graph.
    Analyze {
        path: PathBuf,
        #[arg(long)]
        frame: Option<u64>,
        #[arg(long)]
        json: bool,
    },
    /// Validate RLC framing, records, and frame analysis.
    Validate { path: PathBuf },
    /// Show measured GPU durations and the bounded dependency estimate.
    Profile {
        path: PathBuf,
        #[arg(long)]
        frame: Option<u64>,
    },
    /// Compare output digests from comparable passes in two captures.
    Compare {
        left: PathBuf,
        right: PathBuf,
        #[arg(long)]
        left_frame: Option<u64>,
        #[arg(long)]
        right_frame: Option<u64>,
    },
    /// Generate an authored capture for graph and comparison testing.
    Fixture {
        output: PathBuf,
        #[arg(long)]
        alternate: bool,
    },
    /// Run the explicitly instrumented D3D12 workload and write a capture.
    CaptureD3d12 { output: PathBuf },
    /// Create an empty local project database.
    Init { project: PathBuf },
    /// Index capture and frame summaries in a project.
    Import {
        capture: PathBuf,
        #[arg(long)]
        project: PathBuf,
    },
    /// List projects' indexed capture records or frame records.
    List {
        project: PathBuf,
        #[arg(long)]
        capture: Option<i64>,
        #[arg(long, default_value_t = 0)]
        offset: i64,
        #[arg(long, default_value_t = 50)]
        limit: u32,
    },
    /// Generate, validate and time a synthetic stream of RLC events.
    Benchmark {
        output: PathBuf,
        #[arg(long, default_value_t = 5000)]
        frames: u64,
        #[arg(long, default_value_t = 200)]
        commands_per_frame: u64,
    },
    /// Probe an executable on disk to detect architecture and graphics API imports without launching.
    Probe { path: PathBuf },
    /// List running graphics processes and whether live attach or launch-through-RenderLab is supported.
    Processes,
    /// Launch a host executable armed with RenderLab live capture hooks (D3D12 + Vulkan).
    CaptureLaunch {
        host: PathBuf,
        #[arg(long, default_value = "")]
        args: String,
        #[arg(long, default_value = "")]
        workdir: String,
        #[arg(long)]
        guest: Option<PathBuf>,
        #[arg(long)]
        output_dir: Option<PathBuf>,
        #[arg(long, default_value = "auto")]
        backend: String,
        #[arg(long, default_value = "F11")]
        hotkey: String,
        #[arg(long)]
        wait_for_capture_ms: Option<u64>,
        #[arg(long)]
        trigger_after_ms: Option<u64>,
    },
    /// Attach to an already-running process where supported and arm one-frame capture.
    CaptureAttach {
        pid: u32,
        #[arg(long)]
        guest: Option<PathBuf>,
        #[arg(long)]
        output_dir: Option<PathBuf>,
        #[arg(long, default_value = "auto")]
        backend: String,
        #[arg(long, default_value = "F11")]
        hotkey: String,
    },
    /// Trigger a one-frame capture on an armed RenderLab capture session PID.
    CaptureTrigger { pid: u32 },
    /// Read current live capture status for a RenderLab session PID.
    CaptureStatus { pid: u32 },
}

#[derive(Clone, Copy, clap::ValueEnum)]
enum ExportFormat {
    Dot,
    ChromeTrace,
}

fn run(cli: Cli) -> renderlab_core::Result<()> {
    match cli.command {
        Operation::Research {
            binary,
            project,
            code_mib,
        } => {
            let start = Instant::now();
            let index = renderlab_core::architecture::Architecture::analyze(&binary, code_mib)?;
            let scan_ms = start.elapsed().as_secs_f64() * 1000.0;
            let start = Instant::now();
            index.save(&project)?;
            print_json(
                &serde_json::json!({"functions":index.binary.unwind_function_sample.len(),
                "decoded":index.binary.decoded_functions,"direct_graphics_references":index.binary.graphics_import_references.len(),
                "call_edges":index.binary.direct_calls_to_graphics_functions.len(),"shader_references":index.binary.shader_references.len(),"shader_candidates":index.binary.shader_containers.len(),
                "families":index.families.iter().map(|(name, ids)| (name, ids.len())).collect::<std::collections::BTreeMap<_,_>>(),
                "scan_ms":scan_ms,"index_save_ms":start.elapsed().as_secs_f64()*1000.0,"project_bytes":std::fs::metadata(project)?.len()}),
            )?;
        }
        Operation::Functions {
            project,
            family,
            rva,
            offset,
        } => {
            let index = renderlab_core::architecture::Architecture::open(&project)?;
            let (total, items) = index.find(&family, &rva, offset);
            print_json(&serde_json::json!({"total":total,"items":items}))?;
        }
        Operation::Function { project, rva } => {
            let index = renderlab_core::architecture::Architecture::open(&project)?;
            let rva =
                u32::from_str_radix(rva.trim_start_matches("0x").trim_start_matches("0X"), 16)
                    .map_err(|error| renderlab_core::Error::Invalid(error.to_string()))?;
            print_json(&index.inspect(rva, true)?)?;
        }
        Operation::Export {
            path,
            frame,
            format,
        } => {
            let report = analysis::analyze(&path, frame)?;
            let mut out = std::io::BufWriter::new(std::io::stdout().lock());
            match format {
                ExportFormat::Dot => renderlab_core::export::dot(&report, &mut out)?,
                ExportFormat::ChromeTrace => {
                    renderlab_core::export::chrome_trace(&report, &mut out)?
                }
            }
            out.flush()?;
        }
        Operation::Mcp { capture, frame } => mcp::serve(&capture, frame)?,
        Operation::Static {
            path,
            code_mib,
            json,
        } => {
            let result = binary::analyze(
                &path,
                binary::StaticOptions {
                    max_code_bytes: code_mib.min(256) * 1024 * 1024,
                    ..Default::default()
                },
            )?;
            if json {
                print_json(&result)?;
            } else {
                println!(
                    "{} {} · {} bytes · SHA-256 {}",
                    result.format, result.architecture, result.file_bytes, result.sha256
                );
                println!(
                    "{} sections · {} imports · {} exports",
                    result.sections.len(),
                    result.imports.len(),
                    result.exports.len()
                );
                println!(
                    "{} unwind ranges · {} decoded · {} graphics import references · {} candidate caller edges",
                    result.unwind_functions,
                    result.decoded_functions,
                    result.graphics_import_references.len(),
                    result.direct_calls_to_graphics_functions.len()
                );
                for import in result
                    .imports
                    .iter()
                    .filter(|import| import.graphics_family.is_some())
                    .take(30)
                {
                    println!("  {}!{}", import.library, import.symbol);
                }
                println!(
                    "{} structurally valid DXBC candidates",
                    result.shader_containers.len()
                );
                for notice in &result.notices {
                    println!("{notice}");
                }
            }
        }
        Operation::Analyze { path, frame, json } => {
            let report = analysis::analyze(&path, frame)?;
            if json {
                print_json(&report)?;
            } else {
                println!(
                    "{} · {} · {}",
                    report.metadata.application,
                    report.metadata.producer,
                    report.metadata.graphics_api
                );
                println!(
                    "{} events · {} frames · {} resources · {} diagnostics",
                    report.events,
                    report.frames.len(),
                    report.resources.len(),
                    report.diagnostics.len()
                );
                if let Some(frame) = &report.frame {
                    println!(
                        "Frame {} · {} commands · {} dependency edges",
                        frame.id,
                        frame.commands.len(),
                        frame.dependencies.len()
                    );
                    for command in frame.commands.iter().take(40) {
                        println!(
                            "  {:>6}  {:<18?}  {}",
                            command.id, command.kind, command.label
                        );
                    }
                }
            }
        }
        Operation::Validate { path } => {
            let report = analysis::analyze(&path, None)?;
            print_json(
                &serde_json::json!({"status": "valid", "events": report.events, "frames": report.frames.len()}),
            )?;
        }
        Operation::Profile { path, frame } => {
            let report = analysis::analyze(&path, frame)?;
            let frame = report
                .frame
                .as_ref()
                .ok_or_else(|| renderlab_core::Error::Invalid("capture has no frames".into()))?;
            let estimate = analysis::critical_path(frame);
            print_json(
                &serde_json::json!({"frame":frame.id,"estimate":estimate,"commands":frame.commands}),
            )?;
        }
        Operation::Compare {
            left,
            right,
            left_frame,
            right_frame,
        } => {
            let a = analysis::analyze(&left, left_frame)?;
            let b = analysis::analyze(&right, right_frame)?;
            print_json(&analysis::compare(&a, &b)?)?;
        }
        Operation::Fixture { output, alternate } => sample::write(&output, alternate)?,
        Operation::CaptureD3d12 { output } => {
            #[cfg(windows)]
            {
                print_json(&d3d12::capture(&output)?)?;
            }
            #[cfg(not(windows))]
            {
                let _ = output;
                return Err(renderlab_core::Error::Invalid(
                    "D3D12 capture requires Windows".into(),
                ));
            }
        }
        Operation::Init { project } => {
            project::Project::create(&project)?;
        }
        Operation::Import { capture, project } => {
            let id = project::Project::open(&project)?.import(&capture)?;
            print_json(&serde_json::json!({"capture_id":id}))?;
        }
        Operation::List {
            project,
            capture,
            offset,
            limit,
        } => {
            let project = project::Project::open_read_only(&project)?;
            if let Some(id) = capture {
                print_json(&project.frames(id, offset, limit)?)?;
            } else {
                print_json(&project.captures(offset, limit)?)?;
            }
        }
        Operation::Benchmark {
            output,
            frames,
            commands_per_frame,
        } => {
            if frames == 0
                || frames > 50_000
                || commands_per_frame == 0
                || commands_per_frame > analysis::MAX_FRAME_COMMANDS as u64
                || (u128::from(commands_per_frame) + 2) * u128::from(frames) + 1
                    > u128::from(renderlab_core::capture::MAX_EVENTS)
            {
                return Err(renderlab_core::Error::Invalid(
                    "benchmark dimensions are outside the supported budget".into(),
                ));
            }
            let start = Instant::now();
            sample::write_batch(&output, frames, commands_per_frame)?;
            let write_ms = start.elapsed().as_secs_f64() * 1_000.0;
            let file_bytes = std::fs::metadata(&output)?.len();
            let start = Instant::now();
            let result = analysis::analyze(&output, None)?;
            let initial_read_ms = start.elapsed().as_secs_f64() * 1_000.0;
            let start = Instant::now();
            analysis::analyze(&output, None)?;
            let repeat_read_ms = start.elapsed().as_secs_f64() * 1_000.0;
            print_json(&serde_json::json!({
                "events":result.events,"frames":frames,"file_bytes":file_bytes,
                "write_ms":write_ms,"initial_read_ms":initial_read_ms,"repeat_read_ms":repeat_read_ms,
                "method":"synthetic authored commands, initial read follows writing without OS cache eviction"
            }))?;
        }
        Operation::Probe { path } => {
            print_json(&binary::quick_probe(&path)?)?;
        }
        Operation::Processes => {
            print_json(&live_capture::list_processes()?)?;
        }
        Operation::CaptureLaunch {
            host,
            args,
            workdir,
            guest,
            output_dir,
            backend,
            hotkey,
            wait_for_capture_ms,
            trigger_after_ms,
        } => {
            let cfg = settings::load();
            let started = live_capture::launch_and_arm(&live_capture::SessionLaunchRequest {
                host_exe: host.to_string_lossy().into_owned(),
                args,
                working_dir: workdir,
                guest_exe: guest.map(|p| p.to_string_lossy().into_owned()),
                output_dir: output_dir
                    .map(|p| p.to_string_lossy().into_owned())
                    .unwrap_or(cfg.capture_output_dir),
                backend_mode: backend,
                hotkey,
                max_commands: cfg.max_frame_commands,
                max_tracked_objects: cfg.max_tracked_objects,
            })?;
            if let Some(delay) = trigger_after_ms {
                std::thread::sleep(std::time::Duration::from_millis(delay));
                let _ = live_capture::trigger_capture(started.pid);
            }
            if let Some(wait_ms) = wait_for_capture_ms {
                let deadline = Instant::now() + std::time::Duration::from_millis(wait_ms);
                let mut final_status = live_capture::poll_status(started.pid);
                while Instant::now() < deadline {
                    std::thread::sleep(std::time::Duration::from_millis(50));
                    final_status = live_capture::poll_status(started.pid);
                    if final_status.last_capture_path.is_some()
                        || !final_status.alive
                        || final_status.state == "error"
                    {
                        break;
                    }
                }
                print_json(&serde_json::json!({
                    "session": started,
                    "status": final_status
                }))?;
            } else {
                print_json(&started)?;
            }
        }
        Operation::CaptureAttach {
            pid,
            guest,
            output_dir,
            backend,
            hotkey,
        } => {
            let cfg = settings::load();
            let started = live_capture::attach_process(&live_capture::SessionAttachRequest {
                pid,
                guest_exe: guest.map(|p| p.to_string_lossy().into_owned()),
                output_dir: output_dir
                    .map(|p| p.to_string_lossy().into_owned())
                    .unwrap_or(cfg.capture_output_dir),
                backend_mode: backend,
                hotkey,
                max_commands: cfg.max_frame_commands,
                max_tracked_objects: cfg.max_tracked_objects,
            })?;
            print_json(&started)?;
        }
        Operation::CaptureTrigger { pid } => {
            let seq = live_capture::trigger_capture(pid)?;
            print_json(&serde_json::json!({"pid": pid, "trigger_seq": seq}))?;
        }
        Operation::CaptureStatus { pid } => {
            print_json(&live_capture::poll_status(pid))?;
        }
    }
    Ok(())
}

fn print_json(data: &impl serde::Serialize) -> renderlab_core::Result<()> {
    let mut out = std::io::BufWriter::new(std::io::stdout().lock());
    serde_json::to_writer_pretty(&mut out, data)?;
    writeln!(out)?;
    out.flush()?;
    Ok(())
}

fn main() -> std::process::ExitCode {
    match run(Cli::parse()) {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(renderlab_core::Error::Io(error)) if error.kind() == std::io::ErrorKind::BrokenPipe => {
            std::process::ExitCode::SUCCESS
        }
        Err(error) => {
            eprintln!("renderlab: {error}");
            std::process::ExitCode::FAILURE
        }
    }
}
