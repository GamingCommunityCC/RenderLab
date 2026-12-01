use crate::analysis::{DependencyKind, Report};
use crate::{Result, invalid};
use serde::Serialize;
use std::io::Write;

pub fn dot(report: &Report, mut out: impl Write) -> Result<()> {
    let frame = report
        .frame
        .as_ref()
        .ok_or_else(|| invalid("capture has no selected frame"))?;
    writeln!(out, "digraph renderlab {{")?;
    writeln!(out, "  rankdir=LR;")?;
    for command in &frame.commands {
        let label = command
            .label
            .replace('\\', "\\\\")
            .replace('"', "\\\"")
            .replace(['\r', '\n'], "\\n");
        writeln!(
            out,
            "  c{} [label=\"{}  {}\"];",
            command.id, command.id, label
        )?;
    }
    for edge in &frame.dependencies {
        let (style, label) = match edge.kind {
            DependencyKind::QueueOrder => ("solid", "queue order"),
            DependencyKind::Fence => ("bold", "fence"),
            DependencyKind::ResourceProducer => ("dashed", "inferred resource"),
        };
        writeln!(
            out,
            "  c{} -> c{} [style={style}, label=\"{label}\"];",
            edge.before, edge.after
        )?;
    }
    writeln!(out, "}}")?;
    Ok(())
}

#[derive(Serialize)]
struct TraceEvent<'a> {
    name: &'a str,
    cat: &'static str,
    ph: &'static str,
    s: &'static str,
    ts: f64,
    pid: u32,
    tid: u64,
    args: TraceArgs,
}

#[derive(Serialize)]
struct TraceArgs {
    command: u64,
    queue: u64,
}

/// Export recorded CPU markers. GPU clock domains remain separate in the analysis JSON.
pub fn chrome_trace(report: &Report, mut out: impl Write) -> Result<()> {
    let frame = report
        .frame
        .as_ref()
        .ok_or_else(|| invalid("capture has no selected frame"))?;
    write!(out, "{{\"traceEvents\":[")?;
    let mut comma = false;
    for command in &frame.commands {
        let (Some(timestamp), Some(thread)) = (command.cpu_ns, command.cpu_thread) else {
            continue;
        };
        if comma {
            out.write_all(b",")?;
        }
        serde_json::to_writer(
            &mut out,
            &TraceEvent {
                name: &command.label,
                cat: "renderlab.cpu",
                ph: "i",
                s: "t",
                ts: timestamp as f64 / 1000.0,
                pid: 1,
                tid: thread,
                args: TraceArgs {
                    command: command.id,
                    queue: command.queue,
                },
            },
        )?;
        comma = true;
    }
    writeln!(out, "],\"displayTimeUnit\":\"ms\"}}")?;
    Ok(())
}
