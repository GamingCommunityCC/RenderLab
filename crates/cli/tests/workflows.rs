use serde_json::{Value, json};
use std::io::Write;
use std::process::{Command, Stdio};

fn cli() -> Command {
    Command::new(env!("CARGO_BIN_EXE_renderlab"))
}

#[test]
fn capture_validation_cli_and_mcp_share_the_same_data() {
    let temp = tempfile::tempdir().unwrap();
    let capture = temp.path().join("fixture.rlc");
    assert!(
        cli()
            .arg("fixture")
            .arg(&capture)
            .status()
            .unwrap()
            .success()
    );
    let validate = cli().arg("validate").arg(&capture).output().unwrap();
    assert!(validate.status.success());
    assert_eq!(
        serde_json::from_slice::<Value>(&validate.stdout).unwrap()["frames"],
        1
    );

    let mut server = cli()
        .arg("mcp")
        .arg(&capture)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut input = server.stdin.take().unwrap();
    for request in [
        json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"test","version":"0"}}}),
        json!({"jsonrpc":"2.0","method":"notifications/initialized"}),
        json!({"jsonrpc":"2.0","id":2,"method":"tools/list"}),
        json!({"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"renderlab_get_command","arguments":{"id":102}}}),
        json!({"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"renderlab_list_frames","arguments":{"limit":999}}}),
    ] {
        writeln!(input, "{request}").unwrap();
    }
    drop(input);
    let output = server.wait_with_output().unwrap();
    assert!(output.status.success());
    let responses: Vec<Value> = String::from_utf8(output.stdout)
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    assert_eq!(responses.len(), 4);
    assert_eq!(responses[0]["result"]["protocolVersion"], "2025-11-25");
    assert_eq!(responses[1]["result"]["tools"].as_array().unwrap().len(), 5);
    assert_eq!(
        responses[2]["result"]["structuredContent"]["command"]["label"],
        "Shade water"
    );
    assert_eq!(responses[3]["result"]["isError"], true);
}

#[cfg(windows)]
#[test]
fn scanners_identify_real_d3d12_imports_on_disk() {
    let exe = env!("CARGO_BIN_EXE_renderlab");
    let report = renderlab_core::binary::analyze(
        std::path::Path::new(exe),
        renderlab_core::binary::StaticOptions::default(),
    )
    .unwrap();
    assert_eq!(report.format, "Pe");
    assert!(report.unwind_functions > 0);
    assert!(
        report
            .imports
            .iter()
            .any(|entry| entry.symbol == "D3D12CreateDevice" && entry.iat_rva.is_some())
    );
}
