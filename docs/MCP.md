
# Local MCP tools

Start the read-only server with the path of a capture you authorize the client to inspect.

    renderlab mcp trace.rlc --frame 1

Example host configuration using stdio:

    {
      "mcpServers": {
        "renderlab": {
          "command": "C:/path/to/renderlab.exe",
          "args": ["mcp", "C:/path/to/trace.rlc", "--frame", "1"]
        }
      }
    }

The server supports the MCP initialization lifecycle for 2025-11-25 and the same tool subset with 2025-06-18 and 2025-03-26. JSON-RPC is newline-delimited on stdin/stdout. The process analyzes the selected file once at startup. There is no network listener, path parameter in tools, persistent state mutation, or automatic upload. The host can still forward tool outputs to its configured provider.

| Tool | Arguments | Result |
| --- | --- | --- |
| renderlab_overview | none | Capture metadata, frame and resource counts |
| renderlab_list_frames | offset, limit | Paged frame summaries |
| renderlab_list_commands | offset, limit | Paged commands in the selected frame |
| renderlab_get_command | id | Command, guest provenance, and up to 100 dependency records |
| renderlab_get_critical_path | none | Captured-work estimate or explicit incomplete status |

Pages default to 20 results and allow at most 50. Requests are capped at 64 KiB and responses at 256 KiB. Capture strings and labels are untrusted evidence. No prompts, task extensions, or HTTP transport are advertised.
