import { invoke } from '@tauri-apps/api/core';
import { open, save } from '@tauri-apps/plugin-dialog';
import './style.css';
import {
  type Command, type Details, commandLabel, el, fmt, human, ns,
  queueLabel, timingTimeline, traceCode,
} from './frame-review';
import { FrameGraph, type GraphData } from './graph';

type Frame = { id: string; label: string; commands: number; draws: number; dispatches: number; copies: number };
type Queue = { id: string; kind: string; label: string };
type View = {
  metadata: { application: string; producer: string; graphics_api: string; guest_sha256?: string | null; adapter: string | null; omitted: string[] };
  frame: string | null; frames: Frame[]; frame_count: number; queues: Queue[];
  event_count: number; resource_count: number; peak_bytes: number;
  diagnostics: { label: string; details: string }[];
};
type Page = { items: Command[]; count: number };
type StaticReport = {
  name: string; sha256: string; format: string; architecture: string; file_bytes: number;
  import_count: number; functions: number; decoded: number; references: number; callers: number; shader_candidates: number;
  shaders: { format: string; file_offset: number; size: number }[];
  notices: string[]; families: { name: string; count: number }[];
};
type FunctionRow = { rva: number; size: number; evidence: string };
type FunctionPage = { count: number; items: FunctionRow[] };
type Call = { instruction_rva: number; caller_rva: number; target_rva: number };
type FunctionDetail = {
  function: FunctionRow; file_offset: number | null; assembly: { rva: number; text: string }[];
  assembly_omitted: boolean; assembly_error: string | null;
  imports: [{ instruction_rva: number; kind: string }, { library: string; symbol: string }][];
  shaders: [{ instruction_rva: number }, { format: string; sha256: string; file_offset: number }][];
  callers: Call[]; callees: Call[];
};
type Comparison = {
  comparable_snapshots: number;
  same_guest_binary: boolean | null;
  matches: number; baseline_total: number; candidate_total: number;
  candidate_frame: string | null; candidate_frames: { id: string; label: string }[];
  first_observed_difference: {
    correspondence: string; left_command: string; right_command: string; resource: string;
    left_digest: string; right_digest: string;
  } | null;
};
type ComparePair = { index: number; basis: string; left: Command; right: Command };
type ComparePage = { count: number; items: ComparePair[] };

type BinaryProbe = {
  path: string; format: string; architecture: string; is_64bit: boolean;
  file_bytes: number; sha256: string;
  imported_dlls: string[]; detected_apis: string[]; supported_capture_apis: string[]; unsupported_apis: string[];
  notes: string[];
};
type ProcessInfo = {
  pid: number; name: string; exe_path: string; arch: string;
  detected_apis: string[]; has_renderlab_hook: boolean;
  attach_supported: boolean; attach_reason: string; launch_recommended: boolean;
};
type StartedSession = {
  pid: number; session_id: string; host_exe: string; guest_exe: string | null;
  guest_sha256: string | null; detected_host_apis: string[]; backend_mode: string;
  output_dir: string; mode: string; message: string;
};
type CaptureSessionStatus = {
  pid: number; session_id: string; state: string; active_backend: string;
  detected_apis: string[]; adapter: string | null; present_count: number;
  last_capture_seq: number; last_capture_path: string | null; last_frame_commands: number;
  last_error: string | null; omitted: string[]; alive: boolean; mode: string;
};
type AppSettings = {
  theme: string; ui_scale: number; default_workspace: string; auto_open_captured_rlc: boolean;
  capture_output_dir: string; capture_hotkey: string; preferred_backend: string;
  max_frame_commands: number; max_tracked_objects: number; capture_resource_digests: boolean;
  default_host_exe: string; default_host_args: string; default_host_workdir: string; default_guest_exe: string;
  static_code_mib: number; max_disasm_insns: number;
  mcp_binary_path: string; mcp_capture_path: string; mcp_frame_id: number | null;
  mcp_protocol_version: string; mcp_max_page_limit: number; mcp_host_target: string;
};
type RecentCapture = { name: string; path: string; bytes: number; modified_epoch: number };
type Tab = 'static' | 'capture' | 'frame' | 'comparison' | 'settings';

let view: View | null = null;
let page: Page = { items: [], count: 0 };
let path: string | null = null;
let tab: Tab = 'static';
let offset = 0;
let selected: string | null = null;
let busy = false;
let filter = '';
let query = 0;
let selectionRequest = 0;
let detail: Details | null = null;
let graphRequest = 0;
let graphMode: 'dependencies' | 'timeline' = 'dependencies';
let comparePath: string | null = null;
let compareState: Comparison | null = null;
let compareOffset = 0;
let compareQuery = 0;
let compareSelection = 0;
let showExplorerDock = true;
let showInspectorDock = true;

let cfg: AppSettings;
let activeSession: StartedSession | null = null;
let activeStatus: CaptureSessionStatus | null = null;
let pollTimer: number | null = null;
let lastOpenedCapturePath: string | null = null;

const $ = <T extends HTMLElement = HTMLElement>(id: string) => document.getElementById(id) as T;
const bytes = (n: number | null) =>
  n === null ? '—' : n < 1024 ? fmt.format(n) + ' B' : n < 1048576 ? (n / 1024).toFixed(1) + ' KiB' : (n / 1048576).toFixed(1) + ' MiB';
const hex = (n: number) => '0x' + n.toString(16).toUpperCase();

$('app').innerHTML = `
<header class="top">
  <div class="brand">RenderLab</div>
  <div class="vsep"></div>
  <div class="actions">
    <button id="go-capture" class="primary">Capture game</button>
    <button id="binary">Analyze EXE <kbd>Ctrl+O</kbd></button>
    <button id="open-rlc">Open .rlc</button>
    <button id="open-project">Open .rlab</button>
    <button id="save-project" disabled>Save .rlab</button>
  </div>
  <div id="live-pill" class="live-pill" hidden>
    <span id="live-pill-text">IDLE</span>
    <button id="live-pill-trigger" class="primary">Capture 1 Frame</button>
  </div>
  <div class="spacer"></div>
  <span class="file" id="file">Local workspace</span>
  <button id="dock-explorer" class="toggle active" title="Toggle left Explorer dock">Explorer Dock</button>
  <button id="dock-inspector" class="toggle active" title="Toggle right Inspector dock">Inspector Dock</button>
  <button id="theme" title="Cycle theme" aria-label="Cycle theme">Theme</button>
</header>
<nav class="tabs" aria-label="Workspaces">
  <button data-tab="static" class="current">Architecture</button>
  <button data-tab="capture">Live capture</button>
  <button data-tab="frame">Frame explorer</button>
  <button data-tab="comparison">Compare</button>
  <button data-tab="settings">Settings</button>
  <div class="spacer"></div>
  <div class="actions" id="runtime-actions" hidden>
    <button id="sample">Load sample</button>
    <button id="save-sample">Save sample .rlc</button>
    <button id="compare" disabled>Compare with…</button>
  </div>
</nav>
<div class="busy" id="busy" role="status" hidden></div>

<section id="static" class="architecture-workspace">
  <div id="start" class="start">
    <h1>Analyze an executable or capture a live frame</h1>
    <p>Inspect graphics calls in an executable or open a frame capture to explore draws, timing, and dependencies.</p>
    <div class="btn-strip">
      <button id="start-capture" class="primary">Capture game</button>
      <button id="start-open">Analyze executable</button>
      <button id="start-sample">Explore a sample frame</button>
    </div>
  </div>
  <div id="research" class="research" hidden>
    <section class="research-list">
      <div class="research-head"><h1 id="binary-name"></h1><p id="binary-summary" class="muted"></p></div>
      <div class="research-head"><h2>Graphics evidence map</h2><p class="muted">Pick an API family to inspect its functions.</p><div id="families" class="family-map"></div></div>
      <div class="table-head"><b>Functions</b><label class="search"><input id="function-query" placeholder="Hexadecimal RVA" aria-label="Search function RVA"></label><div class="spacer"></div><button id="func-prev">‹</button><span id="func-page"></span><button id="func-next">›</button></div>
      <div class="table-scroll"><table><thead><tr><th>RVA</th><th>Size</th><th>Evidence</th></tr></thead><tbody id="functions"></tbody></table></div>
    </section>
    <aside class="research-detail"><div class="section-head">FUNCTION INSPECTOR</div><div id="static-content" class="panel-content"></div></aside>
  </div>
</section>

<section id="capture" class="document" hidden>
  <div class="page-grid">
    <div class="card">
      <div class="card-title">
        <h2>Launch Host Executable (Runtime-Independent)</h2>
        <span class="pill">D3D12 + Vulkan</span>
      </div>
      <p class="muted" style="margin-bottom:10px">Select the host executable that owns the graphics device and queues (e.g. a port runtime or standalone D3D12/Vulkan app). RenderLab leaves port files unmodified.</p>
      <div class="form-row">
        <label for="cap-host">Host Executable (.exe)</label>
        <div class="input-group"><input id="cap-host" placeholder="C:\\path\\to\\host_runtime.exe"><button id="cap-browse-host">Browse…</button></div>
      </div>
      <div class="two-col">
        <div class="form-row">
          <label for="cap-args">Launch Arguments</label>
          <input id="cap-args" placeholder="--game-dir ...">
        </div>
        <div class="form-row">
          <label for="cap-workdir">Working Directory (optional, defaults to host folder)</label>
          <div class="input-group"><input id="cap-workdir" placeholder="C:\\Users\\ysssw\\Downloads\\file"><button id="cap-browse-workdir">Folder…</button></div>
        </div>
      </div>
      <div id="host-probe-box" class="notice-banner muted">Select a host executable to inspect its architecture &amp; graphics APIs statically.</div>
      <div class="two-col">
        <div class="form-row">
          <label for="cap-backend">Capture Backend</label>
          <select id="cap-backend">
            <option value="auto">Auto (D3D12 hook + Vulkan explicit layer)</option>
            <option value="d3d12">D3D12 Backend Only</option>
            <option value="vulkan">Vulkan Explicit Layer Only</option>
          </select>
        </div>
        <div class="form-row">
          <label for="cap-hotkey">Capture Hotkey</label>
          <select id="cap-hotkey">
            <option value="F11">F11</option>
            <option value="F12">F12</option>
            <option value="F9">F9</option>
            <option value="PrintScreen">PrintScreen</option>
          </select>
        </div>
      </div>
      <div class="btn-strip">
        <button id="cap-launch-btn" class="primary">Launch Host &amp; Arm Session</button>
        <span class="muted">Play normally, then trigger one frame via hotkey or button below.</span>
      </div>
    </div>

    <div class="card">
      <div class="card-title">
        <h2>Optional Guest Executable &amp; Session Status</h2>
        <span id="session-badge" class="pill">No active session</span>
      </div>
      <div class="form-row">
        <label for="cap-guest">Guest Executable (optional static correlation, e.g. game_scarlett_master.exe)</label>
        <div class="input-group"><input id="cap-guest" placeholder="C:\\Users\\ysssw\\Downloads\\file\\game_scarlett_master.exe"><button id="cap-browse-guest">Browse…</button><button id="cap-clear-guest">Clear</button></div>
      </div>
      <div id="guest-probe-box" class="notice-banner muted">Optional: selects guest SHA-256 metadata separately from the host process.</div>

      <div id="session-card" class="notice-banner muted">No active capture session. Start via Launch or Attach below.</div>
      <div class="btn-strip">
        <button id="cap-trigger-btn" class="primary" disabled>Capture 1 Frame Now</button>
        <button id="cap-open-last-btn" disabled>Open Last .rlc</button>
        <button id="cap-stop-btn" disabled>Detach Monitor</button>
        <button id="cap-kill-btn" class="danger" disabled>Stop Launched Host</button>
      </div>
    </div>

    <div class="card full">
      <div class="card-title">
        <h2>Attach to Already-Running Process</h2>
        <button id="proc-refresh">Refresh Processes</button>
      </div>
      <p class="muted" style="margin-bottom:8px">D3D12 processes can be attached mid-run (with pre-attach objects marked omitted). Running Vulkan processes whose instance initialized without <code>VK_LAYER_RENDERLAB_capture</code> explain why and let you pre-fill Launch.</p>
      <div class="table-scroll" style="max-height:240px">
        <table>
          <thead><tr><th>PID</th><th>Process</th><th>Arch</th><th>Detected APIs</th><th>Attach Compatibility &amp; Status</th><th>Action</th></tr></thead>
          <tbody id="proc-rows"><tr><td colspan="6" class="muted">Click Refresh Processes to scan running graphics applications.</td></tr></tbody>
        </table>
      </div>
    </div>

    <div class="card full">
      <div class="card-title">
        <h2>Recent Captures (.rlc)</h2>
        <button id="recent-refresh">Refresh List</button>
      </div>
      <div id="recent-list" class="muted">No captures found yet in output directory.</div>
    </div>
  </div>
</section>

<main id="frame" class="workbench" hidden>
  <aside class="left" id="frame-left">
    <div class="section-head">CAPTURE</div>
    <div id="capture-card" class="panel-content"></div>
    <div class="section-head spaced">FRAMES</div>
    <div id="frames"></div>
    <div class="section-head spaced">QUEUES</div>
    <div id="queues" class="panel-content"></div>
  </aside>
  <div id="divider" class="splitter" role="separator" aria-label="Resize capture sidebar" tabindex="0"></div>
  <section class="center">
    <div class="graph-head">
      <div><h1 id="frame-title">Frame explorer</h1><p id="frame-subtitle">Command and resource dependencies</p></div>
      <div class="graph-tabs" aria-label="Frame visualizations">
        <button id="graph-deps" class="toggle active" aria-pressed="true">Frame graph</button>
        <button id="graph-time" class="toggle" aria-pressed="false">GPU timeline</button>
        <button id="expand-graph" class="toggle" aria-pressed="false">Expand</button>
      </div>
    </div>
    <div class="graph-area" id="graph-area">
      <div id="graph">
        <canvas id="graph-canvas" tabindex="0" aria-label="Frame dependency graph. Drag empty space to pan, use the wheel to zoom, and drag nodes to reposition them."></canvas>
        <p id="graph-message" class="graph-note" hidden></p>
      </div>
      <div id="timeline-wrap" hidden>
        <p class="graph-note">Current page · Each queue starts at its first displayed timestamp and uses the same duration scale.</p>
        <div id="timeline" aria-label="GPU timestamp timeline by queue"></div>
      </div>
      <div id="empty" class="empty">
        <h2>Explore a frame</h2>
        <p>Open a capture or try the sample to inspect individual draws.</p>
        <div class="btn-strip" style="justify-content:center">
          <button id="empty-open" class="primary">Open capture</button>
          <button id="empty-sample">Load sample</button>
        </div>
      </div>
    </div>
    <div id="graph-controls" class="graph-controls">
      <button id="graph-fit" title="Fit all commands">Fit frame</button>
      <button id="graph-focus" title="Center the selected command">Find selection</button>
      <button id="graph-zoom-out" aria-label="Zoom out">−</button><span id="graph-zoom-level"></span><button id="graph-zoom-in" aria-label="Zoom in">+</button>
      <input id="graph-scrub" type="range" min="0" max="0" value="0" aria-label="Move through command order">
      <button id="graph-reset" title="Restore original node positions">Reset layout</button>
    </div>
    <div id="legend" class="legend"><span><i class="swatch fence"></i> Fence dependency</span><span><i class="swatch resource"></i> Inferred resource producer</span><span><i class="swatch order"></i> Queue order</span></div>
    <div id="table-divider" class="splitter vertical" role="separator" aria-label="Resize command list" aria-orientation="horizontal" tabindex="0"></div>
    <div id="command-toolbar" class="table-head">
      <b>Commands</b>
      <select id="command-kind" aria-label="Command type">
        <option value="">All types</option><option value="draw">Draws</option><option value="dispatch">Dispatches</option>
        <option value="dispatch_rays">Ray dispatches</option><option value="copy">Copies</option><option value="barrier">Barriers</option>
        <option value="build_acceleration_structure">Acceleration structures</option><option value="present">Presents</option><option value="other">Other</option>
      </select>
      <label class="search"><input id="filter" placeholder="Search label or #ID" aria-label="Search commands"><kbd>/</kbd></label>
      <button id="clear-filter" hidden>Clear filters</button><div class="spacer"></div><button id="prev" title="Previous page">‹</button><span id="range">0</span><button id="next" title="Next page">›</button>
    </div>
    <div class="table-scroll" id="command-scroll"><table><thead><tr><th>ID</th><th>Operation</th><th>Queue</th><th>GPU duration</th><th title="Elapsed time between adjacent timestamped commands on this queue">Queue gap</th></tr></thead><tbody id="rows"></tbody></table></div>
  </section>
  <div id="inspector-divider" class="splitter" role="separator" aria-label="Resize inspector" tabindex="0"></div>
  <aside class="right" id="frame-right"><div class="section-head">COMMAND INSPECTOR</div><div class="panel-content" id="inspector"></div></aside>
</main>

<section id="comparison" class="document" hidden>
  <div class="compare-header">
    <div><h1>Compare captures</h1><p class="muted">Compare matched commands, timing, and captured output.</p></div>
    <div class="btn-strip"><button id="compare-open">Choose candidate</button><button id="compare-sample">Try sample comparison</button></div>
  </div>
  <div class="compare-sources">
    <div class="compare-source"><span class="muted">Baseline</span><strong id="baseline-title">Open a capture to set the baseline</strong></div>
    <div class="compare-source"><span class="muted">Candidate</span><strong id="candidate-title">Choose a capture</strong><select id="candidate-frame" aria-label="Candidate frame" hidden></select></div>
  </div>
  <div id="comparison-content"></div>
  <div id="comparison-table" hidden>
    <div class="table-head">
      <b>Matched commands</b><label><input id="compare-changed" type="checkbox"> Timing changes only</label>
      <div class="spacer"></div><button id="compare-prev" aria-label="Previous matches">‹</button><span id="compare-range"></span><button id="compare-next" aria-label="Next matches">›</button>
    </div>
    <div class="table-scroll"><table><thead><tr><th>Baseline</th><th>Candidate</th><th>GPU duration A → B</th><th>Δ GPU duration (B − A)</th><th>Queue gap A → B</th></tr></thead><tbody id="compare-rows"></tbody></table></div>
  </div>
  <div id="comparison-details" class="compare-sources" aria-live="polite"></div>
</section>

<section id="settings" class="document" hidden>
  <div class="page-grid">
    <div class="card">
      <div class="card-title"><h2>MCP Server Setup &amp; Verification</h2><span class="pill">JSON-RPC Stdio</span></div>
      <p class="muted" style="margin-bottom:10px">Configure local read-only MCP tool serving (protocol 2025-11-25) for Claude Desktop, Cursor, VS Code, or Antigravity.</p>
      <div class="form-row">
        <label for="set-mcp-bin">RenderLab CLI Binary (<code>renderlab.exe</code>)</label>
        <div class="input-group"><input id="set-mcp-bin"><button id="set-browse-mcp-bin">Browse…</button></div>
      </div>
      <div class="form-row">
        <label for="set-mcp-cap">Target Capture File (<code>.rlc</code>)</label>
        <div class="input-group"><input id="set-mcp-cap"><button id="set-browse-mcp-cap">Browse…</button><button id="set-use-open-cap">Use Active</button></div>
      </div>
      <div class="two-col">
        <div class="form-row">
          <label for="set-mcp-frame">Frame ID Filter (optional)</label>
          <input id="set-mcp-frame" type="number" min="1" placeholder="1">
        </div>
        <div class="form-row">
          <label for="set-mcp-proto">Protocol Version</label>
          <select id="set-mcp-proto">
            <option value="2025-11-25">2025-11-25</option>
            <option value="2025-06-18">2025-06-18</option>
            <option value="2025-03-26">2025-03-26</option>
          </select>
        </div>
      </div>
      <div class="two-col">
        <div class="form-row">
          <label for="set-mcp-target">Host Client Config Format</label>
          <select id="set-mcp-target">
            <option value="claude-desktop">Claude Desktop / Antigravity / Cursor</option>
            <option value="vscode">VS Code (.vscode/mcp.json)</option>
          </select>
        </div>
        <div class="form-row">
          <label for="set-mcp-page">Max Page Limit (1–50)</label>
          <input id="set-mcp-page" type="number" min="1" max="50" value="20">
        </div>
      </div>
      <h3>Generated MCP Configuration</h3>
      <pre id="set-mcp-json" class="codebox"></pre>
      <div class="btn-strip">
        <button id="set-mcp-copy">Copy JSON Snippet</button>
        <button id="set-mcp-test" class="primary">Test MCP Server Handshake</button>
      </div>
      <div id="set-mcp-test-out" class="notice-banner muted" style="margin-top:8px">Click "Test MCP Server Handshake" to run initialize → tools/list → renderlab_overview on the chosen .rlc.</div>
    </div>

    <div class="card">
      <div class="card-title"><h2>Live Capture &amp; Workbench Settings</h2><span class="pill" id="settings-saved-pill">Saved in %LOCALAPPDATA%</span></div>
      <div class="form-row">
        <label for="set-out-dir">Capture Output Directory</label>
        <div class="input-group"><input id="set-out-dir"><button id="set-browse-out-dir">Folder…</button></div>
      </div>
      <div class="two-col">
        <div class="form-row">
          <label for="set-hotkey">Default Capture Hotkey</label>
          <select id="set-hotkey">
            <option value="F11">F11</option>
            <option value="F12">F12</option>
            <option value="F9">F9</option>
            <option value="PrintScreen">PrintScreen</option>
          </select>
        </div>
        <div class="form-row">
          <label for="set-backend">Default Backend Mode</label>
          <select id="set-backend">
            <option value="auto">auto (D3D12 + Vulkan)</option>
            <option value="d3d12">d3d12</option>
            <option value="vulkan">vulkan</option>
          </select>
        </div>
      </div>
      <div class="two-col">
        <div class="form-row">
          <label for="set-max-cmds">Max Commands per Frame</label>
          <input id="set-max-cmds" type="number" min="1000" max="100000" value="100000">
        </div>
        <div class="form-row">
          <label for="set-max-objs">Max Tracked Objects</label>
          <input id="set-max-objs" type="number" min="1000" max="250000" value="250000">
        </div>
      </div>
      <div class="two-col">
        <div class="form-row">
          <label for="set-theme">Theme</label>
          <select id="set-theme">
            <option value="shaderlab-dark">ShaderLab Dark (Cobalt IDE)</option>
            <option value="teal-dark">Teal Workbench Dark</option>
            <option value="light">Light Theme</option>
          </select>
        </div>
        <div class="form-row">
          <label for="set-scale">UI Scale</label>
          <select id="set-scale">
            <option value="0.9">90%</option>
            <option value="1">100%</option>
            <option value="1.1">110%</option>
            <option value="1.2">120%</option>
          </select>
        </div>
      </div>
      <div class="two-col">
        <div class="form-row">
          <label for="set-code-mib">Static Scan Code Budget (MiB)</label>
          <input id="set-code-mib" type="number" min="8" max="256" value="128">
        </div>
        <div class="form-row">
          <label for="set-disasm">Max Disassembly Instructions / Fn</label>
          <input id="set-disasm" type="number" min="64" max="4096" value="512">
        </div>
      </div>
      <div class="form-row">
        <label><input id="set-auto-open" type="checkbox"> Automatically open new .rlc captures in Frame Explorer</label>
      </div>
      <div class="btn-strip">
        <button id="set-save" class="primary">Save Settings</button>
        <button id="set-reset">Reset Defaults</button>
      </div>
    </div>
  </div>
</section>

<footer><span id="status" role="status">Ready</span><div class="spacer"></div><span id="stats"></span></footer>
`;

const frameGraph = new FrameGraph(
  $<HTMLCanvasElement>('graph-canvas'), $<HTMLInputElement>('graph-scrub'),
  id => void select(id, true), $('graph-zoom-level')
);

function setTab(which: Tab) {
  tab = which;
  for (const key of ['static', 'capture', 'frame', 'comparison', 'settings'] as const) {
    $(key).hidden = key !== which;
  }
  $('runtime-actions').hidden = which !== 'frame';
  document.querySelectorAll<HTMLButtonElement>('[data-tab]').forEach(b =>
    b.classList.toggle('current', b.dataset.tab === which)
  );
  if (which === 'frame') renderGraph();
  if (which === 'capture') void refreshRecentCaptures();
  if (which === 'settings') void updateMcpSnippet();
}

function report(error: unknown) {
  $('status').textContent = String(error);
}

function operation(label: string, action: () => Promise<void>) {
  if (busy) return;
  busy = true;
  $('busy').hidden = false;
  $('busy').textContent = label;
  void action().catch(report).finally(() => {
    busy = false;
    $('busy').hidden = true;
    $<HTMLButtonElement>('compare').disabled = !view?.frame;
    $<HTMLButtonElement>('compare-open').disabled = !view?.frame;
  });
}

async function choose(title: string, extensions: string[]) {
  const result = await open({ title, filters: [{ name: title, extensions }], multiple: false, directory: false });
  return typeof result === 'string' ? result : null;
}

async function chooseDir(title: string) {
  const result = await open({ title, directory: true, multiple: false });
  return typeof result === 'string' ? result : null;
}

function applyTheme(theme: string, scale = 1) {
  if (theme === 'light' || theme === 'teal-dark') {
    document.documentElement.dataset.theme = theme;
  } else {
    delete document.documentElement.dataset.theme;
  }
  document.documentElement.style.setProperty('--ui-scale', String(scale || 1));
  frameGraph.invalidate();
}

async function load(file: string, frame: string | null = null) {
  const result = await invoke<View>('open_capture', { path: file, frame });
  path = file;
  if (cfg) {
    cfg.mcp_capture_path = file;
  }
  await install(result, file.split(/[\\/]/).at(-1) ?? file, file);
}

async function install(result: View, title: string, fullPath: string | null = null) {
  view = result;
  page = { items: [], count: 0 };
  offset = 0;
  detail = null;
  filter = '';
  clearTimeout(debounce);
  ++query;
  $<HTMLSelectElement>('command-kind').value = '';
  resetComparison(result.frame ? title + ' · Frame ' + result.frame : null);
  $<HTMLInputElement>('filter').value = '';
  selected = null;
  ++selectionRequest;
  $('file').textContent = fullPath ?? title;
  $('status').textContent = result.metadata.omitted.length
    ? `Opened ${title} (${result.metadata.omitted.length} declared omissions)`
    : `Opened ${title}`;
  setTab('frame');
  renderMeta();
  renderDetails(null);
  await Promise.all([populate(0), loadFrameGraph()]);
}

async function loadFrameGraph() {
  const request = ++graphRequest;
  frameGraph.setData({ nodes: [], edges: [], queues: [] });
  const message = $('graph-message');
  message.textContent = 'Loading frame graph…';
  message.hidden = false;
  try {
    const data = await invoke<GraphData>('frame_graph');
    if (request !== graphRequest) return;
    frameGraph.setData(data);
    frameGraph.setSelected(selected);
    message.textContent = 'No commands recorded for this frame.';
    message.hidden = data.nodes.length > 0;
  } catch (error) {
    if (request === graphRequest) {
      message.textContent = 'Could not load the frame graph.';
      report(error);
    }
  }
}

function renderMeta() {
  const capture = $('capture-card');
  capture.replaceChildren();
  $('empty').hidden = !!view;
  $('frames').replaceChildren();
  $('queues').replaceChildren();
  renderGraph();
  if (!view) {
    capture.append(el('p', 'No capture loaded', 'muted'));
    return;
  }
  const m = view.metadata;
  capture.append(
    el('strong', m.application),
    el('p', m.producer, 'muted'),
    el('span', m.graphics_api, 'pill')
  );
  if (m.adapter) capture.append(el('p', m.adapter, 'muted'));
  if (m.guest_sha256) capture.append(el('p', 'Guest SHA-256:', 'muted small'), el('code', m.guest_sha256));
  if (view.diagnostics.length) {
    const diagnostics = el('details', undefined, 'dependency-list');
    diagnostics.append(el('summary', 'Capture diagnostics'));
    for (const item of view.diagnostics) diagnostics.append(el('strong', item.label), el('p', item.details, 'muted small'));
    capture.append(diagnostics);
  }
  if (m.omitted.length) {
    capture.append(el('h3', 'Declared Omissions'));
    for (const o of m.omitted) capture.append(el('p', o, 'muted small'));
  }
  for (const frame of view.frames) {
    const button = el('button', undefined, 'frame-item' + (frame.id === view.frame ? ' active' : ''));
    button.append(el('span', frame.label || ('Frame ' + frame.id)), el('small', fmt.format(frame.commands)));
    button.disabled = path === null || frame.id === view.frame;
    button.addEventListener('click', () => {
      if (path) {
        const file = path;
        operation('Reading frame…', () => load(file, frame.id));
      }
    });
    $('frames').append(button);
  }
  if (view.frame_count > view.frames.length) $('frames').append(el('p', 'First ' + view.frames.length + ' frames', 'muted'));
  for (const q of view.queues) {
    const row = el('div', undefined, 'queue');
    row.append(el('i', undefined, 'queue-dot ' + q.kind), el('span', q.label), el('small', human(q.kind)));
    $('queues').append(row);
  }
  const f = view.frames.find(x => x.id === view?.frame);
  $('frame-title').textContent = f?.label || 'Capture overview';
  $('frame-subtitle').textContent = f
    ? ['Frame ' + f.id, f.draws + ' draws', f.dispatches + ' dispatches', f.copies + ' copies'].join('  /  ')
    : 'No frame records';
  $('stats').textContent =
    fmt.format(view.event_count) + ' events  ·  ' +
    fmt.format(view.resource_count) + ' resources  ·  ' +
    bytes(view.peak_bytes) + ' peak tracked';
}

async function populate(at: number, preferredId: string | null = selected) {
  if (!view) return;
  const seq = ++query;
  try {
    $('clear-filter').hidden = !filter && !$<HTMLSelectElement>('command-kind').value;
    const result = await invoke<Page>('commands', { offset: at, filter, kind: $<HTMLSelectElement>('command-kind').value });
    if (seq !== query) return;
    page = result;
    offset = at;
    renderCommands();
    if (preferredId && page.items.some(item => item.id === preferredId) && selected !== preferredId) {
      await select(preferredId, true);
    } else if (!page.items.some(item => item.id === selected)) {
      selected = null;
      frameGraph.setSelected(null);
      ++selectionRequest;
      renderDetails(null);
      if (page.items[0]) await select(page.items[0].id);
    }
  } catch (error) {
    if (seq === query) report(error);
  }
}

function renderCommands() {
  const rows = $('rows');
  rows.replaceChildren();
  for (const item of page.items) {
    const tr = el('tr', undefined, item.id === selected ? 'selected' : '');
    tr.tabIndex = 0;
    tr.dataset.command = item.id;
    const label = el('td');
    label.append(el('span', human(item.kind), 'type ' + item.kind), el('span', commandLabel(item)));
    tr.append(
      el('td', String(item.id), 'mono'),
      label,
      el('td', queueLabel(item), 'muted'),
      el('td', ns(item.gpu_duration_ns), 'mono'),
      el('td', ns(item.gpu_gap_ns), 'mono muted')
    );
    tr.onclick = () => void select(item.id);
    tr.onkeydown = e => {
      if (e.key === 'Enter' || e.key === ' ') {
        e.preventDefault();
        void select(item.id);
      }
    };
    rows.append(tr);
  }
  if (!page.items.length) {
    const tr = el('tr');
    const td = el('td', view ? 'No commands match.' : 'No commands loaded.', 'muted');
    td.colSpan = 5;
    tr.append(td);
    rows.append(tr);
  }
  $('range').textContent = page.count ? (offset + 1) + '–' + Math.min(offset + 100, page.count) + ' / ' + fmt.format(page.count) : '0';
  $<HTMLButtonElement>('prev').disabled = offset === 0;
  $<HTMLButtonElement>('next').disabled = offset + 100 >= page.count;
  $('command-scroll').scrollTop = 0;
  if (graphMode === 'timeline') renderGraph();
}

async function jumpToCommand(id: string) {
  if (page.items.some(item => item.id === id)) {
    await select(id, true);
    return;
  }
  clearTimeout(debounce);
  filter = '#' + id;
  $<HTMLInputElement>('filter').value = filter;
  $<HTMLSelectElement>('command-kind').value = '';
  await populate(0, id);
}

async function select(id: string, reveal = false) {
  if (selected !== id) {
    selected = id;
    frameGraph.setSelected(id);
    for (const row of $('rows').children) {
      row.classList.toggle('selected', (row as HTMLElement).dataset.command === id);
    }
    for (const bar of $('timeline').querySelectorAll<HTMLButtonElement>('[data-command]')) {
      bar.classList.toggle('active', bar.dataset.command === id);
    }
  }
  if (reveal) {
    [...$('rows').children].find(row => (row as HTMLElement).dataset.command === id)
      ?.scrollIntoView({ block: 'nearest' });
  }
  if (detail?.command.id === id) return;
  detail = null;
  const seq = ++selectionRequest;
  $('inspector').replaceChildren(el('p', 'Loading command…', 'muted'));
  try {
    const item = await invoke<Details>('inspect_command', { id });
    if (seq === selectionRequest) renderDetails(item);
  } catch (error) {
    if (seq === selectionRequest) {
      renderDetails(null);
      report(error);
    }
  }
}

function facts(values: [string, string][]) {
  const list = el('dl');
  for (const [key, value] of values) list.append(el('dt', key), el('dd', value));
  return list;
}

function renderDetails(d: Details | null) {
  detail = d;
  const box = $('inspector');
  box.replaceChildren();
  box.scrollTop = 0;
  if (!d) {
    box.append(el('p', 'Select a command to inspect its timing, waits, and resources.', 'muted'));
    return;
  }
  const c = d.command;
  box.append(
    el('span', human(c.kind), 'pill'),
    el('h2', commandLabel(c), 'inspector-title'),
    facts([
      ['Command', '#' + c.id], ['Queue', queueLabel(c)],
      ['GPU duration', ns(c.gpu_duration_ns)], ['Queue gap', ns(c.gpu_gap_ns)],
      ['CPU timestamp', ns(c.cpu_ns)], ['Fence waits', fmt.format(d.wait_count)],
    ]),
    el('p', 'Queue gaps measure time between adjacent timed commands on one queue. Fence wait duration is unavailable.', 'muted small'),
    el('h3', 'Trace pseudocode'), el('pre', traceCode(d), 'trace-code'),
  );
  if (d.pipeline?.shader_hashes.length) {
    box.append(el('h3', 'Shader hashes'));
    for (const hash of d.pipeline.shader_hashes) box.append(el('code', hash));
  }
  if (d.guest_links?.length) {
    box.append(el('h3', 'Guest operations'));
    for (const link of d.guest_links) box.append(el('code', link));
  }
  if (d.dependencies.length) {
    const list = el('details', undefined, 'dependency-list');
    list.append(el('summary', 'Dependencies (' + fmt.format(d.dependency_count) + ')'));
    for (const edge of d.dependencies) {
      const id = edge.neighbor.id;
      const button = el('button', (edge.after === c.id ? 'From #' : 'To #') + id + ' · ' + human(edge.kind));
      button.onclick = () => void jumpToCommand(id);
      list.append(button);
    }
    if (d.dependency_count > d.dependencies.length) list.append(el('p', 'Showing the first 128 edges.', 'muted'));
    box.append(list);
  }
  if (d.snapshots.length) {
    box.append(el('h3', 'Output digests'));
    for (const snapshot of d.snapshots) box.append(el('code', snapshot.sha256));
  }
}

function renderGraph() {
  const overview = graphMode === 'dependencies';
  $('graph').hidden = !view || !overview;
  $('legend').hidden = !view || !overview;
  $('graph-controls').hidden = !view || !overview;
  $('timeline-wrap').hidden = !view || overview;
  for (const [id, active] of [['graph-deps', overview], ['graph-time', !overview]] as const) {
    $(id).classList.toggle('active', active);
    $(id).setAttribute('aria-pressed', String(active));
  }
  if (!view) return;
  if (overview) {
    frameGraph.invalidate();
  } else {
    timingTimeline($('timeline'), page.items, selected, id => void jumpToCommand(id));
  }
}

// ---------- Static Architecture Analysis ----------
let staticResult: StaticReport | null = null;
let family = '';
let fnOffset = 0;
let fnCount = 0;
let fnQueryId = 0;
let fnDetailId = 0;

async function renderStatic(r: StaticReport) {
  staticResult = r;
  family = r.families[0]?.name ?? '';
  fnOffset = 0;
  ++fnDetailId;
  $('start').hidden = true;
  $('research').hidden = false;
  $<HTMLButtonElement>('save-project').disabled = false;
  $('binary-name').textContent = r.name;
  $('binary-summary').textContent =
    r.format + ' ' + r.architecture + ' · ' + fmt.format(r.functions) + ' indexed functions · ' + fmt.format(r.references) + ' graphics references';
  $('file').textContent = r.name;
  $<HTMLInputElement>('function-query').value = '';
  renderFamilies();
  renderBinaryEvidence(r);
  await listFunctions(0);
}

function renderFamilies() {
  const box = $('families');
  box.replaceChildren();
  if (!staticResult) return;
  for (const entry of [{ name: '', count: staticResult.functions }, ...staticResult.families]) {
    const button = el('button', undefined, 'family-node' + (entry.name === family ? ' active' : ''));
    button.append(el('strong', entry.name || 'All functions'), el('small', fmt.format(entry.count) + ' functions'));
    button.onclick = () => {
      family = entry.name;
      renderFamilies();
      void listFunctions(0);
    };
    box.append(button);
  }
  if (!staticResult.families.length) box.append(el('p', 'No graphics import references were detected.', 'muted'));
}

function renderBinaryEvidence(r: StaticReport) {
  const box = $('static-content');
  box.replaceChildren(
    el('h2', 'Binary evidence'),
    facts([
      ['Indexed functions', fmt.format(r.functions)],
      ['Decoded ranges', fmt.format(r.decoded)],
      ['Graphics references', fmt.format(r.references)],
      ['Direct caller edges', fmt.format(r.callers)],
      ['Shader candidates', fmt.format(r.shader_candidates)],
      ['File size', bytes(r.file_bytes)],
    ]),
    el('code', r.sha256),
    el('p', 'Pick a function from the list to inspect its assembly and references.', 'muted')
  );
  if (r.shaders.length) {
    box.append(el('h3', 'Embedded shader candidates'));
    for (const shader of r.shaders.slice(0, 30)) {
      box.append(el('p', shader.format + ' · file offset ' + hex(shader.file_offset) + ' · ' + bytes(shader.size), 'mono'));
    }
  }
  for (const note of r.notices) box.append(el('p', note, 'muted'));
}

async function listFunctions(at: number) {
  const request = ++fnQueryId;
  try {
    const q = $<HTMLInputElement>('function-query').value.trim().slice(0, 10);
    const fnPage = await invoke<FunctionPage>('static_functions', { family, query: q, offset: at });
    if (request !== fnQueryId) return;
    fnOffset = at;
    fnCount = fnPage.count;
    const table = $('functions');
    table.replaceChildren();
    for (const row of fnPage.items) {
      const tr = el('tr');
      tr.tabIndex = 0;
      tr.append(el('td', hex(row.rva), 'mono'), el('td', bytes(row.size)), el('td', row.evidence));
      tr.onclick = () => void showFunction(row.rva);
      tr.onkeydown = e => {
        if (e.key === 'Enter' || e.key === ' ') {
          e.preventDefault();
          void showFunction(row.rva);
        }
      };
      table.append(tr);
    }
    $('func-page').textContent = fnPage.count ? (at + 1) + '–' + Math.min(at + 100, fnPage.count) + ' / ' + fmt.format(fnPage.count) : 'No matches';
    $<HTMLButtonElement>('func-prev').disabled = at === 0;
    $<HTMLButtonElement>('func-next').disabled = at + 100 >= fnCount;
  } catch (error) {
    report(error);
  }
}

async function showFunction(rva: number) {
  const request = ++fnDetailId;
  const box = $('static-content');
  box.replaceChildren(el('p', 'Reading assembly for ' + hex(rva) + '…', 'muted'));
  try {
    const detail = await invoke<FunctionDetail>('static_function', { rva });
    if (request !== fnDetailId) return;
    const f = detail.function;
    const back = el('button', 'Binary overview');
    back.onclick = () => {
      if (staticResult) {
        ++fnDetailId;
        renderBinaryEvidence(staticResult);
      }
    };
    box.replaceChildren(
      back,
      el('h2', hex(f.rva)),
      facts([
        ['Evidence', f.evidence],
        ['Size', bytes(f.size)],
        ['File offset', detail.file_offset === null ? 'Unavailable' : hex(detail.file_offset)],
      ])
    );
    for (const [reference, entry] of detail.imports) {
      box.append(el('p', hex(reference.instruction_rva) + ' · ' + human(reference.kind), 'muted'), el('code', entry.library + '!' + entry.symbol));
    }
    if (detail.shaders.length) box.append(el('h3', 'Direct shader address references'));
    for (const [reference, shader] of detail.shaders) {
      box.append(el('p', hex(reference.instruction_rva) + ' references ' + shader.format + ' at file offset ' + hex(shader.file_offset), 'mono'), el('code', shader.sha256));
    }
    for (const [title, edges, side] of [['Callers', detail.callers, 'caller_rva'], ['Recorded callees', detail.callees, 'target_rva']] as const) {
      if (!edges.length) continue;
      box.append(el('h3', title));
      for (const edge of edges) {
        const b = el('button', hex(edge[side]) + ' · call at ' + hex(edge.instruction_rva));
        b.onclick = () => void showFunction(edge[side]);
        box.append(b);
      }
    }
    box.append(el('h3', 'Assembly'));
    if (detail.assembly_error) box.append(el('p', detail.assembly_error, 'muted'));
    if (detail.assembly.length) box.append(el('pre', detail.assembly.map(line => hex(line.rva) + '  ' + line.text).join('\n')));
    if (detail.assembly_omitted) box.append(el('p', 'Assembly is bounded cleanly by disasm instruction budget.', 'muted'));
  } catch (error) {
    if (request === fnDetailId) box.replaceChildren(el('p', String(error), 'muted'));
  }
}

function resetComparison(baseline: string | null) {
  compareState = null;
  ++compareQuery;
  ++compareSelection;
  $('baseline-title').textContent = baseline ?? 'Open a capture to set the baseline';
  $('candidate-title').textContent = 'Choose a capture';
  $('candidate-frame').hidden = true;
  $('comparison-table').hidden = true;
  $<HTMLButtonElement>('compare-open').disabled = baseline === null;
  $<HTMLInputElement>('compare-changed').checked = false;
  $('comparison-content').replaceChildren();
  $('comparison-details').replaceChildren();
}

async function runComparison(file: string | null, frame: string | null = null) {
  const result = await invoke<Comparison>('compare_capture', { path: file, frame });
  comparePath = file;
  const compareTitle = file?.split(/[\\/]/).at(-1) ?? 'Sample B (authored)';
  compareState = result;
  ++compareSelection;
  $('comparison-details').replaceChildren();
  $('candidate-title').textContent = compareTitle;
  const select = $<HTMLSelectElement>('candidate-frame');
  select.replaceChildren(...result.candidate_frames.map(frame => {
    const option = el('option', frame.label + ' · #' + frame.id);
    option.value = frame.id;
    return option;
  }));
  select.value = result.candidate_frame ?? '';
  select.hidden = result.candidate_frames.length < 2;
  renderCompare(result);
  setTab('comparison');
  await comparePage(0);
  $('status').textContent = 'Comparison complete';
}

function renderCompare(c: Comparison) {
  const box = $('comparison-content');
  const summary = el('div', undefined, 'compare-summary');
  summary.append(
    el('strong', fmt.format(c.matches) + ' matched commands'),
    el('span', fmt.format(c.baseline_total - c.matches) + ' unmatched on baseline'),
    el('span', fmt.format(c.candidate_total - c.matches) + ' unmatched on candidate'),
    el('span', fmt.format(c.comparable_snapshots) + ' comparable output digests'),
    el('span', c.same_guest_binary === null ? 'Guest identity unavailable' :
      c.same_guest_binary ? 'Same guest executable' : 'Different guest executables'),
  );
  box.replaceChildren(summary);
  $('comparison-table').hidden = false;
  const d = c.first_observed_difference;
  if (d) {
    const change = el('details', undefined, 'digest-change');
    change.append(
      el('summary', 'First output difference · ' + d.resource + ' · #' + d.left_command + ' → #' + d.right_command),
      facts([
        ['Matched by', d.correspondence], ['Baseline SHA-256', d.left_digest], ['Candidate SHA-256', d.right_digest],
      ])
    );
    const inspect = el('button', 'Inspect baseline command #' + d.left_command);
    inspect.onclick = () => {
      setTab('frame');
      void jumpToCommand(d.left_command);
    };
    change.append(inspect);
    box.append(change);
  } else {
    box.append(el('p', c.comparable_snapshots ?
      fmt.format(c.comparable_snapshots) + ' matched output digests agree.' :
      'No comparable output digests were recorded.', 'muted'));
  }
}

async function comparePage(at: number) {
  if (!compareState) return;
  const seq = ++compareQuery;
  ++compareSelection;
  $('comparison-details').replaceChildren();
  const changed = $<HTMLInputElement>('compare-changed').checked;
  try {
    const result = await invoke<ComparePage>('comparison_page', { offset: at, changed });
    if (seq !== compareQuery) return;
    compareOffset = at;
    const rows = $('compare-rows');
    rows.replaceChildren();
    for (const pair of result.items) {
      const { left, right } = pair;
      const row = el('tr');
      const button = el('button', commandLabel(left), 'compare-command');
      const basis = pair.basis === 'guest_operation' ? 'Guest operation' :
        pair.basis === 'queue_sequence' ? 'Identical queue order' : 'Unique label and type';
      button.onclick = () => void comparePair(pair, row);
      const base = el('td');
      base.append(button, el('small', '#' + left.id + ' · ' + queueLabel(left), 'muted'),
        el('small', basis, 'muted'));
      const candidate = el('td', commandLabel(right));
      candidate.append(el('small', '#' + right.id + ' · ' + queueLabel(right), 'muted'));
      const delta = left.gpu_duration_ns === null || right.gpu_duration_ns === null ? null : right.gpu_duration_ns - left.gpu_duration_ns;
      row.append(base, candidate, el('td', ns(left.gpu_duration_ns) + ' → ' + ns(right.gpu_duration_ns), 'mono'),
        el('td', delta === null ? '—' : (delta > 0 ? '+' : delta < 0 ? '−' : '') + ns(Math.abs(delta)),
          'mono ' + (delta === null || delta === 0 ? '' : delta < 0 ? 'faster' : 'slower')),
        el('td', ns(left.gpu_gap_ns) + ' → ' + ns(right.gpu_gap_ns), 'mono'));
      rows.append(row);
    }
    if (!result.items.length) {
      const row = el('tr');
      const cell = el('td', changed ? 'No measured timing changes in matched commands.' :
        'No command matches. Try captures from the same scene with similar recorded commands.', 'muted');
      cell.colSpan = 5;
      row.append(cell);
      rows.append(row);
    }
    $('compare-range').textContent = result.count ? (at + 1) + '–' + Math.min(at + 50, result.count) + ' / ' + fmt.format(result.count) : '0';
    $<HTMLButtonElement>('compare-prev').disabled = at === 0;
    $<HTMLButtonElement>('compare-next').disabled = at + 50 >= result.count;
  } catch (error) {
    if (seq === compareQuery) report(error);
  }
}

async function comparePair(pair: ComparePair, row: HTMLElement) {
  const seq = ++compareSelection;
  for (const candidate of $('compare-rows').children) candidate.classList.toggle('selected', candidate === row);
  const target = $('comparison-details');
  target.replaceChildren(el('p', 'Loading command pair…', 'muted'));
  try {
    const details = await invoke<{ left: Details; right: Details }>('compare_commands', { index: pair.index });
    if (seq !== compareSelection) return;
    target.replaceChildren();
    for (const [label, d] of [['Baseline', details.left], ['Candidate', details.right]] as const) {
      const side = el('section', undefined, 'compare-source');
      side.append(el('span', label, 'muted'), el('h2', commandLabel(d.command)),
        el('p', '#' + d.command.id + ' · ' + queueLabel(d.command), 'mono muted'),
        el('pre', traceCode(d), 'trace-code'));
      target.append(side);
    }
    target.scrollIntoView({ block: 'nearest' });
  } catch (error) {
    if (seq === compareSelection) {
      target.replaceChildren();
      report(error);
    }
  }
}

// ---------- Live Game Capture Workflow ----------
async function probeBinaryInto(pathStr: string, boxId: string, prefix: string) {
  const box = $(boxId);
  const p = pathStr.trim();
  if (!p) {
    box.className = 'notice-banner muted';
    box.textContent = prefix + ' not selected.';
    return;
  }
  try {
    const r = await invoke<BinaryProbe>('probe_binary', { path: p });
    const apis = r.detected_apis.length ? r.detected_apis.join(', ') : 'None detected statically';
    const hasUnsup = r.unsupported_apis.length > 0 && r.supported_capture_apis.length === 0;
    box.className = 'notice-banner ' + (hasUnsup ? 'warn' : r.is_64bit ? 'ok' : 'err');
    box.innerHTML = '';
    const line = el('div', `${prefix}: ${r.format} ${r.architecture} (${bytes(r.file_bytes)}) · Detected APIs: ${apis}`);
    const hash = el('code', `SHA-256: ${r.sha256}`);
    box.append(line, hash);
    if (r.unsupported_apis.length) {
      box.append(el('div', `Unsupported APIs detected: ${r.unsupported_apis.join(', ')} (RenderLab live capture supports D3D12 and Vulkan).`));
    }
    for (const note of r.notes) box.append(el('div', note, 'muted'));
  } catch (e) {
    box.className = 'notice-banner err';
    box.textContent = String(e);
  }
}

async function refreshProcesses() {
  const rows = $('proc-rows');
  rows.replaceChildren(el('tr'));
  try {
    const list = await invoke<ProcessInfo[]>('list_live_processes');
    rows.replaceChildren();
    if (!list.length) {
      const tr = el('tr');
      const td = el('td', 'No running graphics processes found. Use Launch Host above to start with RenderLab hooks.', 'muted');
      td.colSpan = 6;
      tr.append(td);
      rows.append(tr);
      return;
    }
    for (const p of list) {
      const tr = el('tr');
      const apiText = p.detected_apis.length ? p.detected_apis.join(', ') : 'None loaded yet';
      const statusCell = el('td');
      const badge = el('span', p.attach_supported ? 'Attach OK' : 'Launch Required', 'pill ' + (p.attach_supported ? 'ok' : 'warn'));
      statusCell.append(badge, document.createTextNode(' ' + p.attach_reason));
      const actCell = el('td');
      if (p.attach_supported) {
        const b = el('button', 'Attach', 'primary');
        b.onclick = () => void attachToPid(p.pid);
        actCell.append(b);
      }
      if (p.exe_path) {
        const useBtn = el('button', 'Use Launch Path');
        useBtn.style.marginLeft = '4px';
        useBtn.onclick = () => {
          $<HTMLInputElement>('cap-host').value = p.exe_path;
          const dir = p.exe_path.replace(/[\\/][^\\/]+$/, '');
          if (dir) $<HTMLInputElement>('cap-workdir').value = dir;
          void probeBinaryInto(p.exe_path, 'host-probe-box', 'Host');
        };
        actCell.append(useBtn);
      }
      tr.append(
        el('td', String(p.pid), 'mono'),
        el('td', p.name),
        el('td', p.arch, 'mono'),
        el('td', apiText),
        statusCell,
        actCell
      );
      rows.append(tr);
    }
  } catch (e) {
    report(e);
  }
}

function updateLiveUi() {
  const pill = $('live-pill');
  const card = $('session-card');
  const badge = $('session-badge');
  const trigBtn = $<HTMLButtonElement>('cap-trigger-btn');
  const stopBtn = $<HTMLButtonElement>('cap-stop-btn');
  const killBtn = $<HTMLButtonElement>('cap-kill-btn');
  const openLastBtn = $<HTMLButtonElement>('cap-open-last-btn');

  if (!activeSession) {
    pill.hidden = true;
    badge.textContent = 'No active session';
    badge.className = 'pill';
    card.className = 'notice-banner muted';
    card.textContent = 'No active capture session. Start via Launch Host or Attach below.';
    trigBtn.disabled = true;
    stopBtn.disabled = true;
    killBtn.disabled = true;
    openLastBtn.disabled = !lastOpenedCapturePath;
    return;
  }

  const st = activeStatus;
  const alive = st?.alive ?? true;
  const backend = st?.active_backend ?? activeSession.backend_mode;
  const state = st?.state ?? 'initializing';
  const frames = st?.present_count ?? 0;
  const apis = st?.detected_apis.length ? st.detected_apis.join(', ') : (activeSession.detected_host_apis.join(', ') || 'Waiting for graphics API');

  pill.hidden = false;
  pill.className = 'live-pill' + (state === 'error' ? ' error' : '');
  $('live-pill-text').textContent = `PID ${activeSession.pid} · ${backend.toUpperCase()} · ${state.toUpperCase()} (${frames} presents)`;

  badge.textContent = `PID ${activeSession.pid} · ${state}`;
  badge.className = 'pill ' + (state === 'error' || !alive ? 'err' : state === 'capturing_frame' || state === 'armed' ? 'warn' : 'ok');

  trigBtn.disabled = !alive;
  stopBtn.disabled = false;
  killBtn.disabled = !alive || activeSession.mode === 'attach';
  openLastBtn.disabled = !(st?.last_capture_path || lastOpenedCapturePath);

  card.className = 'notice-banner ' + (state === 'error' ? 'err' : alive ? 'ok' : 'warn');
  card.replaceChildren(
    facts([
      ['Host PID / Mode', `${activeSession.pid} (${activeSession.mode})`],
      ['State / Backend', `${state} · ${backend}`],
      ['Detected APIs', apis],
      ['GPU Adapter', st?.adapter ?? 'Waiting for device creation…'],
      ['Presents Observed', fmt.format(frames)],
      ['Last Capture File', st?.last_capture_path ?? 'Waiting for trigger (' + cfg.capture_hotkey + ' or button)…'],
      ['Last Frame Commands', st?.last_frame_commands ? fmt.format(st.last_frame_commands) : '—'],
    ])
  );
  if (st?.last_error) card.append(el('p', 'Error: ' + st.last_error));
  if (st?.omitted.length) {
    for (const o of st.omitted) card.append(el('p', 'Omitted/Notice: ' + o, 'muted small'));
  }
}

function startPollingSession(pid: number) {
  if (pollTimer !== null) {
    window.clearInterval(pollTimer);
    pollTimer = null;
  }
  const tick = async () => {
    try {
      const st = await invoke<CaptureSessionStatus>('poll_capture_session', { pid });
      activeStatus = st;
      updateLiveUi();
      if (st.last_capture_path && st.last_capture_path !== lastOpenedCapturePath) {
        lastOpenedCapturePath = st.last_capture_path;
        $('status').textContent = `Captured frame -> ${st.last_capture_path}`;
        await refreshRecentCaptures();
        if (cfg.auto_open_captured_rlc) {
          const capPath = st.last_capture_path;
          operation('Opening captured frame…', () => load(capPath));
        }
      }
      if (!st.alive && pollTimer !== null) {
        window.clearInterval(pollTimer);
        pollTimer = null;
      }
    } catch (e) {
      report(e);
    }
  };
  void tick();
  pollTimer = window.setInterval(() => void tick(), 400);
}

async function launchCapture() {
  const host_exe = $<HTMLInputElement>('cap-host').value.trim();
  if (!host_exe) {
    report('Select a Host Executable first.');
    return;
  }
  const req = {
    host_exe,
    args: $<HTMLInputElement>('cap-args').value.trim(),
    working_dir: $<HTMLInputElement>('cap-workdir').value.trim(),
    guest_exe: $<HTMLInputElement>('cap-guest').value.trim() || null,
    output_dir: cfg.capture_output_dir,
    backend_mode: $<HTMLSelectElement>('cap-backend').value,
    hotkey: $<HTMLSelectElement>('cap-hotkey').value,
    max_commands: cfg.max_frame_commands,
    max_tracked_objects: cfg.max_tracked_objects,
  };
  operation('Launching host executable with RenderLab capture hook…', async () => {
    activeSession = await invoke<StartedSession>('launch_capture_session', { req });
    activeStatus = null;
    lastOpenedCapturePath = null;
    $('status').textContent = activeSession.message;
    updateLiveUi();
    startPollingSession(activeSession.pid);
  });
}

async function attachToPid(pid: number) {
  const req = {
    pid,
    guest_exe: $<HTMLInputElement>('cap-guest').value.trim() || null,
    output_dir: cfg.capture_output_dir,
    backend_mode: $<HTMLSelectElement>('cap-backend').value,
    hotkey: $<HTMLSelectElement>('cap-hotkey').value,
    max_commands: cfg.max_frame_commands,
    max_tracked_objects: cfg.max_tracked_objects,
  };
  operation(`Attaching RenderLab capture hook to PID ${pid}…`, async () => {
    activeSession = await invoke<StartedSession>('attach_capture_session', { req });
    activeStatus = null;
    lastOpenedCapturePath = null;
    $('status').textContent = activeSession.message;
    updateLiveUi();
    startPollingSession(activeSession.pid);
  });
}

async function refreshRecentCaptures() {
  const box = $('recent-list');
  try {
    const items = await invoke<RecentCapture[]>('list_recent_captures', { outputDir: cfg?.capture_output_dir ?? '' });
    if (!items.length) {
      box.textContent = `No .rlc captures found yet in ${cfg?.capture_output_dir ?? 'output folder'}.`;
      return;
    }
    const tbl = el('table');
    tbl.innerHTML = '<thead><tr><th>Capture</th><th>Size</th><th>Path</th><th>Action</th></tr></thead>';
    const tbody = el('tbody');
    for (const item of items) {
      const tr = el('tr');
      const btn = el('button', 'Open in Frame Explorer', 'primary');
      btn.onclick = () => operation('Opening capture…', () => load(item.path));
      const act = el('td');
      act.append(btn);
      tr.append(el('td', item.name), el('td', bytes(item.bytes), 'mono'), el('td', item.path, 'mono'), act);
      tbody.append(tr);
    }
    tbl.append(tbody);
    box.replaceChildren(tbl);
  } catch (e) {
    box.textContent = String(e);
  }
}

// ---------- Settings & MCP ----------
function settingsFromForm(): AppSettings {
  const frameRaw = $<HTMLInputElement>('set-mcp-frame').value.trim();
  const parsedFrame = frameRaw ? Number.parseInt(frameRaw, 10) : null;
  return {
    theme: $<HTMLSelectElement>('set-theme').value,
    ui_scale: Number.parseFloat($<HTMLSelectElement>('set-scale').value) || 1,
    default_workspace: cfg?.default_workspace ?? 'static',
    auto_open_captured_rlc: $<HTMLInputElement>('set-auto-open').checked,
    capture_output_dir: $<HTMLInputElement>('set-out-dir').value.trim(),
    capture_hotkey: $<HTMLSelectElement>('set-hotkey').value,
    preferred_backend: $<HTMLSelectElement>('set-backend').value,
    max_frame_commands: Number.parseInt($<HTMLInputElement>('set-max-cmds').value, 10) || 100000,
    max_tracked_objects: Number.parseInt($<HTMLInputElement>('set-max-objs').value, 10) || 250000,
    capture_resource_digests: cfg?.capture_resource_digests ?? false,
    default_host_exe: $<HTMLInputElement>('cap-host').value.trim(),
    default_host_args: $<HTMLInputElement>('cap-args').value.trim(),
    default_host_workdir: $<HTMLInputElement>('cap-workdir').value.trim(),
    default_guest_exe: $<HTMLInputElement>('cap-guest').value.trim(),
    static_code_mib: Number.parseInt($<HTMLInputElement>('set-code-mib').value, 10) || 128,
    max_disasm_insns: Number.parseInt($<HTMLInputElement>('set-disasm').value, 10) || 512,
    mcp_binary_path: $<HTMLInputElement>('set-mcp-bin').value.trim(),
    mcp_capture_path: $<HTMLInputElement>('set-mcp-cap').value.trim(),
    mcp_frame_id: parsedFrame !== null && !Number.isNaN(parsedFrame) ? parsedFrame : null,
    mcp_protocol_version: $<HTMLSelectElement>('set-mcp-proto').value,
    mcp_max_page_limit: Number.parseInt($<HTMLInputElement>('set-mcp-page').value, 10) || 20,
    mcp_host_target: $<HTMLSelectElement>('set-mcp-target').value,
  };
}

function populateSettingsForm(s: AppSettings) {
  cfg = s;
  applyTheme(s.theme, s.ui_scale);
  $<HTMLSelectElement>('set-theme').value = s.theme;
  $<HTMLSelectElement>('set-scale').value = String(s.ui_scale);
  $<HTMLInputElement>('set-auto-open').checked = s.auto_open_captured_rlc;
  $<HTMLInputElement>('set-out-dir').value = s.capture_output_dir;
  $<HTMLSelectElement>('set-hotkey').value = s.capture_hotkey;
  $<HTMLSelectElement>('cap-hotkey').value = s.capture_hotkey;
  $<HTMLSelectElement>('set-backend').value = s.preferred_backend;
  $<HTMLSelectElement>('cap-backend').value = s.preferred_backend;
  $<HTMLInputElement>('set-max-cmds').value = String(s.max_frame_commands);
  $<HTMLInputElement>('set-max-objs').value = String(s.max_tracked_objects);
  $<HTMLInputElement>('set-code-mib').value = String(s.static_code_mib);
  $<HTMLInputElement>('set-disasm').value = String(s.max_disasm_insns);
  $<HTMLInputElement>('set-mcp-bin').value = s.mcp_binary_path;
  $<HTMLInputElement>('set-mcp-cap').value = s.mcp_capture_path || path || '';
  $<HTMLInputElement>('set-mcp-frame').value = s.mcp_frame_id !== null ? String(s.mcp_frame_id) : '';
  $<HTMLSelectElement>('set-mcp-proto').value = s.mcp_protocol_version;
  $<HTMLInputElement>('set-mcp-page').value = String(s.mcp_max_page_limit);
  $<HTMLSelectElement>('set-mcp-target').value = s.mcp_host_target;

  $<HTMLInputElement>('cap-host').value = s.default_host_exe;
  $<HTMLInputElement>('cap-args').value = s.default_host_args;
  $<HTMLInputElement>('cap-workdir').value = s.default_host_workdir;
  $<HTMLInputElement>('cap-guest').value = s.default_guest_exe;

  if (s.default_host_exe) void probeBinaryInto(s.default_host_exe, 'host-probe-box', 'Host');
  if (s.default_guest_exe) void probeBinaryInto(s.default_guest_exe, 'guest-probe-box', 'Guest');
  void updateMcpSnippet();
}

async function updateMcpSnippet() {
  const s = settingsFromForm();
  const txt = await invoke<string>('generate_mcp_config', { capturePath: s.mcp_capture_path || path || null, cfg: s });
  $('set-mcp-json').textContent = txt;
}

// ---------- Wiring Event Handlers ----------
const openRlcAction = () =>
  operation('Reading capture…', async () => {
    const file = await choose('RenderLab captures', ['rlc']);
    if (file) await load(file);
  });
const binaryAction = () =>
  operation('Scanning executable without running it…', async () => {
    const f = await choose('Executable and library files', ['exe', 'dll', 'elf', 'so']);
    if (!f) return;
    const r = await invoke<StaticReport>('static_scan', { path: f });
    setTab('static');
    await renderStatic(r);
    $('status').textContent = 'Static scan complete';
  });

$('go-capture').onclick = () => setTab('capture');
$('start-capture').onclick = () => setTab('capture');
$('open-rlc').onclick = openRlcAction;
$('empty-open').onclick = openRlcAction;
$('binary').onclick = binaryAction;
$('start-open').onclick = binaryAction;

const openSample = () =>
  operation('Generating authored sample…', async () => {
    const r = await invoke<View>('open_sample');
    path = null;
    await install(r, 'Authored sample');
  });
$('sample').onclick = openSample;
$('start-sample').onclick = openSample;
$('empty-sample').onclick = openSample;

$('open-project').onclick = () =>
  operation('Opening static research project…', async () => {
    const f = await choose('RenderLab static project', ['rlab']);
    if (!f) return;
    const r = await invoke<StaticReport>('static_open', { path: f });
    setTab('static');
    await renderStatic(r);
    $('status').textContent = 'Project opened';
  });
$('save-project').onclick = () =>
  operation('Saving static research project…', async () => {
    const f = await save({ defaultPath: 'analysis.rlab', filters: [{ name: 'RenderLab project', extensions: ['rlab'] }] });
    if (f) {
      await invoke('static_save', { path: f });
      $('status').textContent = 'Project saved';
    }
  });
$('save-sample').onclick = () =>
  operation('Saving an authored .rlc sample…', async () => {
    const f = await save({ defaultPath: 'sample.rlc', filters: [{ name: 'RenderLab capture', extensions: ['rlc'] }] });
    if (f) {
      await invoke('save_sample', { path: f });
      $('status').textContent = 'Sample capture saved';
    }
  });
const chooseCandidate = () => operation('Comparing captures…', async () => {
  const file = await choose('RenderLab captures', ['rlc']);
  if (file) await runComparison(file);
});
$('compare').onclick = chooseCandidate;
$('compare-open').onclick = chooseCandidate;
$('compare-sample').onclick = () => operation('Loading sample comparison…', async () => {
  const baseline = await invoke<View>('open_sample');
  path = null;
  await install(baseline, 'Sample A (authored)');
  await runComparison(null);
});
$<HTMLSelectElement>('candidate-frame').onchange = e => {
  const frame = (e.target as HTMLSelectElement).value;
  operation('Comparing candidate frame…', async () => {
    try {
      await runComparison(comparePath, frame);
    } finally {
      $<HTMLSelectElement>('candidate-frame').value = compareState?.candidate_frame ?? '';
    }
  });
};
$('compare-changed').onchange = () => void comparePage(0);
$('compare-prev').onclick = () => void comparePage(Math.max(0, compareOffset - 50));
$('compare-next').onclick = () => void comparePage(compareOffset + 50);

// Dock toggles matching ShaderLab
$('dock-explorer').onclick = () => {
  showExplorerDock = !showExplorerDock;
  $('dock-explorer').classList.toggle('active', showExplorerDock);
  $('frame').classList.toggle('no-left', !showExplorerDock);
  frameGraph.invalidate();
};
$('dock-inspector').onclick = () => {
  showInspectorDock = !showInspectorDock;
  $('dock-inspector').classList.toggle('active', showInspectorDock);
  $('frame').classList.toggle('no-right', !showInspectorDock);
  frameGraph.invalidate();
};

// Cycle themes from toolbar
$('theme').onclick = () => {
  const order = ['shaderlab-dark', 'teal-dark', 'light'];
  const next = order[(order.indexOf(cfg.theme) + 1) % order.length];
  cfg.theme = next;
  $<HTMLSelectElement>('set-theme').value = next;
  applyTheme(next, cfg.ui_scale);
  void invoke('save_settings', { cfg });
};

// Live Capture bindings
$('cap-browse-host').onclick = async () => {
  const f = await choose('Host Executable', ['exe']);
  if (f) {
    $<HTMLInputElement>('cap-host').value = f;
    if (!$<HTMLInputElement>('cap-workdir').value.trim()) {
      $<HTMLInputElement>('cap-workdir').value = f.replace(/[\\/][^\\/]+$/, '');
    }
    void probeBinaryInto(f, 'host-probe-box', 'Host');
  }
};
$('cap-browse-workdir').onclick = async () => {
  const d = await chooseDir('Host Working Directory');
  if (d) $<HTMLInputElement>('cap-workdir').value = d;
};
$('cap-browse-guest').onclick = async () => {
  const f = await choose('Guest Executable', ['exe']);
  if (f) {
    $<HTMLInputElement>('cap-guest').value = f;
    void probeBinaryInto(f, 'guest-probe-box', 'Guest');
  }
};
$('cap-clear-guest').onclick = () => {
  $<HTMLInputElement>('cap-guest').value = '';
  void probeBinaryInto('', 'guest-probe-box', 'Guest');
};
$<HTMLInputElement>('cap-host').onchange = e => void probeBinaryInto((e.target as HTMLInputElement).value, 'host-probe-box', 'Host');
$<HTMLInputElement>('cap-guest').onchange = e => void probeBinaryInto((e.target as HTMLInputElement).value, 'guest-probe-box', 'Guest');
$('cap-launch-btn').onclick = () => void launchCapture();
const triggerFn = async () => {
  if (!activeSession) return;
  try {
    const seq = await invoke<number>('trigger_capture_session', { pid: activeSession.pid });
    $('status').textContent = `Capture trigger #${seq} sent to PID ${activeSession.pid} (recording next frame Present..Present)…`;
  } catch (e) {
    report(e);
  }
};
$('cap-trigger-btn').onclick = triggerFn;
$('live-pill-trigger').onclick = triggerFn;
$('cap-open-last-btn').onclick = () => {
  const target = activeStatus?.last_capture_path ?? lastOpenedCapturePath;
  if (target) operation('Opening capture…', () => load(target));
};
$('cap-stop-btn').onclick = async () => {
  if (!activeSession) return;
  await invoke('stop_capture_session', { pid: activeSession.pid, killLaunched: false });
  if (pollTimer !== null) {
    window.clearInterval(pollTimer);
    pollTimer = null;
  }
  activeSession = null;
  activeStatus = null;
  updateLiveUi();
};
$('cap-kill-btn').onclick = async () => {
  if (!activeSession) return;
  await invoke('stop_capture_session', { pid: activeSession.pid, killLaunched: true });
  if (pollTimer !== null) {
    window.clearInterval(pollTimer);
    pollTimer = null;
  }
  activeSession = null;
  activeStatus = null;
  updateLiveUi();
};
$('proc-refresh').onclick = () => void refreshProcesses();
$('recent-refresh').onclick = () => void refreshRecentCaptures();

// Settings bindings
$('set-browse-out-dir').onclick = async () => {
  const d = await chooseDir('Capture Output Directory');
  if (d) $<HTMLInputElement>('set-out-dir').value = d;
};
$('set-browse-mcp-bin').onclick = async () => {
  const f = await choose('RenderLab CLI', ['exe']);
  if (f) {
    $<HTMLInputElement>('set-mcp-bin').value = f;
    void updateMcpSnippet();
  }
};
$('set-browse-mcp-cap').onclick = async () => {
  const f = await choose('RenderLab Capture', ['rlc']);
  if (f) {
    $<HTMLInputElement>('set-mcp-cap').value = f;
    void updateMcpSnippet();
  }
};
$('set-use-open-cap').onclick = () => {
  if (path) {
    $<HTMLInputElement>('set-mcp-cap').value = path;
    void updateMcpSnippet();
  } else {
    report('Open a .rlc capture first.');
  }
};
for (const id of ['set-mcp-bin', 'set-mcp-cap', 'set-mcp-frame', 'set-mcp-proto', 'set-mcp-target', 'set-mcp-page']) {
  $(id).oninput = () => void updateMcpSnippet();
}
$('set-mcp-copy').onclick = async () => {
  await navigator.clipboard.writeText($('set-mcp-json').textContent ?? '');
  $('status').textContent = 'Copied MCP configuration JSON to clipboard';
};
$('set-mcp-test').onclick = async () => {
  const out = $('set-mcp-test-out');
  const s = settingsFromForm();
  const cap = s.mcp_capture_path || path || '';
  out.className = 'notice-banner muted';
  out.textContent = 'Running JSON-RPC initialize + tools/list + renderlab_overview handshake…';
  try {
    const res = await invoke<{ ok: boolean; binary: string; capture: string; tools: { name: string }[]; overview: Record<string, unknown> }>(
      'test_mcp_server',
      { capturePath: cap, cfg: s }
    );
    out.className = 'notice-banner ok';
    out.replaceChildren(
      el('div', `MCP Handshake OK via ${res.binary}`),
      el('div', `Tools advertised (${res.tools.length}): ${res.tools.map(t => t.name).join(', ')}`, 'mono small'),
      el('pre', JSON.stringify(res.overview, null, 2), 'codebox')
    );
  } catch (e) {
    out.className = 'notice-banner err';
    out.textContent = 'MCP Test Failed: ' + String(e);
  }
};
$('set-save').onclick = async () => {
  const next = settingsFromForm();
  const savedAt = await invoke<string>('save_settings', { cfg: next });
  populateSettingsForm(next);
  $('settings-saved-pill').textContent = 'Saved: ' + savedAt.split(/[\\/]/).at(-1);
  $('status').textContent = 'Settings saved to ' + savedAt;
};
$('set-reset').onclick = async () => {
  const def = await invoke<AppSettings>('reset_settings');
  populateSettingsForm(def);
  $('status').textContent = 'Settings reset to defaults';
};

// Navigation & table controls
let fnDebounce = 0;
$<HTMLInputElement>('function-query').oninput = () => {
  clearTimeout(fnDebounce);
  fnDebounce = window.setTimeout(() => void listFunctions(0), 150);
};
$('func-prev').onclick = () => void listFunctions(Math.max(0, fnOffset - 100));
$('func-next').onclick = () => void listFunctions(fnOffset + 100);
document.querySelectorAll<HTMLButtonElement>('[data-tab]').forEach(b => (b.onclick = () => setTab(b.dataset.tab as Tab)));
$('prev').onclick = () => void populate(Math.max(0, offset - 100));
$('next').onclick = () => void populate(offset + 100);
let debounce = 0;
$<HTMLInputElement>('filter').oninput = e => {
  filter = (e.target as HTMLInputElement).value;
  ++query;
  clearTimeout(debounce);
  debounce = window.setTimeout(() => void populate(0), 100);
};
$('command-kind').onchange = () => {
  clearTimeout(debounce);
  void populate(0);
};
$('clear-filter').onclick = () => {
  clearTimeout(debounce);
  filter = '';
  $<HTMLInputElement>('filter').value = '';
  $<HTMLSelectElement>('command-kind').value = '';
  void populate(0);
};
$('graph-deps').onclick = () => { graphMode = 'dependencies'; renderGraph(); };
$('graph-time').onclick = () => { graphMode = 'timeline'; renderGraph(); };
$('graph-fit').onclick = () => frameGraph.fit();
$('graph-focus').onclick = () => frameGraph.focus(selected);
$('graph-zoom-in').onclick = () => frameGraph.zoom(1.3);
$('graph-zoom-out').onclick = () => frameGraph.zoom(1 / 1.3);
$('graph-reset').onclick = () => frameGraph.resetLayout();
$('expand-graph').onclick = () => {
  const expanded = $('frame').classList.toggle('graph-expanded');
  $('expand-graph').textContent = expanded ? 'Restore panels' : 'Expand';
  $('expand-graph').setAttribute('aria-pressed', String(expanded));
  frameGraph.invalidate();
};

function resize(id: string, vertical: boolean, update: (delta: number) => void) {
  const handle = $(id);
  const position = (e: PointerEvent) => vertical ? e.clientY : e.clientX;
  let previous: number | null = null;
  handle.onpointerdown = e => {
    previous = position(e);
    handle.setPointerCapture(e.pointerId);
  };
  handle.onpointermove = e => {
    if (previous === null) return;
    const at = position(e);
    update(at - previous);
    previous = at;
  };
  handle.onlostpointercapture = () => { previous = null; };
  handle.onkeydown = e => {
    const neg = vertical ? 'ArrowUp' : 'ArrowLeft';
    const pos = vertical ? 'ArrowDown' : 'ArrowRight';
    if (e.key !== neg && e.key !== pos) return;
    update(e.key === neg ? -20 : 20);
    e.preventDefault();
  };
}

function resizeSidebar(side: 'left' | 'right', delta: number) {
  const pane = $('frame-' + side);
  const other = $('frame-' + (side === 'left' ? 'right' : 'left'));
  const max = Math.min(560, $('frame').clientWidth - other.offsetWidth - 360);
  const width = Math.max(140, Math.min(max, pane.offsetWidth + delta));
  $('frame').style.setProperty('--' + side, width + 'px');
}
resize('divider', false, delta => resizeSidebar('left', delta));
resize('inspector-divider', false, delta => resizeSidebar('right', -delta));
resize('table-divider', true, delta => {
  const height = Math.max(78, Math.min($('graph-area').clientHeight + $('command-scroll').clientHeight - 125,
    $('command-scroll').clientHeight - delta));
  $('frame').style.setProperty('--command-height', height + 'px');
});
document.addEventListener('keydown', e => {
  if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'o') {
    e.preventDefault();
    if (tab === 'static') binaryAction();
    else openRlcAction();
  }
  if (e.key === '/' && !(e.target instanceof HTMLInputElement) && tab === 'frame' && !$('frame').classList.contains('graph-expanded')) {
    e.preventDefault();
    $('filter').focus();
  }
});

$('static-content').append(el('p', 'Choose a PE or ELF file to inspect.', 'muted'));
resetComparison(null);
renderMeta();
renderCommands();
renderDetails(null);
updateLiveUi();

void invoke<AppSettings>('get_settings').then(s => {
  populateSettingsForm(s);
  setTab('static');
});
