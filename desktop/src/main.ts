import { invoke } from '@tauri-apps/api/core';
import { open, save } from '@tauri-apps/plugin-dialog';
import './style.css';

type Frame = { id: string; label: string; commands: number; draws: number; dispatches: number; copies: number };
type Queue = { id: string; kind: string; label: string };
type Edge = { before: string; after: string; kind: string };
type Command = {
  id: string; queue: string; kind: string; label: string;
  gpu_duration_ns: number | null; gpu_begin: string | null; gpu_end: string | null;
  cpu_ns: number | null; logical_bytes: number | null;
};
type View = {
  metadata: { application: string; producer: string; graphics_api: string; guest_sha256?: string | null; adapter: string | null; omitted: string[] };
  frame: string | null; frames: Frame[]; frame_count: number; queues: Queue[];
  event_count: number; resource_count: number; peak_bytes: number;
  diagnostics: { label: string; details: string }[];
};
type Page = { items: Command[]; edges: Edge[]; count: number };
type Details = {
  command: Command;
  resources: { access: string; resource: { label: string; bytes: number | null } }[];
  guest_links: string[] | null;
  pipeline: { label: string; shader_hashes: string[] } | null;
  dependencies: Edge[];
  snapshots: { sha256: string }[];
};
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
  first_observed_difference: { correspondence: string; left_command: string; right_command: string; resource: string } | null;
};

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
let page: Page = { items: [], edges: [], count: 0 };
let path: string | null = null;
let tab: Tab = 'static';
let offset = 0;
let selected: string | null = null;
let busy = false;
let filter = '';
let query = 0;
let selectionRequest = 0;
let zoom = 1;
let showExplorerDock = true;
let showInspectorDock = true;

let cfg: AppSettings;
let activeSession: StartedSession | null = null;
let activeStatus: CaptureSessionStatus | null = null;
let pollTimer: number | null = null;
let lastOpenedCapturePath: string | null = null;

const $ = <T extends HTMLElement = HTMLElement>(id: string) => document.getElementById(id) as T;
const el = <K extends keyof HTMLElementTagNameMap>(tag: K, text?: string, cls?: string) => {
  const node = document.createElement(tag);
  if (text !== undefined) node.textContent = text;
  if (cls) node.className = cls;
  return node;
};
const human = (value: string) => value.replaceAll('_', ' ');
const fmt = new Intl.NumberFormat();
const ns = (n: number | null) =>
  n === null ? '—' : n < 1000 ? fmt.format(n) + ' ns' : n < 1e6 ? (n / 1000).toFixed(2) + ' µs' : (n / 1e6).toFixed(2) + ' ms';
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
  <button data-tab="static" class="current">1 Architecture</button>
  <button data-tab="capture">2 Capture game</button>
  <button data-tab="frame">3 Runtime captures</button>
  <button data-tab="comparison">4 Frame comparison</button>
  <button data-tab="settings">5 Settings &amp; MCP</button>
  <div class="spacer"></div>
  <div class="actions" id="runtime-actions" hidden>
    <button id="open">Open .rlc</button>
    <button id="sample">Load sample</button>
    <button id="save-sample">Save sample .rlc</button>
    <button id="compare" disabled>Compare capture</button>
  </div>
</nav>
<div class="busy" id="busy" role="status" hidden></div>

<section id="static" class="architecture-workspace">
  <div id="start" class="start">
    <p class="start-label">STATIC GRAPHICS RESEARCH &amp; LIVE CAPTURE WORKBENCH</p>
    <h1>Analyze an executable or capture a live frame</h1>
    <p>Inspect D3D12 / Vulkan graphics references, functions, and disassembly statically on disk, or use <strong>Capture game</strong> to launch an external host executable (or attach where supported) and capture one real frame to <code>.rlc</code>.</p>
    <div class="btn-strip">
      <button id="start-capture" class="primary">Capture game</button>
      <button id="start-open">Analyze executable (static)</button>
    </div>
    <p class="muted" style="margin-top:12px">Static analysis reads PE/ELF headers without launching. Runtime captures preserve host-vs-guest separation.</p>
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
  <div id="divider" class="divider" title="Resize capture sidebar"></div>
  <section class="center">
    <div class="graph-head">
      <div><h1 id="frame-title">Frame explorer</h1><p id="frame-subtitle">Command and resource dependencies</p></div>
      <div class="zoom"><button id="zoom-out" title="Zoom out">−</button><button id="zoom-reset" title="Reset zoom">100%</button><button id="zoom-in" title="Zoom in">+</button></div>
    </div>
    <div class="graph-area" id="graph-area">
      <canvas id="graph" aria-label="Command dependency graph"></canvas>
      <div id="empty" class="empty">
        <h2>Open a capture or capture a live frame</h2>
        <p>Inspect queue work, resource barriers, pipelines, fences, and dependencies.</p>
        <div class="btn-strip" style="justify-content:center">
          <button id="empty-capture" class="primary">Capture game</button>
          <button id="empty-open">Choose .rlc file</button>
        </div>
      </div>
    </div>
    <div class="legend"><span><i class="swatch fence"></i> Fence dependency</span><span><i class="swatch resource"></i> Inferred resource producer</span><span><i class="swatch order"></i> Queue order</span></div>
    <div class="table-head"><b>Commands</b><label class="search"><span>⌕</span><input id="filter" placeholder="Search label, kind, or ID" aria-label="Search commands"><kbd>/</kbd></label><div class="spacer"></div><button id="prev" title="Previous page">‹</button><span id="range">0</span><button id="next" title="Next page">›</button></div>
    <div class="table-scroll"><table><thead><tr><th>ID</th><th>Operation</th><th>Queue</th><th>GPU duration</th></tr></thead><tbody id="rows"></tbody></table></div>
  </section>
  <aside class="right" id="frame-right"><div class="section-head">COMMAND INSPECTOR</div><div class="panel-content" id="inspector"></div></aside>
</main>

<section id="comparison" class="document" hidden>
  <h1>Frame comparison</h1>
  <p class="muted">Find the first observed digest difference across matched passes.</p>
  <div id="comparison-content"></div>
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

<section class="timeline" id="timeline-wrap"><div class="section-head timeline-title">GPU TIMELINE <span>Independent queue clocks</span></div><canvas id="timeline" aria-label="GPU timestamp timeline by queue"></canvas></section>
<footer><span id="status" role="status">Ready</span><div class="spacer"></div><span id="stats"></span></footer>
`;

function setTab(which: Tab) {
  tab = which;
  for (const key of ['static', 'capture', 'frame', 'comparison', 'settings'] as const) {
    $(key).hidden = key !== which;
  }
  $('timeline-wrap').hidden = which !== 'frame';
  $('runtime-actions').hidden = which !== 'frame' && which !== 'comparison';
  document.querySelectorAll<HTMLButtonElement>('[data-tab]').forEach(b =>
    b.classList.toggle('current', b.dataset.tab === which)
  );
  if (which === 'frame') requestAnimationFrame(draw);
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
    $<HTMLButtonElement>('compare').disabled = !view;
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
  requestAnimationFrame(draw);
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
  filter = '';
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
  await populate(0);
}

function renderMeta() {
  const capture = $('capture-card');
  capture.replaceChildren();
  $('empty').hidden = !!view;
  $('frames').replaceChildren();
  $('queues').replaceChildren();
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

async function populate(at: number) {
  if (!view) return;
  const seq = ++query;
  try {
    const result = await invoke<Page>('commands', { offset: at, filter });
    if (seq !== query) return;
    page = result;
    offset = at;
    renderCommands();
    if (!page.items.some(item => item.id === selected)) {
      selected = null;
      ++selectionRequest;
      renderDetails(null);
      if (page.items[0]) await select(page.items[0].id);
    }
  } catch (error) {
    report(error);
  }
}

function renderCommands() {
  const rows = $('rows');
  rows.replaceChildren();
  for (const item of page.items) {
    const tr = el('tr', undefined, item.id === selected ? 'selected' : '');
    tr.tabIndex = 0;
    const label = el('td');
    label.append(el('span', human(item.kind), 'type ' + item.kind), el('span', item.label));
    tr.append(
      el('td', String(item.id), 'mono'),
      label,
      el('td', view?.queues.find(q => q.id === item.queue)?.label ?? String(item.queue), 'muted'),
      el('td', ns(item.gpu_duration_ns), 'mono')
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
    td.colSpan = 4;
    tr.append(td);
    rows.append(tr);
  }
  $('range').textContent = page.count ? (offset + 1) + '–' + Math.min(offset + 100, page.count) + ' / ' + fmt.format(page.count) : '0';
  $<HTMLButtonElement>('prev').disabled = offset === 0;
  $<HTMLButtonElement>('next').disabled = offset + 100 >= page.count;
  requestAnimationFrame(draw);
}

async function select(id: string) {
  selected = id;
  renderCommands();
  const seq = ++selectionRequest;
  try {
    const item = await invoke<Details>('inspect_command', { id });
    if (seq === selectionRequest) renderDetails(item);
  } catch (error) {
    report(error);
  }
}

function facts(values: [string, string][]) {
  const list = el('dl');
  for (const [key, value] of values) list.append(el('dt', key), el('dd', value));
  return list;
}

function renderDetails(d: Details | null) {
  const box = $('inspector');
  box.replaceChildren();
  if (!d) {
    box.append(el('p', 'Select a command to view bindings and dependencies.', 'muted'));
    return;
  }
  const c = d.command;
  box.append(
    el('span', human(c.kind), 'pill'),
    el('h2', c.label || ('Command ' + c.id)),
    facts([
      ['Command ID', String(c.id)],
      ['GPU duration', ns(c.gpu_duration_ns)],
      ['CPU trace time', ns(c.cpu_ns)],
      ['Logical transfer', bytes(c.logical_bytes)],
    ])
  );
  if (d.pipeline) {
    box.append(el('h3', 'Pipeline'), el('p', d.pipeline.label));
    for (const hash of d.pipeline.shader_hashes) box.append(el('code', hash));
  }
  if (d.guest_links?.length) {
    box.append(el('h3', 'Guest origins'));
    for (const link of d.guest_links) box.append(el('code', link));
  }
  box.append(el('h3', 'Resources'));
  for (const { access, resource } of d.resources) {
    const row = el('div', undefined, 'inspector-row');
    row.append(el('strong', resource.label), el('small', human(access) + ' · ' + bytes(resource.bytes)));
    box.append(row);
  }
  if (!d.resources.length) box.append(el('p', 'No resource metadata recorded.', 'muted'));
  if (d.dependencies.length) {
    box.append(el('h3', 'Dependencies'));
    for (const edge of d.dependencies.slice(0, 20)) {
      box.append(el('p', edge.before + ' → ' + edge.after + ' · ' + human(edge.kind), 'mono small'));
    }
  }
  for (const snapshot of d.snapshots) box.append(el('h3', 'Output digest'), el('code', snapshot.sha256));
  if (view?.diagnostics.length) {
    box.append(el('h3', 'Diagnostics'));
    for (const item of view.diagnostics.slice(0, 10)) box.append(el('strong', item.label), el('p', item.details, 'muted'));
  }
}

let nodes: { id: string; x: number; y: number; w: number; h: number }[] = [];
function canvas(id: string) {
  const c = $<HTMLCanvasElement>(id);
  const bounds = c.getBoundingClientRect();
  const ratio = Math.min(devicePixelRatio || 1, 2);
  c.width = Math.max(1, Math.round(bounds.width * ratio));
  c.height = Math.max(1, Math.round(bounds.height * ratio));
  const ctx = c.getContext('2d');
  if (!ctx) return null;
  ctx.scale(ratio, ratio);
  return { ctx, w: bounds.width, h: bounds.height };
}
function colour(name: string) {
  return getComputedStyle(document.documentElement).getPropertyValue(name).trim();
}
function draw() {
  if (tab !== 'frame') return;
  const graph = canvas('graph');
  if (graph) {
    const { ctx, w, h } = graph;
    nodes = [];
    ctx.fillStyle = colour('--grid');
    for (let x = 14; x < w; x += 18) for (let y = 14; y < h; y += 18) ctx.fillRect(x, y, 1, 1);
    const cmds = page.items.slice(0, 24);
    const step = 180 * zoom;
    const nw = 150 * zoom;
    const nh = 60 * zoom;
    const cols = Math.max(1, Math.floor((w - 52) / step));
    nodes = cmds.map((c, i) => ({
      id: c.id, x: 26 + (i % cols) * step, y: 30 + Math.floor(i / cols) * 86 * zoom, w: nw, h: nh,
    })).filter(n => n.y + n.h < h - 16);
    const points = new Map(nodes.map(node => [node.id, node]));
    for (const edge of page.edges) {
      const a = points.get(edge.before);
      const b = points.get(edge.after);
      if (!a || !b) continue;
      ctx.strokeStyle = colour(edge.kind === 'fence' ? '--accent' : edge.kind === 'resource_producer' ? '--purple' : '--line-bright');
      ctx.setLineDash(edge.kind === 'resource_producer' ? [4, 4] : []);
      ctx.lineWidth = edge.kind === 'fence' ? 2 : 1;
      const x = a.x + a.w;
      const y = a.y + a.h / 2;
      ctx.beginPath();
      ctx.moveTo(x, y);
      ctx.bezierCurveTo(x + 16, y, b.x - 16, b.y + b.h / 2, b.x, b.y + b.h / 2);
      ctx.stroke();
    }
    ctx.setLineDash([]);
    for (const n of nodes) {
      const c = cmds.find(x => x.id === n.id)!;
      ctx.fillStyle = colour(n.id === selected ? '--selected' : '--panel-raised');
      ctx.strokeStyle = colour(n.id === selected ? '--accent' : '--line-bright');
      ctx.lineWidth = 1;
      ctx.beginPath();
      ctx.roundRect(n.x + 0.5, n.y + 0.5, n.w, n.h, 2);
      ctx.fill();
      ctx.stroke();
      ctx.fillStyle = colour('--accent');
      ctx.font = Math.round(10 * zoom) + 'px Consolas, monospace';
      ctx.fillText(human(c.kind).toUpperCase(), n.x + 9, n.y + 17 * zoom, n.w - 18);
      ctx.fillStyle = colour('--text');
      ctx.font = Math.round(12 * zoom) + 'px Segoe UI, sans-serif';
      ctx.fillText(c.label || ('Command ' + n.id), n.x + 9, n.y + 36 * zoom, n.w - 18);
      ctx.fillStyle = colour('--muted');
      ctx.font = Math.round(10 * zoom) + 'px Consolas, monospace';
      ctx.fillText('#' + n.id + '  ' + ns(c.gpu_duration_ns), n.x + 9, n.y + 51 * zoom, n.w - 18);
    }
    if (nodes.length < page.items.length) {
      ctx.fillStyle = colour('--muted');
      ctx.font = '11px Segoe UI';
      ctx.fillText('Showing ' + nodes.length + ' on canvas. Browse the command table below for all ' + fmt.format(page.count) + ' commands.', 20, h - 9, w - 40);
    }
  }
  const timeline = canvas('timeline');
  if (!timeline) return;
  const { ctx, w, h } = timeline;
  ctx.font = '11px Segoe UI';
  ctx.fillStyle = colour('--muted');
  if (!view) {
    ctx.fillText('No timestamps loaded', 18, 24);
    return;
  }
  let timed = false;
  for (const [index, q] of view.queues.slice(0, 4).entries()) {
    const y = 18 + index * 24;
    const start = 155;
    if (y > h - 8) break;
    ctx.fillStyle = colour('--muted');
    ctx.fillText(q.label, 16, y + 4, 130);
    ctx.strokeStyle = colour('--line');
    ctx.beginPath();
    ctx.moveTo(start, y);
    ctx.lineTo(w - 20, y);
    ctx.stroke();
    const commands = page.items.filter(v => v.queue === q.id && v.gpu_begin !== null && v.gpu_end !== null);
    if (!commands.length) continue;
    timed = true;
    const times = commands.map(c => ({ id: c.id, begin: BigInt(c.gpu_begin!), end: BigInt(c.gpu_end!) }));
    const min = times.reduce((x, t) => (t.begin < x ? t.begin : x), times[0].begin);
    const max = times.reduce((x, t) => (t.end > x ? t.end : x), times[0].end);
    const scale = (w - start - 20) / Math.max(1, Number(max - min));
    for (const c of times) {
      ctx.fillStyle = colour(c.id === selected ? '--accent' : q.kind === 'compute' ? '--purple' : '--blue');
      ctx.fillRect(start + Number(c.begin - min) * scale, y - 5, Math.max(2, Number(c.end - c.begin) * scale), 10);
    }
  }
  if (!timed) {
    ctx.fillStyle = colour('--muted');
    ctx.fillText('No GPU hardware timestamps recorded for this page (CPU trace times & command order shown above).', 155, 36);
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

function renderCompare(c: Comparison) {
  const box = $('comparison-content');
  const d = c.first_observed_difference;
  box.replaceChildren(
    facts([
      ['Same guest executable', c.same_guest_binary === null ? 'Unavailable' : c.same_guest_binary ? 'Yes' : 'No'],
      ['Matched snapshot keys', fmt.format(c.comparable_snapshots)],
    ])
  );
  if (d) {
    box.append(
      el('h2', 'First observed difference'),
      facts([
        ['Resource', d.resource],
        ['Correspondence', d.correspondence],
        ['Left command', String(d.left_command)],
        ['Right command', String(d.right_command)],
      ])
    );
  } else {
    box.append(el('p', c.comparable_snapshots ? 'Matching digests for the compared snapshots.' : 'No comparable snapshots.', 'muted'));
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
$('empty-capture').onclick = () => setTab('capture');
$('open-rlc').onclick = openRlcAction;
$('open').onclick = openRlcAction;
$('empty-open').onclick = openRlcAction;
$('binary').onclick = binaryAction;
$('start-open').onclick = binaryAction;

$('sample').onclick = () =>
  operation('Generating authored sample…', async () => {
    const r = await invoke<View>('open_sample');
    path = null;
    await install(r, 'Authored sample');
  });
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
$('compare').onclick = () =>
  operation('Comparing captured output digests…', async () => {
    const f = await choose('RenderLab captures', ['rlc']);
    if (f) {
      renderCompare(await invoke<Comparison>('compare_capture', { path: f }));
      setTab('comparison');
      $('status').textContent = 'Comparison complete';
    }
  });

// Dock toggles matching ShaderLab
$('dock-explorer').onclick = () => {
  showExplorerDock = !showExplorerDock;
  $('dock-explorer').classList.toggle('active', showExplorerDock);
  $('frame').classList.toggle('no-left', !showExplorerDock);
  requestAnimationFrame(draw);
};
$('dock-inspector').onclick = () => {
  showInspectorDock = !showInspectorDock;
  $('dock-inspector').classList.toggle('active', showInspectorDock);
  $('frame').classList.toggle('no-right', !showInspectorDock);
  requestAnimationFrame(draw);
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
  clearTimeout(debounce);
  debounce = window.setTimeout(() => void populate(0), 100);
};
function setZoom(next: number) {
  zoom = Math.min(1.7, Math.max(0.7, next));
  $('zoom-reset').textContent = Math.round(zoom * 100) + '%';
  draw();
}
$('zoom-out').onclick = () => setZoom(zoom - 0.1);
$('zoom-reset').onclick = () => setZoom(1);
$('zoom-in').onclick = () => setZoom(zoom + 0.1);
$('graph').onclick = e => {
  const b = $('graph').getBoundingClientRect();
  const x = e.clientX - b.x;
  const y = e.clientY - b.y;
  const node = nodes.find(n => x >= n.x && x <= n.x + n.w && y >= n.y && y <= n.y + n.h);
  if (node) void select(node.id);
};
$('divider').onpointerdown = e => {
  const d = $('divider');
  d.setPointerCapture(e.pointerId);
  d.onpointermove = m => $('frame').style.setProperty('--left', Math.min(360, Math.max(170, m.clientX)) + 'px');
  d.onpointerup = () => {
    d.onpointermove = null;
  };
};
document.addEventListener('keydown', e => {
  if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'o') {
    e.preventDefault();
    if (tab === 'static') binaryAction();
    else openRlcAction();
  }
  if (e.key === '/' && !(e.target instanceof HTMLInputElement) && tab === 'frame') {
    e.preventDefault();
    $('filter').focus();
  }
});
new ResizeObserver(() => requestAnimationFrame(draw)).observe($('graph-area'));

$('static-content').append(el('p', 'Choose a PE or ELF file to inspect.', 'muted'));
$('comparison-content').append(el('p', 'Open a capture, then choose Compare capture.', 'muted'));
renderMeta();
renderCommands();
renderDetails(null);
updateLiveUi();

void invoke<AppSettings>('get_settings').then(s => {
  populateSettingsForm(s);
  setTab('static');
});
