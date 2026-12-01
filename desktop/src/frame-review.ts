export type Command = {
  id: string; queue: string; queue_label: string | null; kind: string; label: string;
  gpu_duration_ns: number | null; gpu_begin: string | null; gpu_end: string | null;
  gpu_gap_ns: number | null; gpu_frequency_hz: string | null;
  cpu_ns: number | null; logical_bytes: number | null; pipeline_id: string | null;
};

export type Edge = { before: string; after: string; kind: string; neighbor: Command };
export type Details = {
  command: Command;
  resources: { id: string; access: string; resource: { label: string; bytes: number | null } | null }[];
  guest_links: string[] | null;
  pipeline: { label: string; shader_hashes: string[] } | null;
  dependencies: Edge[]; dependency_count: number;
  snapshots: { sha256: string }[];
  waits: { fence: string; value: string; signal: string | null }[];
  wait_count: number; access_count: number;
};

export const human = (value: string) => value.replaceAll('_', ' ');
export const fmt = new Intl.NumberFormat();
export const ns = (n: number | null) =>
  n === null ? '—' : n < 1000 ? fmt.format(n) + ' ns' : n < 1e6 ? (n / 1000).toFixed(2) + ' µs' : (n / 1e6).toFixed(2) + ' ms';

export const el = <K extends keyof HTMLElementTagNameMap>(tag: K, text?: string, cls?: string) => {
  const node = document.createElement(tag);
  if (text !== undefined) node.textContent = text;
  if (cls) node.className = cls;
  return node;
};

export const commandLabel = (command: Command) => command.label || human(command.kind);
export const queueLabel = (command: Command) => command.queue_label || 'Queue #' + command.queue;

export function traceCode(detail: Details) {
  const c = detail.command;
  const lines = [
    '// ' + (c.gpu_duration_ns === null ? 'GPU duration unavailable' : 'GPU duration ' + ns(c.gpu_duration_ns)),
    '// ' + (c.gpu_gap_ns === null ? 'Queue gap unavailable' : 'Queue gap before command ' + ns(c.gpu_gap_ns)),
    'queue(' + JSON.stringify(queueLabel(c)) + ') {',
  ];
  for (const wait of detail.waits) {
    lines.push('  wait(fence #' + wait.fence + ', value ' + wait.value + '); // ' +
      (wait.signal === null ? 'signaling command unavailable' : 'after command #' + wait.signal));
  }
  if (detail.wait_count > detail.waits.length) lines.push('  // Additional waits omitted from preview');
  if (c.pipeline_id !== null) {
    lines.push('  pipeline(#' + c.pipeline_id +
      (detail.pipeline?.label ? ', ' + JSON.stringify(detail.pipeline.label) : '') + ');');
  }
  for (const { id, resource, access } of detail.resources) {
    lines.push('  ' + access + '(resource #' + id +
      (resource?.label ? ', ' + JSON.stringify(resource.label) : '') + ');');
  }
  if (detail.access_count > detail.resources.length) lines.push('  // Additional resources omitted from preview');
  if (c.logical_bytes !== null) lines.push('  // ' + fmt.format(c.logical_bytes) + ' logical bytes');
  lines.push('  ' + c.kind + '(' + JSON.stringify(commandLabel(c)) + ');', '}');
  return lines.join('\n');
}

function related(edges: Edge[], id: string, incoming: boolean) {
  const byId = new Map<string, { command: Command; kinds: Set<string> }>();
  for (const edge of edges) {
    if ((incoming ? edge.after : edge.before) !== id || edge.before === edge.after) continue;
    const item = byId.get(edge.neighbor.id) ?? { command: edge.neighbor, kinds: new Set<string>() };
    item.kinds.add(edge.kind);
    byId.set(edge.neighbor.id, item);
  }
  const rank = (kinds: Set<string>) => kinds.has('fence') ? 0 : kinds.has('resource_producer') ? 1 : 2;
  return [...byId.values()].sort((a, b) => rank(a.kinds) - rank(b.kinds));
}

export function dependencyGraph(box: HTMLElement, detail: Details | null, jump: (id: string) => void) {
  box.replaceChildren();
  if (!detail) {
    box.append(el('p', 'Select a command to see what it depends on.', 'graph-note'));
    return;
  }
  const c = detail.command;
  const graph = el('div', undefined, 'dependency-map');
  const svg = document.createElementNS('http://www.w3.org/2000/svg', 'svg');
  svg.setAttribute('aria-hidden', 'true');
  graph.append(svg);

  const node = (command: Command, kinds?: Set<string>) => {
    const card = kinds ? el('button', undefined, 'dep-node') : el('div', undefined, 'dep-node active');
    card.append(el('strong', commandLabel(command)),
      el('small', '#' + command.id + ' · ' + queueLabel(command)),
      el('small', kinds ? [...kinds].map(human).join(' + ') : ns(command.gpu_duration_ns)));
    card.title = commandLabel(command);
    if (card instanceof HTMLButtonElement) card.onclick = () => jump(command.id);
    return card;
  };

  const links: { card: HTMLElement; side: 'in' | 'out'; kind: string }[] = [];
  const column = (values: ReturnType<typeof related>, side: 'in' | 'out') => {
    const col = el('div', undefined, 'dep-column');
    col.append(el('h3', side === 'in' ? 'Depends on' : 'Used by'));
    for (const { command, kinds } of values.slice(0, 6)) {
      const card = node(command, kinds);
      const kind = kinds.has('fence') ? 'fence' : kinds.has('resource_producer') ? 'resource_producer' : 'queue_order';
      links.push({ card, side, kind });
      col.append(card);
    }
    if (!values.length) col.append(el('p', 'None recorded', 'muted small'));
    if (values.length > 6) col.append(el('p', '+' + (values.length - 6) + ' in inspector', 'muted small'));
    return col;
  };
  const center = el('div', undefined, 'dep-column');
  const focus = node(c);
  center.append(el('h3', 'Selected command'), focus);
  graph.append(column(related(detail.dependencies, c.id, true), 'in'), center,
    column(related(detail.dependencies, c.id, false), 'out'));
  box.append(graph);

  return () => {
    svg.replaceChildren();
    if (!graph.isConnected || graph.clientWidth === 0) return;
    const origin = graph.getBoundingClientRect();
    const middle = focus.getBoundingClientRect();
    for (const { card, side, kind } of links) {
      const r = card.getBoundingClientRect();
      const [a, b] = side === 'in' ? [r, middle] : [middle, r];
      const x1 = a.right - origin.x;
      const x2 = b.left - origin.x;
      const y1 = a.top + a.height / 2 - origin.y;
      const y2 = b.top + b.height / 2 - origin.y;
      const line = document.createElementNS(svg.namespaceURI, 'path');
      line.setAttribute('class', kind);
      const pivot = (x1 + x2) / 2;
      line.setAttribute('d', 'M' + x1 + ' ' + y1 + ' C' + pivot + ' ' + y1 + ' ' + pivot + ' ' + y2 +
        ' ' + x2 + ' ' + y2 + ' m-5 -3 l5 3 -5 3');
      svg.append(line);
    }
  };
}

export function timingTimeline(box: HTMLElement, commands: Command[], selected: string | null, jump: (id: string) => void) {
  box.replaceChildren();
  const grouped = new Map<string, { label: string; times: { command: Command; begin: bigint; end: bigint; hz: bigint }[] }>();
  for (const command of commands) {
    const { gpu_begin, gpu_end, gpu_frequency_hz } = command;
    if (gpu_begin === null || gpu_end === null || gpu_frequency_hz === null) continue;
    const key = command.queue + '/' + gpu_frequency_hz;
    const group = grouped.get(key) ?? { label: queueLabel(command), times: [] };
    group.times.push({ command, begin: BigInt(gpu_begin), end: BigInt(gpu_end), hz: BigInt(gpu_frequency_hz) });
    grouped.set(key, group);
  }
  if (!grouped.size) {
    box.append(el('p', 'No GPU timestamps on this command page.', 'graph-note'));
    return;
  }
  let extent = 1;
  const groups = [...grouped.values()].map(({ label, times }) => {
    const origin = times.reduce((min, t) => t.begin < min ? t.begin : min, times[0].begin);
    const timing = times.map(({ command, begin, end, hz }) => ({
      command,
      start: Number(begin - origin) / Number(hz) * 1e9,
      end: Number(end - origin) / Number(hz) * 1e9,
    }));
    for (const t of timing) extent = Math.max(extent, t.end);
    return { label, timing };
  });
  const scale = el('div', undefined, 'timing-scale');
  scale.append(el('span', '0'), el('span', ns(extent)));
  box.append(scale);
  for (const group of groups) {
    const row = el('div', undefined, 'timing-row');
    const track = el('div', undefined, 'timing-track');
    row.append(el('span', group.label, 'timing-label'), track);
    for (const { command, start, end } of group.timing) {
      const button = el('button', undefined, 'timing-bar ' + command.kind);
      button.dataset.command = command.id;
      button.title = commandLabel(command) + ' #' + command.id + ' · ' + ns(command.gpu_duration_ns);
      button.setAttribute('aria-label', button.title);
      button.classList.toggle('active', selected === command.id);
      button.style.left = (100 * start / extent) + '%';
      button.style.width = (100 * (end - start) / extent) + '%';
      button.onclick = () => jump(command.id);
      track.append(button);
    }
    box.append(row);
  }
}
