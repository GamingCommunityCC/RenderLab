import { human } from './frame-review';

export type GraphData = {
  nodes: [id: string, queue: string, kind: string, label: string][];
  edges: [from: number, to: number, kind: number][];
  queues: [id: string, label: string][];
};

const STEP = 190;
const LANE = 104;
const GUTTER = 110;
const HEADER = 28;
const WIDTH = 154;
const HEIGHT = 66;
const clamp = (n: number, min: number, max: number) => Math.min(max, Math.max(min, n));

export class FrameGraph {
  private data: GraphData = { nodes: [], edges: [], queues: [] };
  private laneNames: string[] = [];
  private lanes: number[] = [];
  private lookup = new Map<string, number>();
  private adjacency: number[][] = [];
  private moved = new Map<number, [number, number]>();
  private selected = -1;
  private x = 0;
  private y = 0;
  private scale = 1;
  private pending = 0;
  private gesture: { pointer: number; x: number; y: number; node: number; moved: boolean } | null = null;
  private width = 0;
  private height = 0;

  constructor(
    private canvas: HTMLCanvasElement,
    private scrub: HTMLInputElement,
    private activate: (id: string) => void,
    private zoomLabel: HTMLElement,
  ) {
    canvas.addEventListener('pointerdown', e => {
      if (e.button !== 0 && e.button !== 1) return;
      e.preventDefault();
      canvas.focus();
      canvas.setPointerCapture(e.pointerId);
      this.gesture = {
        pointer: e.pointerId, x: e.offsetX, y: e.offsetY,
        node: e.button === 0 ? this.hit(e.offsetX, e.offsetY) : -1,
        moved: false,
      };
    });
    canvas.addEventListener('pointermove', e => {
      const g = this.gesture;
      if (!g || g.pointer !== e.pointerId) {
        const node = this.data.nodes[this.hit(e.offsetX, e.offsetY)];
        canvas.style.cursor = node ? 'move' : 'grab';
        canvas.title = node ? '#' + node[0] + ' · ' + (node[3] || human(node[2])) : '';
        return;
      }
      const dx = e.offsetX - g.x;
      const dy = e.offsetY - g.y;
      if (!g.moved && Math.abs(dx) + Math.abs(dy) < 3) return;
      g.moved = true;
      g.x = e.offsetX;
      g.y = e.offsetY;
      canvas.style.cursor = 'grabbing';
      if (g.node >= 0) {
        const [x, y] = this.position(g.node);
        this.moved.set(g.node, [x + dx / this.scale, y + dy / this.scaleY]);
      } else {
        this.x -= dx / this.scale;
        this.y -= dy / this.scaleY;
      }
      this.invalidate();
    });
    canvas.addEventListener('pointerup', e => {
      const g = this.gesture;
      this.gesture = null;
      canvas.style.cursor = 'grab';
      if (g?.pointer !== e.pointerId || g.moved) return;
      if (g.node >= 0) this.activate(this.data.nodes[g.node][0]);
      else if (this.overview && e.offsetX >= GUTTER) {
        const index = clamp(Math.floor((this.x + (e.offsetX - GUTTER) / this.scale) / STEP), 0, this.data.nodes.length - 1);
        const node = this.data.nodes[index];
        if (node) {
          this.activate(node[0]);
          this.focus(node[0]);
        }
      }
    });
    canvas.addEventListener('lostpointercapture', () => { this.gesture = null; });
    canvas.addEventListener('wheel', e => {
      if (!this.data.nodes.length) return;
      e.preventDefault();
      this.zoom(Math.exp(-clamp(e.deltaY, -160, 160) / 420), e.offsetX, e.offsetY);
    }, { passive: false });
    canvas.addEventListener('keydown', e => {
      const arrows: Record<string, [number, number]> = { ArrowLeft: [-70, 0], ArrowRight: [70, 0], ArrowUp: [0, -70], ArrowDown: [0, 70] };
      const offset = arrows[e.key];
      if (offset) {
        this.x += offset[0] / this.scale;
        this.y += offset[1] / this.scaleY;
        this.invalidate();
      } else if (e.key === '+' || e.key === '=') this.zoom(1.25);
      else if (e.key === '-') this.zoom(0.8);
      else if (e.key === 'Home') this.fit();
      else return;
      e.preventDefault();
    });
    scrub.addEventListener('input', () => {
      const middle = Number(scrub.value) * STEP;
      this.x = middle - this.trackWidth / (2 * this.scale);
      this.invalidate();
    });
    new ResizeObserver(() => this.invalidate()).observe(canvas);
  }

  private get trackWidth() { return Math.max(100, this.width - GUTTER); }
  private get scaleY() { return Math.max(0.30, this.scale); }
  private get overview() { return this.scale < 0.28; }

  setData(data: GraphData) {
    this.data = data;
    this.laneNames = [];
    this.lookup.clear();
    this.moved.clear();
    this.selected = -1;
    const queueNames = new Map(data.queues);
    const queueIndices = new Map<string, number>();
    this.lanes = data.nodes.map(([id, queue], index) => {
      if (!queueIndices.has(queue)) {
        queueIndices.set(queue, this.laneNames.length);
        this.laneNames.push(queueNames.get(queue) || 'Queue #' + queue);
      }
      this.lookup.set(id, index);
      return queueIndices.get(queue)!;
    });
    this.adjacency = data.nodes.map(() => []);
    data.edges.forEach(([a, b], i) => {
      this.adjacency[a].push(i);
      if (a !== b) this.adjacency[b].push(i);
    });
    this.scrub.max = String(Math.max(0, data.nodes.length - 1));
    this.scrub.disabled = data.nodes.length < 2;
    this.measure();
    this.fit();
  }

  setSelected(id: string | null) {
    this.selected = id === null ? -1 : (this.lookup.get(id) ?? -1);
    this.invalidate();
  }

  fit() {
    this.measure();
    this.scale = Math.min(1, this.trackWidth / Math.max(STEP, STEP * this.data.nodes.length));
    this.x = -8 / this.scale;
    this.y = 0;
    this.invalidate();
  }

  focus(id: string | null) {
    const index = id === null ? undefined : this.lookup.get(id);
    if (index === undefined) return;
    this.scale = Math.max(0.85, this.scale);
    const [x, y] = this.position(index);
    this.x = x + WIDTH / 2 - this.trackWidth / (2 * this.scale);
    this.y = y + HEIGHT / 2 - Math.max(80, this.height - HEADER) / (2 * this.scaleY);
    this.invalidate();
  }

  resetLayout() {
    this.moved.clear();
    this.fit();
  }

  zoom(factor: number, x = GUTTER + this.trackWidth / 2, y = this.height / 2) {
    const worldX = this.x + (x - GUTTER) / this.scale;
    const worldY = this.y + (y - HEADER) / this.scaleY;
    const fitScale = this.trackWidth / Math.max(STEP, STEP * this.data.nodes.length);
    this.scale = clamp(this.scale * factor, Math.min(0.08, fitScale), 2.8);
    this.x = worldX - (x - GUTTER) / this.scale;
    this.y = worldY - (y - HEADER) / this.scaleY;
    this.invalidate();
  }

  invalidate() {
    if (!this.pending) this.pending = requestAnimationFrame(() => { this.pending = 0; this.draw(); });
  }

  private measure() {
    if (!this.canvas.clientWidth || !this.canvas.clientHeight) return;
    this.width = this.canvas.clientWidth;
    this.height = this.canvas.clientHeight;
  }

  private position(i: number): [number, number] {
    return this.moved.get(i) ?? [i * STEP + 11, this.lanes[i] * LANE + 14];
  }

  private hit(x: number, y: number) {
    if (this.overview || x < GUTTER || y < HEADER) return -1;
    const wx = this.x + (x - GUTTER) / this.scale;
    const wy = this.y + (y - HEADER) / this.scaleY;
    const contains = (i: number) => {
      if (i < 0 || i >= this.data.nodes.length) return false;
      const [left, top] = this.position(i);
      return wx >= left && wx <= left + WIDTH && wy >= top && wy <= top + HEIGHT;
    };
    for (const i of [...this.moved.keys()].reverse()) if (contains(i)) return i;
    const i = Math.floor(wx / STEP);
    return contains(i) ? i : -1;
  }

  private draw() {
    if (!this.canvas.clientWidth || !this.canvas.clientHeight) return;
    this.measure();
    const marginX = this.trackWidth * 0.65 / this.scale;
    const marginY = Math.max(50, this.height - HEADER) * 0.65 / this.scaleY;
    this.x = clamp(this.x, -marginX, Math.max(0, this.data.nodes.length * STEP - this.trackWidth / this.scale) + marginX);
    this.y = clamp(this.y, -marginY, Math.max(0, this.laneNames.length * LANE - (this.height - HEADER) / this.scaleY) + marginY);
    const { width, height, canvas, x, y, scale, scaleY } = this;
    const dpr = Math.min(devicePixelRatio || 1, 2);
    const pixelWidth = Math.round(width * dpr);
    const pixelHeight = Math.round(height * dpr);
    if (canvas.width !== pixelWidth) canvas.width = pixelWidth;
    if (canvas.height !== pixelHeight) canvas.height = pixelHeight;
    const ctx = canvas.getContext('2d')!;
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    const css = getComputedStyle(canvas);
    const color = (name: string) => css.getPropertyValue(name).trim();
    const edgeColors = [color('--line-bright'), color('--purple'), color('--accent')];
    const muted = color('--muted');
    ctx.fillStyle = color('--extreme');
    ctx.fillRect(0, 0, width, height);
    this.scrub.value = String(clamp(Math.round((x + this.trackWidth / (2 * scale)) / STEP), 0, Math.max(0, this.data.nodes.length - 1)));
    this.zoomLabel.textContent = this.overview ? 'Overview' : Math.round(scale * 100) + '%';
    if (!this.data.nodes.length) return;

    const sx = (world: number) => GUTTER + (world - x) * scale;
    const sy = (world: number) => HEADER + (world - y) * scaleY;
    const start = clamp(Math.floor(x / STEP), 0, this.data.nodes.length);
    const end = clamp(Math.ceil((x + this.trackWidth / scale) / STEP), 0, this.data.nodes.length);
    const firstLane = Math.max(0, Math.floor(y / LANE));
    const lastLane = Math.min(this.laneNames.length, Math.ceil((y + (height - HEADER) / scaleY) / LANE));
    ctx.save();
    ctx.beginPath();
    ctx.rect(0, HEADER, width, height - HEADER);
    ctx.clip();
    for (let lane = firstLane; lane < lastLane; lane++) {
      const top = sy(lane * LANE);
      if (lane % 2 === 0) {
        ctx.fillStyle = color('--panel');
        ctx.fillRect(0, top, width, LANE * scaleY);
      }
      ctx.fillStyle = color('--line');
      ctx.fillRect(0, top, width, 1);
      ctx.fillStyle = muted;
      ctx.font = '12px Segoe UI';
      ctx.fillText(this.laneNames[lane], 10, top + Math.min(25, LANE * scaleY / 2 + 4), GUTTER - 18);
    }
    ctx.beginPath();
    ctx.rect(GUTTER, HEADER, this.trackWidth, height - HEADER);
    ctx.clip();

    if (this.overview) {
      // Batch repeated columns into one painted strip per visible queue.
      ctx.fillStyle = color('--blue');
      const visibleColumns = new Map<number, Set<number>>();
      for (let i = start; i < end; i++) {
        const lane = this.lanes[i];
        if (lane < firstLane || lane >= lastLane) continue;
        const column = Math.floor(sx(i * STEP + 11));
        const values = visibleColumns.get(lane) ?? new Set<number>();
        values.add(column);
        visibleColumns.set(lane, values);
      }
      for (const [lane, values] of visibleColumns) {
        for (const col of values) ctx.fillRect(col, sy((lane + 0.5) * LANE) - 3, 2, 6);
      }
      if (this.selected >= 0) {
        ctx.fillStyle = color('--accent');
        ctx.fillRect(sx(this.selected * STEP + 11) - 2, sy((this.lanes[this.selected] + 0.5) * LANE) - 8, 4, 16);
      }
    } else {
      const visible: number[] = [];
      const add = (i: number) => {
        const [px, py] = this.position(i);
        if (sx(px + WIDTH) >= GUTTER && sx(px) <= width && sy(py + HEIGHT) >= HEADER && sy(py) <= height) visible.push(i);
      };
      for (let i = start; i < end; i++) if (!this.moved.has(i)) add(i);
      for (const i of this.moved.keys()) add(i);
      const edgeIds = new Set<number>();
      for (const node of visible) for (const edge of this.adjacency[node]) edgeIds.add(edge);
      for (let kind = 0; kind < edgeColors.length; kind++) {
        ctx.beginPath();
        ctx.strokeStyle = edgeColors[kind];
        ctx.lineWidth = kind === 2 ? 1.8 : 1;
        ctx.setLineDash(kind === 1 ? [5, 4] : []);
        for (const id of edgeIds) {
          const [a, b, type] = this.data.edges[id];
          if (type !== kind) continue;
          const [px, py] = this.position(a);
          const [qx, qy] = this.position(b);
          const ax = sx(px + WIDTH);
          const ay = sy(py + HEIGHT * 0.5 + (kind - 1) * 8);
          const bx = sx(qx);
          const by = sy(qy + HEIGHT * 0.5 + (kind - 1) * 8);
          const bend = clamp(Math.abs(bx - ax) * 0.22, 14, 100);
          ctx.moveTo(ax, ay);
          ctx.bezierCurveTo(ax + bend, ay, bx - bend, by, bx, by);
          ctx.moveTo(bx - 5, by - 3);
          ctx.lineTo(bx, by);
          ctx.lineTo(bx - 5, by + 3);
        }
        ctx.stroke();
      }
      ctx.setLineDash([]);
      for (const i of visible) {
        const [px, py] = this.position(i);
        const left = sx(px), top = sy(py), w = WIDTH * scale, h = HEIGHT * scaleY;
        const [id, , kind, label] = this.data.nodes[i];
        ctx.fillStyle = color(i === this.selected ? '--selected' : '--panel-raised');
        ctx.strokeStyle = color(i === this.selected ? '--accent' : '--line-bright');
        ctx.lineWidth = i === this.selected ? 2 : 1;
        ctx.beginPath();
        ctx.roundRect(left, top, w, h, 5);
        ctx.fill();
        ctx.stroke();
        ctx.fillStyle = color('--accent');
        ctx.font = Math.max(9, Math.min(18, 12 * scale)) + 'px Consolas';
        ctx.fillText('#' + id + ' · ' + human(kind), left + 6, top + h * 0.33, Math.max(1, w - 12));
        if (scale >= 0.48) {
          ctx.fillStyle = color('--text');
          ctx.font = Math.max(10, Math.min(20, 13 * scale)) + 'px Segoe UI';
          ctx.fillText(label || human(kind), left + 6, top + h * 0.73, Math.max(1, w - 12));
        }
      }
    }
    ctx.restore();
    ctx.fillStyle = color('--panel-raised');
    ctx.fillRect(0, 0, width, HEADER);
    ctx.fillStyle = color('--line-bright');
    ctx.fillRect(GUTTER - 1, 0, 1, height);
    ctx.fillRect(0, HEADER - 1, width, 1);
    ctx.font = '11px Consolas';
    ctx.fillStyle = muted;
    ctx.fillText('QUEUE', 10, 18);
    ctx.fillText(end > start ?
      'Capture order · ' + (start + 1).toLocaleString() + '–' + end.toLocaleString() + ' / ' + this.data.nodes.length.toLocaleString() :
      'Capture order · Pan or fit to see commands', GUTTER + 10, 18, this.trackWidth - 15);
  }
}
