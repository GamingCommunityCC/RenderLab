
import { invoke } from '@tauri-apps/api/core';
import { open } from '@tauri-apps/plugin-dialog';
import './style.css';

type Frame = {id:string;label:string;commands:number;draws:number;dispatches:number;copies:number};
type Queue = {id:string;kind:string;label:string};
type Edge = {before:string;after:string;kind:string};
type Command = {id:string;queue:string;kind:string;label:string;gpu_duration_ns:number|null;gpu_begin:string|null;gpu_end:string|null;cpu_ns:number|null;logical_bytes:number|null};
type View = {metadata:{application:string;producer:string;graphics_api:string;adapter:string|null;omitted:string[]};
  frame:string|null;frames:Frame[];frame_count:number;queues:Queue[];event_count:number;resource_count:number;peak_bytes:number;
  diagnostics:{label:string;details:string}[]};
type Page = {items:Command[];edges:Edge[];count:number};
type Details = {command:Command;resources:{access:string;resource:{label:string;bytes:number|null}}[];
  guest_links:string[]|null;pipeline:{label:string;shader_hashes:string[]}|null;dependencies:Edge[];snapshots:{sha256:string}[]};
type StaticReport = {sha256:string;format:string;architecture:string;file_bytes:number;import_count:number;
  imports:{library:string;symbol:string;graphics_family:string;iat_rva:number|null}[];
  functions:number;decoded:number;references:number;callers:number;shader_candidates:number;notices:string[]};
type Comparison = {comparable_snapshots:number;same_guest_binary:boolean|null;
  first_observed_difference:{correspondence:string;left_command:string;right_command:string;resource:string}|null};
type Tab='frame'|'static'|'comparison';

let view:View|null=null, page:Page={items:[],edges:[],count:0};
let path:string|null=null, tab:Tab='frame', offset=0, selected:string|null=null, busy=false;
let filter='', query=0, selectionRequest=0, zoom=1;
const $=<T extends HTMLElement=HTMLElement>(id:string)=>document.getElementById(id) as T;
const el=<K extends keyof HTMLElementTagNameMap>(tag:K,text?:string,cls?:string)=>{
  const node=document.createElement(tag);if(text!==undefined)node.textContent=text;if(cls)node.className=cls;return node;
};
const human=(value:string)=>value.replaceAll('_',' ');
const fmt=new Intl.NumberFormat();
const ns=(n:number|null)=>n===null?'—':n<1000?fmt.format(n)+' ns':n<1e6?(n/1000).toFixed(2)+' µs':(n/1e6).toFixed(2)+' ms';
const bytes=(n:number|null)=>n===null?'—':n<1024?fmt.format(n)+' B':n<1048576?(n/1024).toFixed(1)+' KiB':(n/1048576).toFixed(1)+' MiB';

$('app').innerHTML=`
<header class="top">
  <div class="brand"><span class="mark">⌗</span> RenderLab</div>
  <div class="actions"><button id="open" class="primary">Open capture <kbd>Ctrl O</kbd></button><button id="binary">Analyze binary</button><button id="sample">Load sample</button></div>
  <div class="spacer"></div><span class="file" id="file">Local workspace</span><button id="theme" title="Toggle light theme" aria-label="Toggle theme">◐</button>
</header>
<nav class="tabs" aria-label="Workspaces">
  <button data-tab="frame" class="current">Frame explorer</button><button data-tab="static">Static analysis</button><button data-tab="comparison">Frame comparison</button>
  <div class="spacer"></div><button id="compare" disabled>Compare capture</button>
</nav>
<div class="busy" id="busy" role="status" hidden></div>
<main id="frame" class="workbench">
  <aside class="left"><div class="section-head">CAPTURE</div><div id="capture-card" class="panel-content"></div>
    <div class="section-head spaced">FRAMES</div><div id="frames"></div>
    <div class="section-head spaced">QUEUES</div><div id="queues" class="panel-content"></div>
  </aside>
  <div id="divider" class="divider" title="Resize capture sidebar"></div>
  <section class="center">
    <div class="graph-head"><div><h1 id="frame-title">Frame explorer</h1><p id="frame-subtitle">Command and resource dependencies</p></div>
      <div class="zoom"><button id="zoom-out" title="Zoom out">−</button><button id="zoom-reset" title="Reset zoom">100%</button><button id="zoom-in" title="Zoom in">+</button></div>
    </div>
    <div class="graph-area" id="graph-area"><canvas id="graph" aria-label="Command dependency graph"></canvas><div id="empty" class="empty"><h2>Open a capture</h2><p>Inspect queue work, resource dependencies, and GPU timing.</p><button id="empty-open" class="primary">Choose .rlc file</button></div></div>
    <div class="legend"><span><i class="swatch fence"></i> Fence dependency</span><span><i class="swatch resource"></i> Inferred resource producer</span><span><i class="swatch order"></i> Queue order</span></div>
    <div class="table-head"><b>Commands</b><label class="search"><span>⌕</span><input id="filter" placeholder="Search label, kind, or ID" aria-label="Search commands"><kbd>/</kbd></label><div class="spacer"></div><button id="prev" title="Previous page">‹</button><span id="range">0</span><button id="next" title="Next page">›</button></div>
    <div class="table-scroll"><table><thead><tr><th>ID</th><th>Operation</th><th>Queue</th><th>GPU duration</th></tr></thead><tbody id="rows"></tbody></table></div>
  </section>
  <aside class="right"><div class="section-head">COMMAND INSPECTOR</div><div class="panel-content" id="inspector"></div></aside>
</main>
<section id="static" class="document" hidden><h1>Static analysis</h1><p class="muted">Read-only executable evidence.</p><div id="static-content"></div></section>
<section id="comparison" class="document" hidden><h1>Frame comparison</h1><p class="muted">Find the first observed digest difference across matched passes.</p><div id="comparison-content"></div></section>
<section class="timeline" id="timeline-wrap"><div class="section-head timeline-title">GPU TIMELINE <span>Independent queue clocks</span></div><canvas id="timeline" aria-label="GPU timestamp timeline by queue"></canvas></section>
<footer><span id="status" role="status">Ready</span><div class="spacer"></div><span id="stats"></span></footer>
`;

function setTab(which:Tab){
  tab=which;
  for(const key of ['frame','static','comparison'])$(key).hidden=key!==which;
  $('timeline-wrap').hidden=which!=='frame';
  document.querySelectorAll<HTMLButtonElement>('[data-tab]').forEach(b=>b.classList.toggle('current',b.dataset.tab===which));
  if(which==='frame')requestAnimationFrame(draw);
}
function report(error:unknown){$('status').textContent=String(error);}
function operation(label:string,action:()=>Promise<void>){
  if(busy)return;busy=true;$('busy').hidden=false;$('busy').textContent=label;
  for(const id of ['open','binary','sample','compare'])$<HTMLButtonElement>(id).disabled=true;
  void action().catch(report).finally(()=>{busy=false;$('busy').hidden=true;
    for(const id of ['open','binary','sample'])$<HTMLButtonElement>(id).disabled=false;
    $<HTMLButtonElement>('compare').disabled=!view;
  });
}
async function choose(title:string,extensions:string[]){
  const result=await open({title,filters:[{name:title,extensions}],multiple:false,directory:false});
  return typeof result==='string'?result:null;
}
async function load(file:string,frame:string|null=null){
  const result=await invoke<View>('open_capture',{path:file,frame});
  path=file;
  await install(result,file.split(/[\\/]/).at(-1)??file);
}
async function install(result:View,title:string){
  view=result;filter='';$<HTMLInputElement>('filter').value=''; selected=null;++selectionRequest;
  $('file').textContent=title;$('status').textContent=result.metadata.omitted.length?'Trace opened with declared omissions':'Trace opened';
  setTab('frame');renderMeta();renderDetails(null);await populate(0);
}
function renderMeta(){
  const capture=$('capture-card');capture.replaceChildren();$('empty').hidden=!!view;
  $('frames').replaceChildren();$('queues').replaceChildren();
  if(!view){capture.append(el('p','No capture loaded','muted'));return;}
  const m=view.metadata;
  capture.append(el('strong',m.application),el('p',m.producer,'muted'),el('span',m.graphics_api,'pill'));
  if(m.adapter)capture.append(el('p',m.adapter,'muted'));
  for(const frame of view.frames){
    const button=el('button',undefined,'frame-item'+(frame.id===view.frame?' active':''));
    button.append(el('span',frame.label||('Frame '+frame.id)),el('small',fmt.format(frame.commands)));
    button.disabled=path===null||frame.id===view.frame;
    button.addEventListener('click',()=>{if(path){const file=path;operation('Reading frame…',()=>load(file,frame.id));}});
    $('frames').append(button);
  }
  if(view.frame_count>view.frames.length)$('frames').append(el('p','First '+view.frames.length+' frames','muted'));
  for(const q of view.queues){
    const row=el('div',undefined,'queue');row.append(el('i',undefined,'queue-dot '+q.kind),el('span',q.label),el('small',human(q.kind)));$('queues').append(row);
  }
  const f=view.frames.find(x=>x.id===view?.frame);
  $('frame-title').textContent=f?.label||'Capture overview';
  $('frame-subtitle').textContent=f?['Frame '+f.id,f.draws+' draws',f.dispatches+' dispatches',f.copies+' copies'].join('   /   '):'No frame records';
  $('stats').textContent=fmt.format(view.event_count)+' events  ·  '+fmt.format(view.resource_count)+' resources  ·  '+bytes(view.peak_bytes)+' peak tracked';
}
async function populate(at:number){
  if(!view)return;const seq=++query;
  try{
    const result=await invoke<Page>('commands',{offset:at,filter});if(seq!==query)return;
    page=result;offset=at;renderCommands();
    if(!page.items.some(item=>item.id===selected)){selected=null;++selectionRequest;renderDetails(null);if(page.items[0])await select(page.items[0].id);}
  }catch(error){report(error);}
}
function renderCommands(){
  const rows=$('rows');rows.replaceChildren();
  for(const item of page.items){
    const tr=el('tr',undefined,item.id===selected?'selected':'');tr.tabIndex=0;
    const label=el('td');label.append(el('span',human(item.kind),'type '+item.kind),el('span',item.label));
    tr.append(el('td',String(item.id),'mono'),label,el('td',view?.queues.find(q=>q.id===item.queue)?.label??String(item.queue),'muted'),el('td',ns(item.gpu_duration_ns),'mono'));
    tr.onclick=()=>void select(item.id);
    tr.onkeydown=e=>{if(e.key==='Enter'||e.key===' '){e.preventDefault();void select(item.id);}};rows.append(tr);
  }
  if(!page.items.length){const tr=el('tr'),td=el('td',view?'No commands match.':'No commands loaded.','muted');td.colSpan=4;tr.append(td);rows.append(tr);}
  $('range').textContent=page.count?(offset+1)+'–'+Math.min(offset+100,page.count)+' / '+fmt.format(page.count):'0';
  $<HTMLButtonElement>('prev').disabled=offset===0;$<HTMLButtonElement>('next').disabled=offset+100>=page.count;
  requestAnimationFrame(draw);
}
async function select(id:string){
  selected=id;renderCommands();const seq=++selectionRequest;
  try{const item=await invoke<Details>('inspect_command',{id});if(seq===selectionRequest)renderDetails(item);}
  catch(error){report(error);}
}
function facts(values:[string,string][]){
  const list=el('dl');for(const [key,value] of values)list.append(el('dt',key),el('dd',value));return list;
}
function renderDetails(d:Details|null){
  const box=$('inspector');box.replaceChildren();
  if(!d){box.append(el('p','Select a command to view bindings and dependencies.','muted'));return;}
  const c=d.command;
  box.append(el('span',human(c.kind),'pill'),el('h2',c.label||('Command '+c.id)),
    facts([['Command ID',String(c.id)],['GPU duration',ns(c.gpu_duration_ns)],['CPU trace time',ns(c.cpu_ns)],['Logical transfer',bytes(c.logical_bytes)]]));
  if(d.pipeline){box.append(el('h3','Pipeline'),el('p',d.pipeline.label));for(const hash of d.pipeline.shader_hashes)box.append(el('code',hash));}
  if(d.guest_links?.length){box.append(el('h3','Guest origins'));for(const link of d.guest_links)box.append(el('code',link));}
  box.append(el('h3','Resources'));
  for(const {access,resource} of d.resources){const row=el('div',undefined,'inspector-row');row.append(el('strong',resource.label),el('small',human(access)+' · '+bytes(resource.bytes)));box.append(row);}
  if(!d.resources.length)box.append(el('p','No resource metadata recorded.','muted'));
  if(d.dependencies.length){box.append(el('h3','Dependencies'));for(const edge of d.dependencies.slice(0,20))box.append(el('p',edge.before+' → '+edge.after+' · '+human(edge.kind),'mono small'));}
  for(const snapshot of d.snapshots)box.append(el('h3','Output digest'),el('code',snapshot.sha256));
  if(view?.diagnostics.length){box.append(el('h3','Diagnostics'));for(const item of view.diagnostics.slice(0,10))box.append(el('strong',item.label),el('p',item.details,'muted'));}
}
let nodes:{id:string;x:number;y:number;w:number;h:number}[]=[];
function canvas(id:string){
  const c=$<HTMLCanvasElement>(id),bounds=c.getBoundingClientRect(),ratio=Math.min(devicePixelRatio||1,2);
  c.width=Math.max(1,Math.round(bounds.width*ratio));c.height=Math.max(1,Math.round(bounds.height*ratio));
  const ctx=c.getContext('2d');if(!ctx)return null;ctx.scale(ratio,ratio);return {ctx,w:bounds.width,h:bounds.height};
}
function colour(name:string){return getComputedStyle(document.documentElement).getPropertyValue(name).trim();}
function draw(){
  if(tab!=='frame')return;
  const graph=canvas('graph');
  if(graph){
    const {ctx,w,h}=graph;nodes=[];ctx.fillStyle=colour('--grid');
    for(let x=14;x<w;x+=18)for(let y=14;y<h;y+=18)ctx.fillRect(x,y,1,1);
    const cmds=page.items.slice(0,24),step=180*zoom,nw=150*zoom,nh=60*zoom,cols=Math.max(1,Math.floor((w-52)/step));
    nodes=cmds.map((c,i)=>({id:c.id,x:26+(i%cols)*step,y:34+Math.floor(i/cols)*86*zoom,w:nw,h:nh})).filter(n=>n.y+n.h<h-16);
    const points=new Map(nodes.map(node=>[node.id,node]));
    for(const edge of page.edges){
      const a=points.get(edge.before),b=points.get(edge.after);if(!a||!b)continue;
      ctx.strokeStyle=colour(edge.kind==='fence'?'--accent':edge.kind==='resource_producer'?'--purple':'--line-bright');
      ctx.setLineDash(edge.kind==='resource_producer'?[4,4]:[]);ctx.lineWidth=edge.kind==='fence'?2:1;
      const x=a.x+a.w,y=a.y+a.h/2;ctx.beginPath();ctx.moveTo(x,y);ctx.bezierCurveTo(x+16,y,b.x-16,b.y+b.h/2,b.x,b.y+b.h/2);ctx.stroke();
    }
    ctx.setLineDash([]);
    for(const n of nodes){
      const c=cmds.find(x=>x.id===n.id)!;
      ctx.fillStyle=colour(n.id===selected?'--selected':'--panel-raised');ctx.strokeStyle=colour(n.id===selected?'--accent':'--line-bright');
      ctx.lineWidth=1;ctx.beginPath();ctx.roundRect(n.x+.5,n.y+.5,n.w,n.h,5);ctx.fill();ctx.stroke();
      ctx.fillStyle=colour('--accent');ctx.font=Math.round(10*zoom)+'px Consolas, monospace';ctx.fillText(human(c.kind).toUpperCase(),n.x+9,n.y+17*zoom,n.w-18);
      ctx.fillStyle=colour('--text');ctx.font=Math.round(12*zoom)+'px Segoe UI, sans-serif';ctx.fillText(c.label||('Command '+n.id),n.x+9,n.y+36*zoom,n.w-18);
      ctx.fillStyle=colour('--muted');ctx.font=Math.round(10*zoom)+'px Consolas, monospace';ctx.fillText('#'+n.id+'  '+ns(c.gpu_duration_ns),n.x+9,n.y+51*zoom,n.w-18);
    }
    if(nodes.length<page.items.length){ctx.fillStyle=colour('--muted');ctx.font='11px Segoe UI';ctx.fillText('Showing '+nodes.length+' on canvas. Browse the command table for the rest.',20,h-9,w-40);}
  }
  const timeline=canvas('timeline');if(!timeline)return;
  const {ctx,w,h}=timeline;ctx.font='11px Segoe UI';ctx.fillStyle=colour('--muted');
  if(!view){ctx.fillText('No timestamps loaded',18,24);return;}
  let timed=false;
  for(const [index,q] of view.queues.slice(0,4).entries()){
    const y=18+index*26,start=145;if(y>h-9)break;
    ctx.fillStyle=colour('--muted');ctx.fillText(q.label,18,y+4,118);
    ctx.strokeStyle=colour('--line');ctx.beginPath();ctx.moveTo(start,y);ctx.lineTo(w-20,y);ctx.stroke();
    const commands=page.items.filter(v=>v.queue===q.id&&v.gpu_begin!==null&&v.gpu_end!==null);
    if(!commands.length)continue;timed=true;
    const times=commands.map(c=>({id:c.id,begin:BigInt(c.gpu_begin!),end:BigInt(c.gpu_end!)}));
    const min=times.reduce((x,t)=>t.begin<x?t.begin:x,times[0].begin);
    const max=times.reduce((x,t)=>t.end>x?t.end:x,times[0].end);
    const scale=(w-start-20)/Math.max(1,Number(max-min));
    for(const c of times){ctx.fillStyle=colour(c.id===selected?'--accent':q.kind==='compute'?'--purple':'--blue');ctx.fillRect(start+Number(c.begin-min)*scale,y-5,Math.max(2,Number(c.end-c.begin)*scale),10);}

  }
  if(!timed){ctx.fillStyle=colour('--muted');ctx.fillText('No GPU timestamps recorded for this page',145,37);}
}
function renderStatic(r:StaticReport){
  const box=$('static-content');box.replaceChildren(facts([['Image',r.format+' '+r.architecture],['File size',bytes(r.file_bytes)],['SHA-256',r.sha256],
    ['Imports',fmt.format(r.import_count)],['Unwind ranges',fmt.format(r.functions)],['Decoded functions',fmt.format(r.decoded)],
    ['IAT references',fmt.format(r.references)],['Candidate callers',fmt.format(r.callers)],['DXBC candidates',fmt.format(r.shader_candidates)]]),el('h2','Graphics imports'));
  for(const e of r.imports){const row=el('div',undefined,'report-row');row.append(el('span',e.graphics_family,'pill'),el('code',e.library+'!'+e.symbol),el('span',e.iat_rva===null?'':'RVA 0x'+e.iat_rva.toString(16),'muted'));box.append(row);}
  for(const note of r.notices)box.append(el('p',note,'muted'));
}
function renderCompare(c:Comparison){
  const box=$('comparison-content'),d=c.first_observed_difference;
  box.replaceChildren(facts([['Same guest executable',c.same_guest_binary===null?'Unavailable':c.same_guest_binary?'Yes':'No'],['Matched snapshot keys',fmt.format(c.comparable_snapshots)]]));
  if(d)box.append(el('h2','First observed difference'),facts([['Resource',d.resource],['Correspondence',d.correspondence],['Left command',String(d.left_command)],['Right command',String(d.right_command)]]));
  else box.append(el('p',c.comparable_snapshots?'Matching digests for the compared snapshots.':'No comparable snapshots.','muted'));
}
const openAction=()=>operation('Reading capture…',async()=>{const file=await choose('RenderLab captures',['rlc']);if(file)await load(file);});
$('open').onclick=openAction;$('empty-open').onclick=openAction;
$('sample').onclick=()=>operation('Generating authored sample…',async()=>{const r=await invoke<View>('open_sample');path=null;await install(r,'Authored sample');});
$('binary').onclick=()=>operation('Scanning binary without execution…',async()=>{const f=await choose('Executable and library files',['exe','dll','elf','so']);if(f){renderStatic(await invoke<StaticReport>('static_scan',{path:f}));setTab('static');$('status').textContent='Static scan complete';}});
$('compare').onclick=()=>operation('Comparing captured output digests…',async()=>{const f=await choose('RenderLab captures',['rlc']);if(f){renderCompare(await invoke<Comparison>('compare_capture',{path:f}));setTab('comparison');$('status').textContent='Comparison complete';}});
document.querySelectorAll<HTMLButtonElement>('[data-tab]').forEach(b=>b.onclick=()=>setTab(b.dataset.tab as Tab));
$('theme').onclick=()=>{const next=document.documentElement.dataset.theme==='light'?'dark':'light';document.documentElement.dataset.theme=next;localStorage.setItem('renderlab.theme',next);draw();};
document.documentElement.dataset.theme=localStorage.getItem('renderlab.theme')==='light'?'light':'dark';
$('prev').onclick=()=>void populate(Math.max(0,offset-100));$('next').onclick=()=>void populate(offset+100);
let debounce=0;
$<HTMLInputElement>('filter').oninput=e=>{filter=(e.target as HTMLInputElement).value;clearTimeout(debounce);debounce=window.setTimeout(()=>void populate(0),100);};
function setZoom(next:number){zoom=Math.min(1.7,Math.max(.7,next));$('zoom-reset').textContent=Math.round(zoom*100)+'%';draw();}
$('zoom-out').onclick=()=>setZoom(zoom-.1);$('zoom-reset').onclick=()=>setZoom(1);$('zoom-in').onclick=()=>setZoom(zoom+.1);
$('graph').onclick=e=>{const b=$('graph').getBoundingClientRect(),x=e.clientX-b.x,y=e.clientY-b.y;const node=nodes.find(n=>x>=n.x&&x<=n.x+n.w&&y>=n.y&&y<=n.y+n.h);if(node)void select(node.id);};
$('divider').onpointerdown=e=>{const d=$('divider');d.setPointerCapture(e.pointerId);d.onpointermove=m=>$('frame').style.setProperty('--left',Math.min(320,Math.max(155,m.clientX))+'px');d.onpointerup=()=>{d.onpointermove=null;};};
document.addEventListener('keydown',e=>{if((e.ctrlKey||e.metaKey)&&e.key.toLowerCase()==='o'){e.preventDefault();openAction();}
  if(e.key==='/'&&!(e.target instanceof HTMLInputElement)&&tab==='frame'){e.preventDefault();$('filter').focus();}});
new ResizeObserver(()=>requestAnimationFrame(draw)).observe($('graph-area'));
$('static-content').append(el('p','Choose a PE or ELF file to inspect.','muted'));
$('comparison-content').append(el('p','Open a capture, then choose Compare capture.','muted'));
renderMeta();renderCommands();renderDetails(null);
