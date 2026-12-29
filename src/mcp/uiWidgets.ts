// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import * as crypto from 'node:crypto';
import { scrubSecretStrings } from '../security/redactor.js';
import type { CertificatesHealthSummary } from '../services/certLifecycle.js';
import type { CisAuditReport } from '../services/cis/evaluator.js';
import type { CisDirectiveFinding } from '../services/cis/types.js';
import type { L2TopologyEdge, RouterL2Topology } from '../services/topology.js';

export const WIDGET_CSP_POLICY =
  "default-src 'none'; style-src 'unsafe-inline'; img-src data:; base-uri 'none'; form-action 'none'";

const INITIAL_FINDINGS_PAGE_SIZE = 50;
const SVG_BOX_WIDTH = 232;
const SVG_BOX_HEIGHT = 76;
const SVG_COL_STEP = 274;
const SVG_ROW_STEP = 152;
const SVG_PADDING = 24;
const SVG_TOP_PADDING = 72;
const SVG_BOTTOM_PADDING = 52;
const SVG_SPAN_ARC_OFFSET = 108;
const SVG_VIEWBOX_WIDTH = 834;

const HTML_ESCAPE_MAP: Readonly<Record<string, string>> = Object.freeze({
  '&': '&amp;',
  '<': '&lt;',
  '>': '&gt;',
  '"': '&quot;',
  "'": '&#39;',
});

export interface WidgetRenderOptions {
  readonly generatedAt?: string;
}

export interface L2TopologyWidgetInput {
  readonly scope: string;
  readonly router_count: number;
  readonly nodes: readonly RouterL2Topology[];
  readonly unreachable_routers?: readonly { readonly router_id: string; readonly error: string }[];
}

export interface CisScorecardRouterEntry {
  readonly router_id: string;
  readonly name: string;
  readonly status: 'online' | 'offline';
  readonly error?: string;
  readonly report?: CisAuditReport;
  readonly certificates?: CertificatesHealthSummary;
}

interface SvgPlacedNode {
  readonly key: string;
  readonly title: string;
  readonly subtitle: string;
  readonly fullTitle: string;
  readonly isExternal: boolean;
  readonly x: number;
  readonly y: number;
  readonly cx: number;
  readonly cy: number;
}

interface ActionableFindingItem {
  readonly routerId: string;
  readonly finding: CisDirectiveFinding;
}

function stringifyWidgetValue(raw: unknown): string {
  if (typeof raw === 'string') {
    return raw;
  }
  if (typeof raw === 'number' || typeof raw === 'boolean') {
    return String(raw);
  }
  return '';
}

export function escapeHtml(raw: unknown): string {
  const text = stringifyWidgetValue(raw);
  return text.replace(/[&<>"']/g, (ch) => HTML_ESCAPE_MAP[ch] ?? ch);
}

export function escapeSafeWidgetText(raw: unknown): string {
  return escapeHtml(scrubSecretStrings(stringifyWidgetValue(raw)));
}

function truncateSvgLabel(raw: string, maxChars: number): string {
  const safe = scrubSecretStrings(raw);
  return safe.length <= maxChars ? safe : `${safe.slice(0, maxChars - 1)}…`;
}

export function buildWidgetCspMetaContent(inlineScript: string): string {
  const digest = crypto.createHash('sha256').update(inlineScript, 'utf8').digest('base64');
  return `${WIDGET_CSP_POLICY}; script-src 'sha256-${digest}'`;
}

const SHARED_WIDGET_STYLES = [
  '*,*::before,*::after{box-sizing:border-box}',
  ':root{--bg:#0f172a;--surface:#1e293b;--border:#334155;--text:#f1f5f9;--muted:#cbd5e1;--btn-bg:#1e293b;--btn-text:#f8fafc;--btn-border:#64748b;--btn-active-bg:#0369a1;--btn-active-text:#ffffff;--ok-bg:#14532d;--ok-fg:#bbf7d0;--warn-bg:#713f12;--warn-fg:#fef08a;--crit-bg:#7f1d1d;--crit-fg:#fecaca;--poe-bg:#1e3a8a;--poe-fg:#bfdbfe;--neutral-bg:#334155;--neutral-fg:#f1f5f9;--svg-bg:#020617;--svg-node-fill:#1e293b;--svg-ext-fill:#0f172a;--svg-text:#f8fafc;--svg-sub:#cbd5e1;--svg-edge-label:#e2e8f0;--svg-fleet-stroke:#38bdf8;--svg-ext-stroke:#94a3b8}',
  '@media (prefers-color-scheme:light){:root{--bg:#f8fafc;--surface:#ffffff;--border:#cbd5e1;--text:#0f172a;--muted:#334155;--btn-bg:#f1f5f9;--btn-text:#0f172a;--btn-border:#64748b;--btn-active-bg:#0369a1;--btn-active-text:#ffffff;--ok-bg:#dcfce7;--ok-fg:#14532d;--warn-bg:#fef9c3;--warn-fg:#713f12;--crit-bg:#fee2e2;--crit-fg:#7f1d1d;--poe-bg:#dbeafe;--poe-fg:#1e3a8a;--neutral-bg:#e2e8f0;--neutral-fg:#0f172a;--svg-bg:#f8fafc;--svg-node-fill:#ffffff;--svg-ext-fill:#f1f5f9;--svg-text:#0f172a;--svg-sub:#334155;--svg-edge-label:#0f172a;--svg-fleet-stroke:#0284c7;--svg-ext-stroke:#64748b}}',
  'body{font-family:system-ui,-apple-system,sans-serif;margin:12px;background:var(--bg);color:var(--text);line-height:1.45}',
  '.topbar{display:flex;flex-wrap:wrap;justify-content:space-between;align-items:flex-start;gap:10px;margin-bottom:12px}',
  'h1{font-size:18px;margin:0 0 4px;color:var(--text);overflow-wrap:anywhere}',
  'h2{font-size:14px;margin:0 0 8px;color:var(--text)}',
  '.meta{font-size:12px;color:var(--muted);overflow-wrap:anywhere;font-variant-numeric:tabular-nums}',
  '.toolbar{display:flex;flex-wrap:wrap;align-items:center;gap:8px;margin-bottom:12px}',
  '.btn{display:inline-flex;align-items:center;gap:4px;min-height:32px;padding:6px 12px;border-radius:6px;border:1px solid var(--btn-border);background:var(--btn-bg);color:var(--btn-text);font-size:12px;font-weight:600;cursor:pointer}',
  '.btn.is-active{background:var(--btn-active-bg);color:var(--btn-active-text);border-color:var(--btn-active-bg)}',
  '.btn:focus-visible,select:focus-visible,summary:focus-visible,.table-wrap:focus-visible{outline:2px solid #38bdf8;outline-offset:2px}',
  '.filter-label{font-size:12px;color:var(--muted);font-weight:600}',
  'select{min-height:32px;padding:4px 8px;border-radius:6px;border:1px solid var(--btn-border);background:var(--btn-bg);color:var(--btn-text);font-size:12px;max-width:100%}',
  '.refresh-status{font-size:12px;color:var(--muted);min-height:18px;overflow-wrap:anywhere}',
  '.card{background:var(--surface);border:1px solid var(--border);border-radius:8px;padding:12px;margin-bottom:14px;overflow-wrap:anywhere}',
  '.notice{display:flex;flex-wrap:wrap;align-items:center;justify-content:space-between;gap:8px;padding:8px 10px;margin-bottom:10px;border-radius:6px;border:1px solid var(--border);background:var(--bg);font-size:12px;color:var(--text)}',
  '.table-wrap{overflow-x:auto;max-width:100%}',
  'table{width:100%;border-collapse:collapse;font-size:13px;font-variant-numeric:tabular-nums}',
  'th,td{text-align:left;padding:6px 8px;border-bottom:1px solid var(--border);vertical-align:top}',
  'th{color:var(--muted);font-weight:600;white-space:nowrap}',
  'td{color:var(--text);word-break:break-word}',
  '.badge{display:inline-block;padding:2px 8px;border-radius:999px;font-size:11px;font-weight:700;white-space:nowrap}',
  '.ok{background:var(--ok-bg);color:var(--ok-fg)}',
  '.warn{background:var(--warn-bg);color:var(--warn-fg)}',
  '.crit{background:var(--crit-bg);color:var(--crit-fg)}',
  '.poe{background:var(--poe-bg);color:var(--poe-fg)}',
  '.neutral{background:var(--neutral-bg);color:var(--neutral-fg)}',
  'details{border:1px solid var(--border);border-radius:6px;padding:8px 10px;margin-bottom:8px;background:var(--bg)}',
  'summary{cursor:pointer;font-size:13px;font-weight:600;color:var(--text);overflow-wrap:anywhere}',
  '.detail-grid{margin-top:8px;font-size:12px;color:var(--muted)}',
  'svg{display:block;width:100%;max-width:100%;height:auto;background:var(--svg-bg);border-radius:6px;border:1px solid var(--border)}',
  '.edge-dimmed{opacity:0.18}',
  '[hidden]{display:none !important}',
].join('');

const WIDGET_CLIENT_SCRIPT = [
  '(function(){',
  'var d=document;',
  'var st={topo:"all",router:"all",cis:"all",expanded:false};',
  'function applyTopo(){',
  'var vis=0;',
  'var rows=d.querySelectorAll("tbody[data-edges-body] tr[data-poe]");',
  'rows.forEach(function(r){',
  'var okP=st.topo==="all"||r.dataset.poe==="true";',
  'var okR=st.router==="all"||r.dataset.router===st.router;',
  'var show=okP&&okR;',
  'r.hidden=!show;',
  'if(show){vis+=1;}',
  '});',
  'var empty=d.querySelector("tbody[data-edges-body] tr[data-empty-filter-row]");',
  'if(empty){empty.hidden=rows.length===0||vis>0;}',
  'd.querySelectorAll("svg [data-edge-poe]").forEach(function(e){',
  'var okP=st.topo==="all"||e.dataset.edgePoe==="true";',
  'var okR=st.router==="all"||e.dataset.edgeRouter===st.router;',
  'e.classList.toggle("edge-dimmed",!(okP&&okR));',
  '});',
  '}',
  'function applyCis(){',
  'var vis=0;',
  'var rows=d.querySelectorAll("tbody[data-findings-body] tr[data-severity]");',
  'rows.forEach(function(r){',
  'var okS=st.cis==="all"||r.dataset.severity===st.cis;',
  'var okPg=st.expanded||r.dataset.extraFinding!=="true"||st.cis!=="all";',
  'var show=okS&&okPg;',
  'r.hidden=!show;',
  'if(show){vis+=1;}',
  '});',
  'var empty=d.querySelector("tbody[data-findings-body] tr[data-empty-filter-row]");',
  'if(empty){empty.hidden=rows.length===0||vis>0;}',
  'var pt=d.querySelector("[data-pagination-text]");',
  'var tg=d.querySelector("button[data-toggle-all-findings]");',
  'if(pt&&tg){',
  'var tot=tg.dataset.total||String(rows.length);',
  'if(st.cis!=="all"){',
  'tg.hidden=true;',
  'pt.textContent="Showing "+vis+" filtered "+st.cis.toUpperCase()+" findings ("+tot+" total).";',
  '}else{',
  'tg.hidden=false;',
  'pt.textContent=st.expanded?"Showing all "+tot+" actionable findings.":"Showing first "+vis+" of "+tot+" actionable findings.";',
  '}',
  '}',
  '}',
  'd.querySelectorAll("button[data-filter-group]").forEach(function(btn){',
  'btn.addEventListener("click",function(){',
  'var g=btn.dataset.filterGroup;',
  'var v=btn.dataset.filter||"all";',
  'd.querySelectorAll("button[data-filter-group=\\""+g+"\\"]").forEach(function(b){',
  'var act=b===btn;',
  'b.classList.toggle("is-active",act);',
  'b.setAttribute("aria-pressed",act?"true":"false");',
  '});',
  'if(g==="topology"){st.topo=v;applyTopo();}',
  'if(g==="cis"){st.cis=v;applyCis();}',
  '});',
  '});',
  'var sel=d.querySelector("select[data-router-filter]");',
  'if(sel){sel.addEventListener("change",function(){st.router=sel.value||"all";applyTopo();});}',
  'var tog=d.querySelector("button[data-toggle-all-findings]");',
  'if(tog){tog.addEventListener("click",function(){',
  'st.expanded=!st.expanded;',
  'tog.setAttribute("aria-expanded",st.expanded?"true":"false");',
  'tog.textContent=st.expanded?"Show first 50 findings":"Show all "+tog.dataset.total+" findings";',
  'applyCis();',
  '});}',
  'd.querySelectorAll("button[data-refresh-uri]").forEach(function(btn){',
  'btn.addEventListener("click",function(){',
  'var uri=btn.dataset.refreshUri||"";',
  'var tgt="*";',
  'try{if(d.referrer){var u=new URL(d.referrer);if(u.protocol==="https:"||u.protocol==="http:"){tgt=u.origin;}}}catch(e){}',
  'if(window.parent&&typeof window.parent.postMessage==="function"){',
  'window.parent.postMessage({type:"mcp-ui-refresh",uri:uri},tgt);',
  '}',
  'var s=d.querySelector("[data-refresh-status]");',
  'if(s){s.textContent="Refresh requested at "+new Date().toISOString();}',
  '});',
  '});',
  '})();',
].join('');

function wrapSafeHtmlDocument(title: string, bodyHtml: string): string {
  const cspMeta = buildWidgetCspMetaContent(WIDGET_CLIENT_SCRIPT);
  return [
    '<!DOCTYPE html>',
    '<html lang="en">',
    '<head>',
    '<meta charset="utf-8">',
    '<meta name="viewport" content="width=device-width, initial-scale=1">',
    `<meta http-equiv="Content-Security-Policy" content="${cspMeta}">`,
    `<title>${escapeSafeWidgetText(title)}</title>`,
    `<style>${SHARED_WIDGET_STYLES}</style>`,
    '</head>',
    '<body>',
    bodyHtml,
    `<script>${WIDGET_CLIENT_SCRIPT}</script>`,
    '</body>',
    '</html>',
  ].join('\n');
}

function resolveGeneratedAt(options?: WidgetRenderOptions): string {
  return options?.generatedAt ?? new Date().toISOString();
}

function renderRefreshHeader(title: string, metaText: string, uri: string): string {
  const safeUri = escapeSafeWidgetText(uri);
  return [
    '<header class="topbar">',
    `<div><h1>${escapeSafeWidgetText(title)}</h1><div class="meta">${escapeSafeWidgetText(metaText)}</div></div>`,
    `<div><button type="button" class="btn" data-refresh-uri="${safeUri}" aria-label="Refresh ${safeUri}"><span aria-hidden="true">🔄</span> Refresh</button>`,
    '<div class="refresh-status" role="status" aria-live="polite" data-refresh-status></div></div>',
    '</header>',
  ].join('\n');
}

function placeNodeAtGridIndex(
  seed: {
    readonly key: string;
    readonly title: string;
    readonly subtitle: string;
    readonly fullTitle: string;
    readonly isExternal: boolean;
  },
  idx: number
): SvgPlacedNode {
  const x = SVG_PADDING + (idx % 3) * SVG_COL_STEP;
  const y = SVG_TOP_PADDING + Math.floor(idx / 3) * SVG_ROW_STEP;
  return {
    ...seed,
    x,
    y,
    cx: x + SVG_BOX_WIDTH / 2,
    cy: y + SVG_BOX_HEIGHT / 2,
  };
}

function countIdentityOccurrences(nodes: readonly RouterL2Topology[]): Map<string, number> {
  const counts = new Map<string, number>();
  for (const node of nodes) {
    if (node.identity) {
      const key = node.identity.toLowerCase();
      counts.set(key, (counts.get(key) ?? 0) + 1);
    }
  }
  return counts;
}

function isUniqueUnmappedIdentity(
  idKey: string,
  idCounts: ReadonlyMap<string, number>,
  map: ReadonlyMap<string, string>
): boolean {
  return idKey.length > 0 && idCounts.get(idKey) === 1 && !map.has(idKey);
}

function buildFleetLookup(nodes: readonly RouterL2Topology[]): Map<string, string> {
  const map = new Map<string, string>();
  const idCounts = countIdentityOccurrences(nodes);
  for (const node of nodes) {
    map.set(node.router_id.toLowerCase(), node.router_id);
  }
  for (const node of nodes) {
    const idKey = node.identity.toLowerCase();
    if (isUniqueUnmappedIdentity(idKey, idCounts, map)) {
      map.set(idKey, node.router_id);
    }
  }
  return map;
}

function resolveExternalNeighborKey(edge: L2TopologyEdge): string {
  const raw = edge.neighbor_identity || edge.neighbor_address || edge.neighbor_mac || 'neighbor';
  return `ext:${raw.toLowerCase()}`;
}

function resolveEdgeTargetKey(
  edge: L2TopologyEdge,
  fleetLookup: ReadonlyMap<string, string>
): string {
  const byIdentity = edge.neighbor_identity
    ? fleetLookup.get(edge.neighbor_identity.toLowerCase())
    : undefined;
  return byIdentity ?? resolveExternalNeighborKey(edge);
}

function pickFirstNonEmpty(values: readonly string[], fallback: string): string {
  return values.find((v) => v.length > 0) ?? fallback;
}

function buildExternalSeed(
  key: string,
  edge: L2TopologyEdge
): {
  readonly key: string;
  readonly title: string;
  readonly subtitle: string;
  readonly fullTitle: string;
  readonly isExternal: boolean;
} {
  const title = pickFirstNonEmpty([edge.neighbor_identity, edge.neighbor_address], 'neighbor');
  const subtitle = pickFirstNonEmpty(
    [edge.neighbor_board, edge.neighbor_address, edge.neighbor_mac],
    'L2 peer'
  );
  return {
    key,
    title,
    subtitle,
    fullTitle: `${title} (${subtitle})`,
    isExternal: true,
  };
}

function appendExternalNodesForRouter(
  node: RouterL2Topology,
  ctx: {
    readonly fleetLookup: ReadonlyMap<string, string>;
    readonly seenKeys: Set<string>;
    readonly seeds: {
      readonly key: string;
      readonly title: string;
      readonly subtitle: string;
      readonly fullTitle: string;
      readonly isExternal: boolean;
    }[];
  }
): void {
  for (const edge of node.edges) {
    const targetKey = resolveEdgeTargetKey(edge, ctx.fleetLookup);
    if (!ctx.seenKeys.has(targetKey)) {
      ctx.seenKeys.add(targetKey);
      ctx.seeds.push(buildExternalSeed(targetKey, edge));
    }
  }
}

function collectPlacedSvgNodes(nodes: readonly RouterL2Topology[]): {
  readonly placed: readonly SvgPlacedNode[];
  readonly byKey: ReadonlyMap<string, SvgPlacedNode>;
  readonly fleetLookup: ReadonlyMap<string, string>;
} {
  const fleetLookup = buildFleetLookup(nodes);
  const seeds = nodes.map((n) => ({
    key: n.router_id,
    title: n.identity || n.router_id,
    subtitle: `${n.router_id} | e=${n.edges.length} | poe=${n.poe_supported ? 'yes' : 'no'}`,
    fullTitle: `${n.identity || n.router_id} (${n.router_id}) | edges=${n.edges.length} | poe=${n.poe_supported ? 'yes' : 'no'}`,
    isExternal: false,
  }));
  const seenKeys = new Set(seeds.map((s) => s.key));
  for (const node of nodes) {
    appendExternalNodesForRouter(node, { fleetLookup, seenKeys, seeds });
  }
  const placed = seeds.map(placeNodeAtGridIndex);
  const byKey = new Map(placed.map((p) => [p.key, p]));
  return { placed, byKey, fleetLookup };
}

function formatEdgePoeSuffix(edge: L2TopologyEdge): string {
  if (!edge.poe_powered) {
    return ' [L2]';
  }
  if (edge.poe_power_w !== null) {
    return ` [PoE ${edge.poe_power_w}W]`;
  }
  return ' [PoE]';
}

function formatEdgeTitleText(edge: L2TopologyEdge): string {
  const peer = pickFirstNonEmpty([edge.neighbor_identity, edge.neighbor_address], 'unknown');
  return `${edge.source_router_id} (${edge.local_interface}) -> ${peer}${formatEdgePoeSuffix(edge)}`;
}

interface EdgeGeometryResult {
  readonly element: string;
  readonly labelX: number;
  readonly labelY: number;
}

interface CurvedControlPoint {
  readonly cx: number;
  readonly cy: number;
  readonly labelOffsetY?: number;
}

function buildCurvedEdgeGeometry(
  src: SvgPlacedNode,
  dst: SvgPlacedNode,
  ctrl: CurvedControlPoint,
  style: { readonly stroke: string; readonly width: string; readonly title: string }
): EdgeGeometryResult {
  const labelX = Math.round(0.25 * src.cx + 0.5 * ctrl.cx + 0.25 * dst.cx);
  const midY = Math.round(0.25 * src.cy + 0.5 * ctrl.cy + 0.25 * dst.cy);
  const labelY = midY + (ctrl.labelOffsetY ?? -5);
  const element = `<path d="M ${src.cx} ${src.cy} Q ${ctrl.cx} ${ctrl.cy} ${dst.cx} ${dst.cy}" fill="none" stroke="${style.stroke}" stroke-width="${style.width}"><title>${style.title}</title></path>`;
  return { element, labelX, labelY };
}

function computeBidirectionalControlPoint(
  src: SvgPlacedNode,
  dst: SvgPlacedNode
): { readonly cx: number; readonly cy: number } {
  const dx = dst.cx - src.cx;
  const dy = dst.cy - src.cy;
  const len = Math.hypot(dx, dy) || 1;
  const offset = 28;
  return {
    cx: Math.round((src.cx + dst.cx) / 2 - (dy / len) * offset),
    cy: Math.round((src.cy + dst.cy) / 2 + (dx / len) * offset),
  };
}

function isSameRowSpanEdge(src: SvgPlacedNode, dst: SvgPlacedNode): boolean {
  return src.y === dst.y && Math.abs(src.x - dst.x) > SVG_COL_STEP;
}

function buildSameRowSpanGeometry(
  src: SvgPlacedNode,
  dst: SvgPlacedNode,
  style: { readonly stroke: string; readonly width: string; readonly title: string },
  isBidirectional: boolean
): EdgeGeometryResult {
  const mx = Math.round((src.cx + dst.cx) / 2);
  const isLower = isBidirectional && src.cx > dst.cx;
  const arcY = isLower ? src.cy + SVG_SPAN_ARC_OFFSET : src.cy - SVG_SPAN_ARC_OFFSET;
  const labelOffsetY = isLower ? 14 : -6;
  return buildCurvedEdgeGeometry(src, dst, { cx: mx, cy: arcY, labelOffsetY }, style);
}

function buildEdgeGeometryElement(
  src: SvgPlacedNode,
  dst: SvgPlacedNode,
  style: { readonly stroke: string; readonly width: string; readonly title: string },
  isBidirectional: boolean
): EdgeGeometryResult {
  if (isSameRowSpanEdge(src, dst)) {
    return buildSameRowSpanGeometry(src, dst, style, isBidirectional);
  }
  if (isBidirectional) {
    return buildCurvedEdgeGeometry(src, dst, computeBidirectionalControlPoint(src, dst), style);
  }
  return {
    element: `<line x1="${src.cx}" y1="${src.cy}" x2="${dst.cx}" y2="${dst.cy}" stroke="${style.stroke}" stroke-width="${style.width}"><title>${style.title}</title></line>`,
    labelX: Math.round((src.cx + dst.cx) / 2),
    labelY: Math.round((src.cy + dst.cy) / 2) - 4,
  };
}

function formatEdgeShortTag(edge: L2TopologyEdge): string {
  const suffix = edge.poe_powered && edge.poe_power_w !== null ? ` ${edge.poe_power_w}W` : '';
  return escapeSafeWidgetText(truncateSvgLabel(`${edge.local_interface}${suffix}`, 18));
}

function buildSvgEdgeStyle(edge: L2TopologyEdge): {
  readonly stroke: string;
  readonly width: string;
  readonly title: string;
} {
  return {
    stroke: edge.poe_powered ? 'var(--svg-fleet-stroke)' : '#64748b',
    width: edge.poe_powered ? '2.5' : '1.75',
    title: escapeSafeWidgetText(formatEdgeTitleText(edge)),
  };
}

function collectDirectedEdgeKeys(
  edges: readonly L2TopologyEdge[],
  fleetLookup: ReadonlyMap<string, string>
): Set<string> {
  const keys = new Set<string>();
  for (const edge of edges) {
    keys.add(`${edge.source_router_id}->${resolveEdgeTargetKey(edge, fleetLookup)}`);
  }
  return keys;
}

function buildSvgEdgeMarkup(
  edge: L2TopologyEdge,
  graph: {
    readonly byKey: ReadonlyMap<string, SvgPlacedNode>;
    readonly fleetLookup: ReadonlyMap<string, string>;
    readonly directedKeys: ReadonlySet<string>;
  }
): string {
  const targetKey = resolveEdgeTargetKey(edge, graph.fleetLookup);
  const src = graph.byKey.get(edge.source_router_id);
  const dst = graph.byKey.get(targetKey);
  if (!src || !dst || src.key === dst.key) {
    return '';
  }
  const isBidirectional = graph.directedKeys.has(`${dst.key}->${src.key}`);
  const geom = buildEdgeGeometryElement(src, dst, buildSvgEdgeStyle(edge), isBidirectional);
  return [
    `<g data-edge-poe="${String(edge.poe_powered)}" data-edge-router="${escapeSafeWidgetText(edge.source_router_id)}">`,
    geom.element,
    `<text x="${geom.labelX}" y="${geom.labelY}" text-anchor="middle" fill="var(--svg-edge-label)" font-size="10">${formatEdgeShortTag(edge)}</text>`,
    '</g>',
  ].join('');
}

function buildSvgNodeBox(node: SvgPlacedNode): string {
  const stroke = node.isExternal ? 'var(--svg-ext-stroke)' : 'var(--svg-fleet-stroke)';
  const fill = node.isExternal ? 'var(--svg-ext-fill)' : 'var(--svg-node-fill)';
  const label = escapeSafeWidgetText(truncateSvgLabel(node.title, 22));
  const sub = escapeSafeWidgetText(truncateSvgLabel(node.subtitle, 26));
  const full = escapeSafeWidgetText(node.fullTitle);
  return [
    `<g data-node-box="${escapeSafeWidgetText(node.key)}" transform="translate(${node.x},${node.y})">`,
    `<title>${full}</title>`,
    `<rect width="${SVG_BOX_WIDTH}" height="${SVG_BOX_HEIGHT}" rx="8" fill="${fill}" stroke="${stroke}" stroke-width="1.5"/>`,
    `<text x="12" y="29" fill="var(--svg-text)" font-size="12" font-weight="600">${label}</text>`,
    `<text x="12" y="53" fill="var(--svg-sub)" font-size="10.5">${sub}</text>`,
    '</g>',
  ].join('');
}

function renderTopologySvg(nodes: readonly RouterL2Topology[]): string {
  if (nodes.length === 0) {
    return `<svg viewBox="0 0 ${SVG_VIEWBOX_WIDTH} 120" role="img" aria-label="MikroTik L2 Topology"><text x="24" y="64" fill="var(--svg-sub)" font-size="13">No reachable MikroTik routers in scope.</text></svg>`;
  }
  const graph = collectPlacedSvgNodes(nodes);
  const allEdges = nodes.flatMap((n) => n.edges);
  const directedKeys = collectDirectedEdgeKeys(allEdges, graph.fleetLookup);
  const rows = Math.max(1, Math.ceil(graph.placed.length / 3));
  const contentHeight = (rows - 1) * SVG_ROW_STEP + SVG_BOX_HEIGHT;
  const height = SVG_TOP_PADDING + contentHeight + SVG_BOTTOM_PADDING;
  const edgesSvg = allEdges.map((e) => buildSvgEdgeMarkup(e, { ...graph, directedKeys })).join('');
  const boxesSvg = graph.placed.map(buildSvgNodeBox).join('');
  return `<svg viewBox="0 0 ${SVG_VIEWBOX_WIDTH} ${height}" role="img" aria-label="MikroTik L2 Topology">${edgesSvg}${boxesSvg}</svg>`;
}

function formatPoeBadge(edge: L2TopologyEdge): string {
  if (!edge.poe_powered) {
    return '<span class="badge neutral">none</span>';
  }
  const watts = edge.poe_power_w !== null ? ` ${edge.poe_power_w}W` : '';
  return `<span class="badge poe">PoE${escapeSafeWidgetText(watts)}</span>`;
}

function renderOptionalCell(value: string, fallback: string): string {
  return `<td>${escapeSafeWidgetText(value || fallback)}</td>`;
}

function renderEdgeTableRow(edge: L2TopologyEdge): string {
  const routerAttr = escapeSafeWidgetText(edge.source_router_id);
  return [
    `<tr data-poe="${String(edge.poe_powered)}" data-router="${routerAttr}">`,
    `<td>${routerAttr}</td>`,
    `<td>${escapeSafeWidgetText(edge.local_interface)}</td>`,
    renderOptionalCell(edge.neighbor_identity, 'unknown'),
    renderOptionalCell(edge.neighbor_address, 'n/a'),
    renderOptionalCell(edge.neighbor_mac, 'n/a'),
    renderOptionalCell(edge.neighbor_board, 'n/a'),
    `<td>${formatPoeBadge(edge)}</td>`,
    '</tr>',
  ].join('');
}

function renderTopologyToolbar(nodes: readonly RouterL2Topology[]): string {
  const routerOptions = nodes
    .map((n) => {
      const id = escapeSafeWidgetText(n.router_id);
      return `<option value="${id}">${id}</option>`;
    })
    .join('');
  const routerSelect =
    nodes.length > 0
      ? `<label class="filter-label" for="topology-router-filter">Router</label><select id="topology-router-filter" data-router-filter><option value="all">All Routers (${nodes.length})</option>${routerOptions}</select>`
      : '';
  return [
    '<div class="toolbar" role="region" aria-label="Topology filters">',
    '<button type="button" class="btn is-active" data-filter-group="topology" data-filter="all" aria-pressed="true">All Links</button>',
    '<button type="button" class="btn" data-filter-group="topology" data-filter="poe" aria-pressed="false">PoE Only</button>',
    routerSelect,
    '</div>',
  ].join('');
}

function renderUnreachableSection(
  unreachable: readonly { readonly router_id: string; readonly error: string }[] | undefined
): string {
  if (!unreachable || unreachable.length === 0) {
    return '';
  }
  const items = unreachable
    .map((u) => {
      const id = escapeSafeWidgetText(u.router_id);
      const err = escapeSafeWidgetText(u.error);
      return `<li><strong>${id}</strong>: ${err}</li>`;
    })
    .join('');
  return `<section class="card"><h2>Unreachable Routers (${unreachable.length})</h2><ul>${items}</ul></section>`;
}

export function renderL2TopologyWidgetHtml(
  topology: L2TopologyWidgetInput,
  options?: WidgetRenderOptions
): string {
  const allEdges = topology.nodes.flatMap((n) => n.edges);
  const generatedAt = resolveGeneratedAt(options);
  const metaText = `Scope: ${topology.scope} | Routers: ${topology.router_count} | Edges: ${allEdges.length} | Generated at ${generatedAt}`;
  const edgeRows =
    allEdges.length > 0
      ? `${allEdges.map(renderEdgeTableRow).join('')}<tr data-empty-filter-row hidden><td colspan="7">No matching L2 links for current filter.</td></tr>`
      : '<tr><td colspan="7">No MNDP/LLDP neighbor edges discovered.</td></tr>';
  const body = [
    renderRefreshHeader('MikroTik Fleet L2 Topology', metaText, 'mikrotik://ui/topology-l2'),
    '<main>',
    renderTopologyToolbar(topology.nodes),
    `<section class="card"><h2>L2 Topology Graph</h2>${renderTopologySvg(topology.nodes)}</section>`,
    '<section class="card"><h2>Discovered L2 Links</h2><div class="table-wrap" tabindex="0" role="region" aria-label="Discovered L2 links table"><table><thead><tr><th>Router</th><th>Interface</th><th>Neighbor</th><th>Address</th><th>MAC</th><th>Board</th><th>PoE</th></tr></thead>',
    `<tbody data-edges-body>${edgeRows}</tbody></table></div></section>`,
    renderUnreachableSection(topology.unreachable_routers),
    '</main>',
  ].join('\n');
  return wrapSafeHtmlDocument('MikroTik Fleet L2 Topology', body);
}

function resolveScoreBadgeClass(score: number): string {
  if (score >= 85) {
    return 'ok';
  }
  return score >= 60 ? 'warn' : 'crit';
}

const CERT_BADGE_CLASS: Readonly<Record<'OK' | 'WARN' | 'CRITICAL', string>> = Object.freeze({
  OK: 'ok',
  WARN: 'warn',
  CRITICAL: 'crit',
});

function renderCertBadge(certs: CertificatesHealthSummary | undefined): string {
  if (!certs || certs.status === 'UNAVAILABLE') {
    return '<span class="badge neutral">n/a</span>';
  }
  const cls = CERT_BADGE_CLASS[certs.status];
  return `<span class="badge ${cls}">${escapeSafeWidgetText(certs.status)} (${certs.total})</span>`;
}

function renderScorecardRow(entry: CisScorecardRouterEntry): string {
  if (entry.status !== 'online' || !entry.report) {
    return [
      '<tr>',
      `<td>${escapeSafeWidgetText(entry.router_id)}</td>`,
      `<td>${escapeSafeWidgetText(entry.name)}</td>`,
      '<td><span class="badge crit">OFFLINE</span></td>',
      `<td colspan="4">${escapeSafeWidgetText(entry.error ?? 'unreachable')}</td>`,
      '</tr>',
    ].join('');
  }
  const rep = entry.report;
  const cls = resolveScoreBadgeClass(rep.score);
  const failedTotal = rep.summary.failed + rep.summary.fail_closed;
  return [
    '<tr>',
    `<td>${escapeSafeWidgetText(entry.router_id)}</td>`,
    `<td>${escapeSafeWidgetText(entry.name)}</td>`,
    `<td><span class="badge ${cls}">${rep.score}%</span></td>`,
    `<td>${escapeSafeWidgetText(rep.routeros_version)}</td>`,
    `<td>${rep.summary.passed}/${rep.summary.applicable}</td>`,
    `<td>${failedTotal} fail / ${rep.summary.warned} warn</td>`,
    `<td>${renderCertBadge(entry.certificates)}</td>`,
    '</tr>',
  ].join('');
}

function renderRouterDrilldownItem(entry: CisScorecardRouterEntry): string {
  const id = escapeSafeWidgetText(entry.router_id);
  const name = escapeSafeWidgetText(entry.name);
  if (entry.status !== 'online' || !entry.report) {
    return `<details><summary>${id} (${name}) — OFFLINE</summary><div class="detail-grid">Error: ${escapeSafeWidgetText(entry.error ?? 'unreachable')}</div></details>`;
  }
  const rep = entry.report;
  const failed = rep.summary.failed + rep.summary.fail_closed;
  return [
    `<details><summary>${id} (${name}) — CIS ${rep.score}% (${failed} fail, ${rep.summary.warned} warn)</summary>`,
    `<div class="detail-grid">RouterOS ${escapeSafeWidgetText(rep.routeros_version)} | Profile: ${escapeSafeWidgetText(rep.profile)} | Passed: ${rep.summary.passed}/${rep.summary.applicable} | Certs: ${renderCertBadge(entry.certificates)}</div>`,
    '</details>',
  ].join('');
}

function renderRouterDrilldownsSection(entries: readonly CisScorecardRouterEntry[]): string {
  if (entries.length === 0) {
    return '';
  }
  return `<section class="card"><h2>Router Drill-Down</h2>${entries.map(renderRouterDrilldownItem).join('')}</section>`;
}

function isNonPassingFinding(finding: CisDirectiveFinding): boolean {
  return finding.status === 'FAIL' || finding.status === 'FAIL_CLOSED' || finding.status === 'WARN';
}

function renderFindingRow(item: ActionableFindingItem, idx: number): string {
  const isWarn = item.finding.status === 'WARN';
  const cls = isWarn ? 'warn' : 'crit';
  const sev = isWarn ? 'warn' : 'fail';
  const isExtra = idx >= INITIAL_FINDINGS_PAGE_SIZE;
  const hiddenAttr = isExtra ? ' hidden' : '';
  return [
    `<tr data-severity="${sev}" data-extra-finding="${isExtra ? 'true' : 'false'}"${hiddenAttr}>`,
    `<td>${escapeSafeWidgetText(item.routerId)}</td>`,
    `<td>${escapeSafeWidgetText(item.finding.id)}</td>`,
    `<td><span class="badge ${cls}">${escapeSafeWidgetText(item.finding.status)}</span></td>`,
    `<td>${escapeSafeWidgetText(item.finding.title)}</td>`,
    `<td>${escapeSafeWidgetText(item.finding.reason)}</td>`,
    '</tr>',
  ].join('');
}

function collectActionableFindingItems(
  entries: readonly CisScorecardRouterEntry[]
): ActionableFindingItem[] {
  return entries.flatMap((entry) =>
    (entry.report?.findings.filter(isNonPassingFinding) ?? []).map((finding) => ({
      routerId: entry.router_id,
      finding,
    }))
  );
}

function renderFindingsPaginationBanner(totalCount: number): string {
  if (totalCount <= INITIAL_FINDINGS_PAGE_SIZE) {
    return '';
  }
  return `<div class="notice" data-pagination-banner><span data-pagination-text aria-live="polite">Showing first ${INITIAL_FINDINGS_PAGE_SIZE} of ${totalCount} actionable findings.</span><button type="button" class="btn" data-toggle-all-findings data-total="${totalCount}" aria-expanded="false">Show all ${totalCount} findings</button></div>`;
}

function renderCisToolbar(): string {
  return [
    '<div class="toolbar" role="region" aria-label="Severity filters">',
    '<button type="button" class="btn is-active" data-filter-group="cis" data-filter="all" aria-pressed="true">ALL</button>',
    '<button type="button" class="btn" data-filter-group="cis" data-filter="fail" aria-pressed="false">FAIL / CRITICAL</button>',
    '<button type="button" class="btn" data-filter-group="cis" data-filter="warn" aria-pressed="false">WARN</button>',
    '</div>',
  ].join('');
}

function computeAverageCisScore(entries: readonly CisScorecardRouterEntry[]): number {
  const online = entries.filter((e) => e.status === 'online' && e.report !== undefined);
  if (online.length === 0) {
    return 0;
  }
  const total = online.reduce((sum, e) => sum + (e.report?.score ?? 0), 0);
  return Math.round(total / online.length);
}

function renderCisFindingsBody(
  entries: readonly CisScorecardRouterEntry[],
  findingItems: readonly ActionableFindingItem[]
): string {
  if (findingItems.length > 0) {
    return `${findingItems.map(renderFindingRow).join('')}<tr data-empty-filter-row hidden><td colspan="5">No matching CIS findings for current filter.</td></tr>`;
  }
  const hasAuditedRouter = entries.some((e) => e.status === 'online' && e.report !== undefined);
  return hasAuditedRouter
    ? '<tr><td colspan="5">All evaluated CIS directives passed.</td></tr>'
    : '<tr><td colspan="5">No routers audited (0 online routers in scope).</td></tr>';
}

export function renderCisScorecardWidgetHtml(
  entries: readonly CisScorecardRouterEntry[],
  options?: WidgetRenderOptions
): string {
  const avgScore = computeAverageCisScore(entries);
  const generatedAt = resolveGeneratedAt(options);
  const metaText = `Routers Evaluated: ${entries.length} | Average CIS Score: ${avgScore}% | Generated at ${generatedAt}`;
  const routerRows =
    entries.length > 0
      ? entries.map(renderScorecardRow).join('')
      : '<tr><td colspan="7">No MikroTik routers visible in current scope.</td></tr>';
  const findingItems = collectActionableFindingItems(entries);
  const findingsBody = renderCisFindingsBody(entries, findingItems);
  const body = [
    renderRefreshHeader(
      'MikroTik Fleet CIS Security Scorecard',
      metaText,
      'mikrotik://ui/cis-scorecard'
    ),
    '<main>',
    renderCisToolbar(),
    '<section class="card"><h2>Fleet Compliance Summary</h2><div class="table-wrap" tabindex="0" role="region" aria-label="Fleet compliance summary table"><table><thead><tr><th>Router</th><th>Name</th><th>Score</th><th>RouterOS</th><th>Passed</th><th>Findings</th><th>TLS Certs</th></tr></thead>',
    `<tbody>${routerRows}</tbody></table></div></section>`,
    renderRouterDrilldownsSection(entries),
    `<section class="card"><h2>Actionable CIS Findings (${findingItems.length})</h2>${renderFindingsPaginationBanner(findingItems.length)}<div class="table-wrap" tabindex="0" role="region" aria-label="Actionable CIS findings table"><table><thead><tr><th>Router</th><th>Control</th><th>Status</th><th>Directive</th><th>Reason</th></tr></thead>`,
    `<tbody data-findings-body>${findingsBody}</tbody></table></div></section>`,
    '</main>',
  ].join('\n');
  return wrapSafeHtmlDocument('MikroTik Fleet CIS Security Scorecard', body);
}
