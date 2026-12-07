// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import { scrubSecretStrings } from '../security/redactor.js';
import type { CertificatesHealthSummary } from '../services/certLifecycle.js';
import type { CisAuditReport } from '../services/cis/evaluator.js';
import type { CisDirectiveFinding } from '../services/cis/types.js';
import type { L2TopologyEdge, RouterL2Topology } from '../services/topology.js';

export const WIDGET_CSP_POLICY =
  "default-src 'none'; style-src 'unsafe-inline'; img-src data:; frame-ancestors 'none'";

const HTML_ESCAPE_MAP: Readonly<Record<string, string>> = Object.freeze({
  '&': '&amp;',
  '<': '&lt;',
  '>': '&gt;',
  '"': '&quot;',
  "'": '&#39;',
});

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

const SHARED_WIDGET_STYLES = [
  'body{font-family:system-ui,-apple-system,sans-serif;margin:16px;background:#0f172a;color:#e2e8f0}',
  'h1{font-size:18px;margin:0 0 8px;color:#f8fafc}',
  '.meta{font-size:12px;color:#94a3b8;margin-bottom:14px}',
  '.card{background:#1e293b;border:1px solid #334155;border-radius:8px;padding:12px;margin-bottom:14px}',
  'table{width:100%;border-collapse:collapse;font-size:13px}',
  'th,td{text-align:left;padding:6px 8px;border-bottom:1px solid #334155}',
  'th{color:#94a3b8;font-weight:600}',
  '.badge{display:inline-block;padding:2px 7px;border-radius:999px;font-size:11px;font-weight:600}',
  '.ok{background:#14532d;color:#86efac}',
  '.warn{background:#713f12;color:#fde047}',
  '.crit{background:#7f1d1d;color:#fca5a5}',
  '.poe{background:#1e3a8a;color:#93c5fd}',
  'svg{width:100%;height:auto;background:#020617;border-radius:6px;border:1px solid #334155}',
].join('');

function wrapSafeHtmlDocument(title: string, bodyHtml: string): string {
  return [
    '<!DOCTYPE html>',
    '<html lang="en">',
    '<head>',
    '<meta charset="utf-8">',
    `<meta http-equiv="Content-Security-Policy" content="${WIDGET_CSP_POLICY}">`,
    `<title>${escapeSafeWidgetText(title)}</title>`,
    `<style>${SHARED_WIDGET_STYLES}</style>`,
    '</head>',
    '<body>',
    bodyHtml,
    '</body>',
    '</html>',
  ].join('\n');
}

function buildSvgNodeBox(node: RouterL2Topology, idx: number): string {
  const x = 24 + (idx % 3) * 260;
  const y = 24 + Math.floor(idx / 3) * 110;
  const label = escapeSafeWidgetText(node.identity || node.router_id);
  const sub = escapeSafeWidgetText(
    `${node.router_id} | edges=${node.edges.length} | poe=${node.poe_supported ? 'yes' : 'no'}`
  );
  return [
    `<g transform="translate(${x},${y})">`,
    '<rect width="230" height="76" rx="8" fill="#1e293b" stroke="#38bdf8" stroke-width="1.5"/>',
    `<text x="12" y="28" fill="#f8fafc" font-size="13" font-weight="600">${label}</text>`,
    `<text x="12" y="52" fill="#94a3b8" font-size="11">${sub}</text>`,
    '</g>',
  ].join('');
}

function renderTopologySvg(nodes: readonly RouterL2Topology[]): string {
  const rows = Math.max(1, Math.ceil(nodes.length / 3));
  const height = Math.max(140, rows * 110 + 24);
  const boxes =
    nodes.length > 0
      ? nodes.map(buildSvgNodeBox).join('')
      : '<text x="24" y="64" fill="#94a3b8" font-size="13">No reachable MikroTik routers in scope.</text>';
  return `<svg viewBox="0 0 820 ${height}" role="img" aria-label="MikroTik L2 Topology">${boxes}</svg>`;
}

function formatPoeBadge(edge: L2TopologyEdge): string {
  if (!edge.poe_powered) {
    return '<span class="badge">none</span>';
  }
  const watts = edge.poe_power_w !== null ? ` ${edge.poe_power_w}W` : '';
  return `<span class="badge poe">PoE${escapeSafeWidgetText(watts)}</span>`;
}

function renderEdgeTableRow(edge: L2TopologyEdge): string {
  return [
    '<tr>',
    `<td>${escapeSafeWidgetText(edge.source_router_id)}</td>`,
    `<td>${escapeSafeWidgetText(edge.local_interface)}</td>`,
    `<td>${escapeSafeWidgetText(edge.neighbor_identity || 'unknown')}</td>`,
    `<td>${escapeSafeWidgetText(edge.neighbor_address || 'n/a')}</td>`,
    `<td>${escapeSafeWidgetText(edge.neighbor_mac || 'n/a')}</td>`,
    `<td>${escapeSafeWidgetText(edge.neighbor_board || 'n/a')}</td>`,
    `<td>${formatPoeBadge(edge)}</td>`,
    '</tr>',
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
  return `<div class="card"><strong>Unreachable Routers (${unreachable.length})</strong><ul>${items}</ul></div>`;
}

export function renderL2TopologyWidgetHtml(topology: L2TopologyWidgetInput): string {
  const allEdges = topology.nodes.flatMap((n) => n.edges);
  const edgeRows =
    allEdges.length > 0
      ? allEdges.map(renderEdgeTableRow).join('')
      : '<tr><td colspan="7">No MNDP/LLDP neighbor edges discovered.</td></tr>';
  const body = [
    '<h1>MikroTik Fleet L2 Topology</h1>',
    `<div class="meta">Scope: ${escapeSafeWidgetText(topology.scope)} | Routers: ${topology.router_count} | Edges: ${allEdges.length}</div>`,
    `<div class="card">${renderTopologySvg(topology.nodes)}</div>`,
    '<div class="card"><table><thead><tr><th>Router</th><th>Interface</th><th>Neighbor</th><th>Address</th><th>MAC</th><th>Board</th><th>PoE</th></tr></thead>',
    `<tbody>${edgeRows}</tbody></table></div>`,
    renderUnreachableSection(topology.unreachable_routers),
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
    return '<span class="badge">n/a</span>';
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

function isNonPassingFinding(finding: CisDirectiveFinding): boolean {
  return finding.status === 'FAIL' || finding.status === 'FAIL_CLOSED' || finding.status === 'WARN';
}

function renderFindingRow(routerId: string, finding: CisDirectiveFinding): string {
  const cls = finding.status === 'WARN' ? 'warn' : 'crit';
  return [
    '<tr>',
    `<td>${escapeSafeWidgetText(routerId)}</td>`,
    `<td>${escapeSafeWidgetText(finding.id)}</td>`,
    `<td><span class="badge ${cls}">${escapeSafeWidgetText(finding.status)}</span></td>`,
    `<td>${escapeSafeWidgetText(finding.title)}</td>`,
    `<td>${escapeSafeWidgetText(finding.reason)}</td>`,
    '</tr>',
  ].join('');
}

function extractEntryFindingRows(entry: CisScorecardRouterEntry): string[] {
  const findings = entry.report?.findings.filter(isNonPassingFinding) ?? [];
  return findings.map((finding) => renderFindingRow(entry.router_id, finding));
}

function collectActionableFindingRows(entries: readonly CisScorecardRouterEntry[]): string[] {
  return entries.flatMap(extractEntryFindingRows).slice(0, 50);
}

function computeAverageCisScore(entries: readonly CisScorecardRouterEntry[]): number {
  const online = entries.filter((e) => e.status === 'online' && e.report !== undefined);
  if (online.length === 0) {
    return 0;
  }
  const total = online.reduce((sum, e) => sum + (e.report?.score ?? 0), 0);
  return Math.round(total / online.length);
}

export function renderCisScorecardWidgetHtml(entries: readonly CisScorecardRouterEntry[]): string {
  const avgScore = computeAverageCisScore(entries);
  const routerRows =
    entries.length > 0
      ? entries.map(renderScorecardRow).join('')
      : '<tr><td colspan="7">No MikroTik routers visible in current scope.</td></tr>';
  const findingRows = collectActionableFindingRows(entries);
  const findingsBody =
    findingRows.length > 0
      ? findingRows.join('')
      : '<tr><td colspan="5">All evaluated CIS directives passed.</td></tr>';
  const body = [
    '<h1>MikroTik Fleet CIS Security Scorecard</h1>',
    `<div class="meta">Routers Evaluated: ${entries.length} | Average CIS Score: ${avgScore}%</div>`,
    '<div class="card"><table><thead><tr><th>Router</th><th>Name</th><th>Score</th><th>RouterOS</th><th>Passed</th><th>Findings</th><th>TLS Certs</th></tr></thead>',
    `<tbody>${routerRows}</tbody></table></div>`,
    '<div class="card"><strong>Actionable CIS Findings</strong><table><thead><tr><th>Router</th><th>Control</th><th>Status</th><th>Directive</th><th>Reason</th></tr></thead>',
    `<tbody>${findingsBody}</tbody></table></div>`,
  ].join('\n');
  return wrapSafeHtmlDocument('MikroTik Fleet CIS Security Scorecard', body);
}
