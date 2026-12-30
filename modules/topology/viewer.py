"""Self-contained interactive 3D topology viewer and investigation workbench.

The renderer is dependency-free and works offline. It consumes validated
Phase A topology snapshots and Phase C intelligence reports without probing
the network or executing content from the input document.
"""
from __future__ import annotations

import argparse
import contextlib
import json
import math
import os
import re
import tempfile
from pathlib import Path
from typing import Any, Mapping

from .models import NetworkGraph, TOPOLOGY_SCHEMA_NAME, TOPOLOGY_SCHEMA_VERSION

MAX_VIEWER_INPUT_BYTES = 32 * 1024 * 1024
MAX_VIEWER_NODES = 50_000
MAX_VIEWER_EDGES = 100_000

_HTML = r'''<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="color-scheme" content="dark">
<title>SpectraScan — Network Investigation Workbench</title>
<style>
:root{
 color-scheme:dark;
 --ss-color-canvas:#090d14;--ss-color-surface:#101722;--ss-color-surface-raised:#141e2b;
 --ss-color-surface-overlay:#0d131d;--ss-color-surface-inset:#0b111a;--ss-color-stage:#0b1420;
 --ss-color-border:#243244;--ss-color-border-strong:#34465b;--ss-color-text:#e8eef6;
 --ss-color-text-muted:#91a1b5;--ss-color-text-subtle:#7790a7;--ss-color-focus:#62d8ef;
 --ss-color-accent:#62d8ef;--ss-color-accent-blue:#6c9cff;--ss-color-accent-purple:#b99aff;
 --ss-color-risk-critical:#ff6e79;--ss-color-risk-high:#ff8790;--ss-color-risk-medium:#f2bd66;--ss-color-risk-low:#91a9ff;
 --ss-color-host:#62d8ef;--ss-color-network:#62d8ef;--ss-color-gateway:#f2bd66;--ss-color-interface:#8eb9d9;
 --ss-color-device:#b99aff;--ss-color-service:#64d6a0;--ss-color-domain:#91a9ff;--ss-color-finding:#ff6e79;--ss-color-unknown:#9aa8b8;
 --ss-evidence-observed:#64d6a0;--ss-evidence-validated:#6c9cff;--ss-evidence-inferred:#f2bd66;
 --ss-evidence-historical:#91a1b5;--ss-evidence-unidentified:#a1aab8;--ss-evidence-inferred-rgb:242,189,102;
 --ss-color-edge-observed:rgba(91,157,190,.34);--ss-color-grid:#34506a;
 --ss-font-sans:Inter,ui-sans-serif,system-ui,-apple-system,"Segoe UI",sans-serif;
 --ss-font-mono:ui-monospace,SFMono-Regular,Consolas,"Liberation Mono",monospace;
 --ss-type-caption:10px;--ss-type-label:11px;--ss-type-body:13px;--ss-type-heading:15px;--ss-type-display:18px;--ss-line-body:1.45;
 --ss-space-1:2px;--ss-space-2:4px;--ss-space-3:6px;--ss-space-4:8px;--ss-space-5:12px;--ss-space-6:16px;--ss-space-7:20px;--ss-space-8:24px;--ss-space-9:32px;
 --ss-radius-control:6px;--ss-radius-card:8px;--ss-radius-panel:10px;--ss-radius-pill:999px;--ss-border-width:1px;
 --ss-shadow-panel:0 12px 32px rgba(0,0,0,.24);--ss-focus-ring:0 0 0 2px var(--ss-color-canvas),0 0 0 4px var(--ss-color-focus);
 --ss-motion-fast:120ms;--ss-motion-normal:180ms;
 /* Compatibility aliases retained while component styles migrate to semantic tokens. */
 --bg:var(--ss-color-canvas);--panel:var(--ss-color-surface);--panel2:var(--ss-color-surface-raised);--line:var(--ss-color-border);
 --text:var(--ss-color-text);--muted:var(--ss-color-text-muted);--cyan:var(--ss-color-accent);--blue:var(--ss-color-accent-blue);
 --amber:var(--ss-color-risk-medium);--red:var(--ss-color-risk-critical);--green:var(--ss-color-service);--purple:var(--ss-color-accent-purple);
}
*{box-sizing:border-box}html,body{height:100%;margin:0;background:var(--bg);color:var(--text);font:13px/1.45 Inter,ui-sans-serif,system-ui,-apple-system,"Segoe UI",sans-serif}button,input,select{font:inherit}button{color:inherit;background:#182332;border:1px solid #2a3a4d;border-radius:7px;padding:7px 10px;cursor:pointer}button:hover{border-color:var(--cyan);background:#1b2b3c}button:focus-visible,input:focus-visible,select:focus-visible{outline:2px solid var(--cyan);outline-offset:2px}button:disabled{opacity:.45;cursor:not-allowed}
.app{height:100%;display:grid;grid-template-rows:58px 1fr;min-height:0}.topbar{display:flex;align-items:center;gap:14px;padding:0 18px;border-bottom:1px solid var(--line);background:#0d131d;z-index:3}.brand{display:flex;align-items:center;gap:10px;font-weight:750;letter-spacing:.02em;white-space:nowrap}.mark{width:28px;height:28px;border:1px solid #3c6179;border-radius:8px;display:grid;place-items:center;color:var(--cyan);font-size:16px;background:#102332}.brand small{display:block;color:var(--muted);font-weight:500;font-size:10px;letter-spacing:.11em;text-transform:uppercase}.snapshot{color:var(--muted);overflow:hidden;text-overflow:ellipsis;white-space:nowrap;max-width:28vw}.top-actions{margin-left:auto;display:flex;gap:7px}.top-actions #inventoryToggle,.top-actions #inspectorToggle{display:none}.layout{min-height:0;display:grid;grid-template-columns:270px minmax(0,1fr) 320px}.left,.right{min-height:0;background:var(--panel);display:flex;flex-direction:column}.left{border-right:1px solid var(--line)}.right{border-left:1px solid var(--line)}.panel-head{padding:14px 14px 10px;border-bottom:1px solid var(--line)}.eyebrow{font-size:10px;color:var(--muted);text-transform:uppercase;letter-spacing:.13em;font-weight:700}.panel-title{font-size:14px;font-weight:700;margin-top:3px}.search{width:100%;margin-top:11px;background:#0b111a;color:var(--text);border:1px solid var(--line);border-radius:7px;padding:9px 10px}.filters{display:flex;gap:6px;flex-wrap:wrap;margin-top:9px}.filters select{min-width:0;flex:1;background:#0b111a;color:var(--text);border:1px solid var(--line);border-radius:6px;padding:7px}.check{display:flex;align-items:center;gap:7px;color:var(--muted);font-size:11px;margin-top:9px}.scroll{overflow:auto;min-height:0;scrollbar-color:#33465c transparent}.inventory{padding:8px}.item{width:100%;display:flex;align-items:center;gap:9px;text-align:left;background:transparent;border:1px solid transparent;padding:8px;border-radius:7px;margin:2px 0}.item:hover{background:#172231}.item.active{background:#162b3a;border-color:#28546a}.tree-group{margin:8px 0 3px;padding:7px 8px 5px;color:#8da4ba;font-size:10px;font-weight:750;letter-spacing:.1em;text-transform:uppercase;border-bottom:1px solid #263647}.device-shape{width:28px;height:28px;flex:none;display:grid;place-items:center;color:#c6d9eb}.device-shape svg{width:25px;height:25px;overflow:visible}.metric-grid{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:7px}.metric{background:#0d1621;border:1px solid #243448;border-radius:8px;padding:9px}.metric b{display:block;font-size:18px}.metric span{font-size:10px;color:var(--muted)}.path-step{display:flex;align-items:center;gap:8px;padding:7px;border-bottom:1px solid #1d2a39}.path-step b{font-size:11px}.path-step small{display:block;color:var(--muted)}.tabs{overflow-x:auto;scrollbar-width:thin}.tabs button{white-space:nowrap}.glyph{width:25px;height:25px;flex:none;border-radius:7px;display:grid;place-items:center;background:#1a2b3b;color:var(--cyan);font-size:12px}.item-main{min-width:0;flex:1}.item-name{font-size:12px;font-weight:650;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}.item-sub{font-size:10px;color:var(--muted);margin-top:2px}.pill{font-size:9px;border-radius:20px;padding:2px 6px;border:1px solid #31445a;color:#aab8c8;white-space:nowrap}.pill.inferred{color:var(--amber);border-color:#66502c}.pill.observed{color:var(--green);border-color:#285b4a}.pill.unidentified{color:#a1aab8}.stage{position:relative;min-width:0;min-height:0;overflow:hidden;background:radial-gradient(ellipse at 50% 42%,#152536 0%,#0b1420 46%,#080d15 100%)}canvas{display:block;width:100%;height:100%;touch-action:none;cursor:grab}canvas.dragging{cursor:grabbing}.stage-top{position:absolute;top:14px;left:16px;right:16px;display:flex;justify-content:space-between;align-items:flex-start;pointer-events:none}.stage-title{font-size:12px;font-weight:700;text-shadow:0 1px 5px #000}.stage-sub{font-size:10px;color:#91a7bc;margin-top:3px}.stage-tools{display:flex;gap:6px;pointer-events:auto}.stage-tools button{background:#101b28d9;backdrop-filter:blur(8px)}.stage-tools select{max-width:145px;background:#101b28d9;color:var(--text);border:1px solid #2a3a4d;border-radius:7px;padding:7px}.stage-tools button[aria-pressed="false"]{color:var(--muted);border-color:#344252}.layer-guide{position:absolute;left:50%;transform:translateX(-50%);top:48px;color:#7790a7;font-size:9px;letter-spacing:.1em;text-transform:uppercase;pointer-events:none;white-space:nowrap}#minimap{position:absolute;top:66px;right:15px;width:180px;height:120px;background:#0b121bd9;border:1px solid #27384b;border-radius:8px;opacity:.92;cursor:crosshair;touch-action:manipulation}.inventory-group{margin:0}.inventory-group>summary{list-style:none;cursor:pointer}.inventory-group>summary::-webkit-details-marker{display:none}.inventory-group>summary:before{content:"▾";display:inline-block;width:14px;color:#62d8ef}.inventory-group:not([open])>summary:before{content:"▸"}.legend{position:absolute;bottom:15px;left:15px;display:flex;gap:12px;flex-wrap:wrap;background:#0b121bd9;border:1px solid #27384b;border-radius:8px;padding:8px 10px;font-size:10px;color:#b1bfce;pointer-events:none}.legend span{display:flex;align-items:center;gap:5px}.dot{width:7px;height:7px;border-radius:50%;display:inline-block}.hud{position:absolute;bottom:15px;right:15px;background:#0b121bd9;border:1px solid #27384b;border-radius:8px;padding:8px 10px;color:#a6b6c8;font-size:10px;pointer-events:none}.empty{padding:22px 12px;color:var(--muted);text-align:center}.right-content{padding:13px;overflow:auto;min-height:0}.empty-state{border:1px dashed #34465b;border-radius:9px;padding:20px;color:var(--muted);text-align:center}.node-head{display:flex;gap:10px;align-items:flex-start}.node-head .glyph{width:34px;height:34px;font-size:16px}.node-head h2{font-size:15px;margin:0 0 4px;overflow-wrap:anywhere}.muted{color:var(--muted)}.section{border-top:1px solid var(--line);margin-top:14px;padding-top:12px}.section h3{font-size:10px;letter-spacing:.12em;text-transform:uppercase;color:#9eb0c4;margin:0 0 8px}.kv{display:grid;grid-template-columns:94px minmax(0,1fr);gap:7px;padding:5px 0;border-bottom:1px solid #1d2a39;font-size:11px}.kv .key{color:var(--muted)}.kv .value{overflow-wrap:anywhere}.evidence{border:1px solid #26384b;border-radius:7px;padding:9px;margin:7px 0;background:#0d151f}.evidence strong{display:block;font-size:11px}.evidence p{margin:4px 0;color:#aab9c9;font-size:10px;overflow-wrap:anywhere}.severity{font-size:9px;text-transform:uppercase;letter-spacing:.07em;padding:3px 7px;border-radius:5px;border:1px solid #3b4656}.severity.high,.severity.critical{color:#ff8790;border-color:#75414a}.severity.medium{color:#f3c477;border-color:#6b542d}.severity.low{color:#a9b9ce}.finding{padding:10px;border:1px solid #2a394b;border-radius:8px;margin:7px 0;background:#0d151f;cursor:pointer}.finding:hover{border-color:#57758e}.finding-title{font-weight:650;font-size:11px;margin:5px 0}.finding-desc{font-size:10px;color:#a7b6c7}.finding-meta{display:flex;justify-content:space-between;align-items:center;gap:8px}.stats{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:7px}.stat{padding:9px;border:1px solid #253548;border-radius:7px;background:#0c141e}.stat b{display:block;font-size:17px}.stat span{font-size:9px;color:var(--muted);text-transform:uppercase;letter-spacing:.08em}.tabs{display:flex;gap:5px;padding:10px 12px;border-bottom:1px solid var(--line)}.tabs button{flex:1;font-size:10px;padding:7px 5px}.tabs button.active{border-color:#38708a;background:#173043;color:#b9effb}.tab-pane[hidden]{display:none}.foot{padding:9px 13px;border-top:1px solid var(--line);font-size:10px;color:var(--muted)}.toast{position:absolute;left:50%;bottom:60px;transform:translateX(-50%);background:#152638;border:1px solid #3c6279;border-radius:8px;padding:8px 12px;opacity:0;pointer-events:none;transition:opacity .2s}.toast.show{opacity:1}.sr-only{position:absolute;width:1px;height:1px;padding:0;margin:-1px;overflow:hidden;clip:rect(0,0,0,0);white-space:nowrap;border:0}
@media(max-width:1100px){.layout{grid-template-columns:225px minmax(0,1fr) 285px}.snapshot{max-width:20vw}.stage-tools{flex-wrap:wrap;justify-content:flex-end;max-width:60%}}
@media(max-width:820px){.stage-top{z-index:7;pointer-events:none}.stage-top>div,.stage-tools{pointer-events:auto}.layout{grid-template-columns:minmax(0,1fr)}.left{display:none;position:absolute;z-index:5;top:58px;bottom:0;left:0;width:min(82vw,330px);box-shadow:14px 0 35px #0009}.left.mobile-open{display:flex}.right{display:none;position:absolute;z-index:8;top:58px;right:0;bottom:0;width:min(88vw,390px);border-left:1px solid var(--line);box-shadow:-12px 0 35px #0009}.right.mobile-open{display:flex}.snapshot{display:none}.top-actions #inventoryToggle,.top-actions #inspectorToggle{display:inline-block}}
@media(max-width:560px){#minimap{top:54px;right:6px;width:112px;height:76px;opacity:.78}.app{grid-template-rows:52px 1fr}.topbar{padding:0 8px;gap:6px}.brand{font-size:11px}.brand small{display:none}.top-actions{gap:4px}.top-actions button{padding:6px;font-size:10px}.layout{grid-template-columns:minmax(0,1fr)}.left{top:52px;width:min(88vw,330px)}.right{top:auto;left:0;right:0;bottom:0;width:100%;height:min(68vh,620px);border-left:0;border-top:1px solid var(--line);border-radius:14px 14px 0 0}.right.mobile-open{display:flex}.stage-top{top:8px;left:8px;right:8px;align-items:flex-start;gap:5px}.stage-tools{max-width:64%;gap:4px}.stage-tools select{max-width:112px;font-size:10px;padding:5px}.stage-tools button{font-size:9px;padding:5px}.stage-title{font-size:10px}.stage-sub{max-width:150px;font-size:9px}.legend{left:6px;right:6px;bottom:6px;gap:6px;padding:6px;font-size:9px}.hud{display:none}.top-actions #exportPng{display:none}.top-actions #inventoryToggle,.top-actions #inspectorToggle{display:inline-block}.tabs button{padding:7px 9px;font-size:10px}}

/* Token-backed component contract. */
html,body{font-family:var(--ss-font-sans);font-size:var(--ss-type-body);line-height:var(--ss-line-body)}
button,input,select{border-radius:var(--ss-radius-control)}
button{transition:background-color var(--ss-motion-fast) ease,border-color var(--ss-motion-fast) ease,color var(--ss-motion-fast) ease}
button:focus-visible,input:focus-visible,select:focus-visible{outline:0;box-shadow:var(--ss-focus-ring)}
.topbar{background:var(--ss-color-surface-overlay)}
.panel-head{padding:var(--ss-space-6) var(--ss-space-6) var(--ss-space-5)}
.search,.filters select{background:var(--ss-color-surface-inset);border-color:var(--ss-color-border);border-radius:var(--ss-radius-control)}
.item{border-radius:var(--ss-radius-control)}
.metric,.stat,.evidence,.finding,.empty-state{border-radius:var(--ss-radius-card)}
.pill{display:inline-flex;align-items:center;gap:5px;padding:3px 7px;border-radius:var(--ss-radius-pill);font-size:var(--ss-type-caption);font-weight:650;letter-spacing:.015em;text-transform:capitalize}
.pill:before{content:"";display:inline-block;width:5px;height:5px;flex:none;background:currentColor;border-radius:50%}
.pill.observed{color:var(--ss-evidence-observed);border-color:var(--ss-evidence-observed);border-style:solid}
.pill.current{color:var(--ss-color-text-muted);border-color:var(--ss-color-border-strong);border-style:solid}
.pill.validated{color:var(--ss-evidence-validated);border-color:var(--ss-evidence-validated);border-style:double}
.pill.validated:before{border-radius:1px;transform:rotate(45deg)}
.pill.inferred{color:var(--ss-evidence-inferred);border-color:var(--ss-evidence-inferred);border-style:dashed}
.pill.inferred:before{border-radius:0;transform:rotate(45deg)}
.pill.historical{color:var(--ss-evidence-historical);border-color:var(--ss-evidence-historical);border-style:dotted}
.pill.historical:before{background:transparent;border:1px solid currentColor}
.pill.unidentified{color:var(--ss-evidence-unidentified);border-color:var(--ss-evidence-unidentified);border-style:dotted}
.pill.unidentified:before{background:transparent;border:1px solid currentColor;border-radius:1px}
.item-sub,.muted,.stage-sub{color:var(--ss-color-text-muted)}
.eyebrow,.section h3{font-family:var(--ss-font-sans);font-size:var(--ss-type-caption)}
.evidence-details{font-family:var(--ss-font-mono);font-size:var(--ss-type-caption);white-space:pre-wrap;overflow-wrap:anywhere}
@media(prefers-reduced-motion:reduce){*,*::before,*::after{scroll-behavior:auto!important;animation-duration:.01ms!important;animation-iteration-count:1!important;transition-duration:.01ms!important}}
@media(forced-colors:active){.pill{border:1px solid CanvasText;color:CanvasText}button:focus-visible,input:focus-visible,select:focus-visible{outline:2px solid Highlight;outline-offset:2px;box-shadow:none}}

</style>
</head>
<body>
<div class="app">
<header class="topbar">
  <div class="brand"><div class="mark">◈</div><div>SPECTRASCAN<small>Network investigation workbench</small></div></div>
  <div class="snapshot" id="snapshot"></div>
  <div class="top-actions"><button id="inventoryToggle">Inventory</button><button id="inspectorToggle">Inspector</button><button id="exportJson" title="Export topology JSON">Export JSON</button><button id="exportPng" title="Export current 3D view as PNG">Export PNG</button><button id="fullscreen" title="Toggle fullscreen">Fullscreen</button></div>
</header>
<div class="layout">
<aside class="left" id="left">
  <div class="panel-head"><div class="eyebrow">Explore</div><div class="panel-title">Network inventory</div>
    <input id="search" class="search" type="search" placeholder="Search nodes, addresses, services…" aria-label="Search network inventory">
    <div class="filters"><select id="kindFilter" aria-label="Filter node type"><option value="all">All entity types</option></select><select id="classFilter" aria-label="Filter classification"><option value="all">All evidence</option><option value="observed">Observed</option><option value="inferred">Inferred</option><option value="unidentified">Unidentified</option></select></div>
    <div class="filters"><select id="layerFilter" aria-label="Visible topology layer"><option value="all">All layers</option><option value="network">Network infrastructure</option><option value="assets">Devices and hosts</option><option value="services">Services and ports</option><option value="security">Security findings</option></select></div>
    <div class="filters"><select id="zoneFilter" aria-label="Filter VLAN or network zone"><option value="all">All network zones</option></select><select id="riskFilter" aria-label="Filter risk level"><option value="all">All risk levels</option><option value="high">High risk</option><option value="medium">Medium risk</option><option value="low">Low risk</option><option value="none">No linked finding</option></select></div>
    <div class="filters"><input id="portFilter" class="search" style="margin-top:0" inputmode="numeric" placeholder="Port number" aria-label="Filter by service port"><select id="protocolFilter" aria-label="Filter protocol"><option value="all">All protocols</option><option value="tcp">TCP</option><option value="udp">UDP</option><option value="icmp">ICMP</option></select></div><label class="check"><input id="showEdges" type="checkbox" checked> Show relationships</label><label class="check"><input id="showZones" type="checkbox" checked> Show network zones</label>
  </div>
  <div class="scroll inventory" id="inventory" role="list" aria-label="Network entities"></div>
  <div class="foot" id="inventoryCount"></div>
</aside>
<main class="stage">
  <canvas id="scene" aria-label="Interactive three-dimensional network topology. Drag to rotate, scroll to zoom, click a node for evidence and details." tabindex="0"></canvas>
  <div class="stage-top"><div><div class="stage-title">3D TOPOLOGY / LIVE INSPECTION</div><div class="stage-sub" id="stageSub">Evidence-backed model · animated signals are illustrative, not live packet capture</div></div>
    <div class="stage-tools"><select id="layoutMode" aria-label="Topology layout"><option value="layered">Hierarchical layout</option><option value="radial">Radial layout</option><option value="clustered">Network clusters</option><option value="force">Force-directed layout</option></select><button id="fitView" title="Fit all visible entities">Fit</button><button id="signalToggle" aria-pressed="true" title="Animate observed relationships; this is a visual aid, not live traffic">Signals: on</button><button id="resetView" title="Reset camera (R)">Reset view</button><button id="toggleLabels">Labels: on</button></div></div>
  <canvas id="minimap" width="180" height="120" aria-label="Top-down topology minimap. Click to center the main view." title="Topology minimap · click to center"></canvas>
  <div class="legend"><span><i class="dot" style="background:#62d8ef"></i>Host / Network</span><span><i class="dot" style="background:#b99aff"></i>Device</span><span><i class="dot" style="background:#64d6a0"></i>Service</span><span><i class="dot" style="background:#f2bd66"></i>Inferred</span><span><i class="dot" style="background:#64d6a0"></i>Observed signal</span><span><i class="dot" style="background:#ff6e79"></i>High risk</span><span><i class="dot" style="background:#f2bd66"></i>Medium risk</span><span><i class="dot" style="background:#91a9ff"></i>Low risk</span></div>
  <div class="hud" id="hud">Drag to rotate · Wheel to zoom · Click to inspect</div><div class="toast" id="toast" role="status"></div>
</main>
<aside class="right" id="right">
  <div class="tabs"><button class="active" data-tab="details">Details</button><button data-tab="findings">Security <span id="findingTabCount"></span></button><button data-tab="traffic">Traffic</button><button data-tab="history">History</button><button data-tab="phases">Reports</button><button data-tab="overview">Overview</button></div>
  <div class="right-content tab-pane" id="detailsPane"><div class="empty-state">Select a node or relationship in the 3D topology or inventory to inspect its evidence, attributes and connected entities.</div></div>
  <div class="right-content tab-pane" id="findingsPane" hidden></div>
  <div class="right-content tab-pane" id="trafficPane" hidden></div>
  <div class="right-content tab-pane" id="historyPane" hidden></div>
  <div class="right-content tab-pane" id="phasesPane" hidden></div>
  <div class="right-content tab-pane" id="overviewPane" hidden></div>
</aside>
</div>
</div>
<div class="sr-only" id="announcer" aria-live="polite"></div>
<script>
"use strict";
const DATA=__TOPOLOGY_DATA__;
const $=id=>document.getElementById(id);
const UI_COLORS=(()=>{const style=getComputedStyle(document.documentElement),read=name=>style.getPropertyValue(name).trim();return{host:read("--ss-color-host"),network:read("--ss-color-network"),gateway:read("--ss-color-gateway"),interface:read("--ss-color-interface"),device:read("--ss-color-device"),service:read("--ss-color-service"),domain:read("--ss-color-domain"),finding:read("--ss-color-finding"),unknown:read("--ss-color-unknown"),observed:read("--ss-evidence-observed"),validated:read("--ss-evidence-validated"),inferred:read("--ss-evidence-inferred"),historical:read("--ss-evidence-historical"),focus:read("--ss-color-focus"),grid:read("--ss-color-grid"),edgeObserved:read("--ss-color-edge-observed"),inferredRgb:read("--ss-evidence-inferred-rgb")};})();
const COLORS={host:UI_COLORS.host,network:UI_COLORS.network,subnet:UI_COLORS.network,gateway:UI_COLORS.gateway,interface:UI_COLORS.interface,device:UI_COLORS.device,service:UI_COLORS.service,port:UI_COLORS.service,domain:UI_COLORS.domain,finding:UI_COLORS.finding,unknown:UI_COLORS.unknown};
const GLYPHS={host:"H",network:"N",subnet:"S",gateway:"G",interface:"I",device:"D",service:"⌘",port:"P",domain:"◎",finding:"!",unknown:"?"};
let activeTopology=DATA.topology,nodes=activeTopology.nodes||[],edges=activeTopology.edges||[],findings=DATA.findings||[],services=DATA.services||[],phaseReports=DATA.phase_reports||[],trafficFlows=DATA.traffic_flows||[],history=DATA.history||{},discoveryStatus=DATA.discovery_status||{};
const historySnapshots=Array.isArray(DATA.history_snapshots)?DATA.history_snapshots.filter(item=>item&&item.topology&&Array.isArray(item.topology.nodes)&&Array.isArray(item.topology.edges)):[];if(!historySnapshots.some(item=>item.topology.snapshot_id===activeTopology.snapshot_id))historySnapshots.push({topology:activeTopology,diff:DATA.active_snapshot_diff||null});let activeSnapshotIndex=Math.max(0,historySnapshots.findIndex(item=>item.topology.snapshot_id===activeTopology.snapshot_id));if(historySnapshots[activeSnapshotIndex]?.diff)history=historySnapshots[activeSnapshotIndex].diff;
let removedHistory=history.removed_nodes||history.removed||[];
let nodeById=new Map(),adj=new Map(),hasObservedSignals=false;
function rebuildIndexes(){nodeById=new Map(nodes.map(n=>[n.id,n]));adj=new Map(nodes.map(n=>[n.id,[]]));for(const e of edges){if(adj.has(e.source))adj.get(e.source).push({edge:e,other:e.target});if(adj.has(e.target))adj.get(e.target).push({edge:e,other:e.source});}hasObservedSignals=edges.some(e=>e.classification==="observed")||trafficFlows.length>0;}
rebuildIndexes();
let selected=null,activeTab="details",showLabels=true,showEdges=true,showZones=true,signalsEnabled=true,pathSource=null,pathTarget=null,investigationPath=[],rotationX=-.28,rotationY=.48,zoom=1,panX=0,panY=0,drag=null,hovered=null,points=[],projected=[],lastSize=[0,0];
const canvas=$("scene"),ctx=canvas.getContext("2d",{alpha:true});
function esc(v){return String(v??"").replace(/[&<>"']/g,c=>({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]));}
function confidence(v){return v==null?"Not scored":Math.round(Number(v)*100)+"%";}
function kv(key,value){return '<div class="kv"><span class="key">'+esc(key)+'</span><span class="value">'+esc(value??"Not supplied")+'</span></div>';}
function evidenceHtml(records){
 const rows=Array.isArray(records)?records:[];
 if(!rows.length)return '<p class="muted">No evidence records supplied.</p>';
 return rows.map(record=>{
  const item=record&&typeof record==="object"&&!Array.isArray(record)?record:{value:record};
  const details=item.details&&typeof item.details==="object"?item.details:
    (item.details!==undefined&&item.details!==null?{value:item.details}:{});
  const timestamp=item.observed_at||item.timestamp||"Time not supplied";
  const method=item.method||"Observation";
  const source=item.source||"Unknown source";
  const body=Object.keys(details).length
    ?'<pre class="evidence-details">'+esc(JSON.stringify(details,null,2))+'</pre>'
    :"";
  return '<article class="evidence"><strong>'+esc(method)+'</strong><p>'+
   esc(source)+' · '+esc(timestamp)+'</p>'+body+'</article>';
 }).join("");
}
function kindName(k){return ({host:"Host",network:"Network",subnet:"Subnet",gateway:"Gateway",interface:"Interface",device:"Device",service:"Service",port:"Port",domain:"Domain",finding:"Finding"})[k]||k;}
function attrs(n){return n.attributes||{};}
function deviceType(n){const a=attrs(n),raw=[a.device_type,a.deviceType,a.device_class,a.vendor,a.model,a.os,n.label].filter(Boolean).join(" ").toLowerCase();for(const [key,words] of [["router",["router","gateway"]],["switch",["switch"]],["firewall",["firewall","utm"]],["server",["server","nas","storage"]],["printer",["printer","print"]],["phone",["phone","mobile","smartphone","voip"]],["access_point",["access point","access-point","wireless ap","wifi ap"]],["camera",["camera","cctv"]],["workstation",["desktop","workstation","laptop","pc"]]])if(words.some(w=>raw.includes(w)))return key;return n.kind==="gateway"?"router":n.kind==="device"?"device":n.kind==="host"?"workstation":n.kind;}
const DEVICE_GLYPHS={router:"◇",switch:"▦",firewall:"⬡",server:"▤",printer:"▧",phone:"▯",access_point:"◉",camera:"◍",workstation:"▣",device:"◆",gateway:"◇",host:"▣",network:"◎",subnet:"◌",interface:"⌁",service:"⚙",port:"⊙",domain:"◎",unknown:"?"};
function networkGroup(n){const a=attrs(n),links=adj.get(n.id)||[],parent=links.map(x=>nodeById.get(x.other)).find(x=>x&&["subnet","network","gateway"].includes(x.kind));const vlan=a.vlan??a.vlan_id??a.vlanId??a.dot1q_vlan;const subnet=a.subnet??a.cidr??a.network;const gateway=a.gateway??a.default_gateway;return String(vlan!==undefined&&vlan!==null&&vlan!==""?"VLAN "+vlan:subnet||gateway||parent?.label||"Unassigned network");}
function parentLabel(n){const parent=(adj.get(n.id)||[]).map(link=>nodeById.get(link.other)).find(candidate=>candidate&&["network","subnet","gateway","interface","host","device"].includes(candidate.kind)&&candidate.id!==n.id);return parent?.label||networkGroup(n);}
function layerOf(n){return ["network","subnet","gateway","interface"].includes(n.kind)?"network":["service","port"].includes(n.kind)?"services":n.kind==="finding"?"security":"assets";}
function visibleLayer(n){const layer=$("layerFilter")?.value||"all";return layer==="all"||layer===layerOf(n);}
let currentLayout="layered";
function makePositions(mode=currentLayout){
 const tier={network:0,subnet:0,gateway:1,interface:1,host:2,device:2,domain:2,unknown:2,service:3,port:3,finding:4};
 const result=new Map(),groups=new Map();
 for(const node of nodes){const key=mode==="clustered"?networkGroup(node):String(tier[node.kind]??2);if(!groups.has(key))groups.set(key,[]);groups.get(key).push(node);}
 const ordered=[...groups.entries()].sort((a,b)=>String(a[0]).localeCompare(String(b[0])));
 if(mode==="force"){
  if(nodes.length<=1200){
   const count=nodes.length,byId=new Map(nodes.map((node,index)=>[node.id,index]));
   const positions=nodes.map((node,index)=>{const angle=index*2.399963229728653,r=2+Math.sqrt(index+1)*.8;return{x:Math.cos(angle)*r,y:((tier[node.kind]??2)-2)*1.3,z:Math.sin(angle)*r};});
   const links=edges.map(edge=>[byId.get(edge.source),byId.get(edge.target)]).filter(pair=>pair[0]!==undefined&&pair[1]!==undefined);
   const ideal=Math.sqrt((Math.max(16,Math.sqrt(count)*5)**2)/Math.max(1,count));
   for(let iteration=0;iteration<40;iteration++){
    const forces=positions.map(()=>({x:0,y:0,z:0}));
    for(let a=0;a<count;a++)for(let b=a+1;b<count;b++){
     const dx=positions[a].x-positions[b].x,dy=positions[a].y-positions[b].y,dz=positions[a].z-positions[b].z,distance=Math.max(.08,Math.hypot(dx,dy,dz)),strength=(ideal*ideal)/distance;
     const fx=dx/distance*strength,fy=dy/distance*strength,fz=dz/distance*strength;
     forces[a].x+=fx;forces[a].y+=fy;forces[a].z+=fz;forces[b].x-=fx;forces[b].y-=fy;forces[b].z-=fz;
    }
    for(const [a,b] of links){
     const dx=positions[b].x-positions[a].x,dy=positions[b].y-positions[a].y,dz=positions[b].z-positions[a].z,distance=Math.max(.08,Math.hypot(dx,dy,dz)),strength=(distance-ideal)*.075;
     const fx=dx/distance*strength,fy=dy/distance*strength,fz=dz/distance*strength;
     forces[a].x+=fx;forces[a].y+=fy;forces[a].z+=fz;forces[b].x-=fx;forces[b].y-=fy;forces[b].z-=fz;
    }
    const cooling=.16*(1-iteration/44);
    for(let index=0;index<count;index++){const force=forces[index],magnitude=Math.max(1,Math.hypot(force.x,force.y,force.z)),step=Math.min(cooling,magnitude);positions[index].x+=force.x/magnitude*step;positions[index].y+=force.y/magnitude*step;positions[index].z+=force.z/magnitude*step;}
   }
   positions.forEach((position,index)=>result.set(nodes[index].id,{...position,phase:(hash(nodes[index].id)%628)/100}));
  }else{
   const fallback=makePositions("clustered");
   fallback.forEach((position,index)=>result.set(nodes[index].id,position));
  }
  return nodes.map(node=>result.get(node.id)||{x:0,y:0,z:0,phase:0});
 }
 ordered.forEach(([group,items],groupIndex)=>{
  items.sort((a,b)=>a.label.localeCompare(b.label)||a.id.localeCompare(b.id));
  const cols=Math.max(1,Math.ceil(Math.sqrt(items.length))),rows=Math.ceil(items.length/cols),width=Math.max(5,cols*2.7),offset=(groupIndex-(ordered.length-1)/2)*width;
  items.forEach((node,index)=>{
   const row=Math.floor(index/cols),col=index%cols;
   let x=offset+(col-(Math.min(cols,items.length)-1)/2)*2.5,z=(row-(rows-1)/2)*2.5,y=mode==="clustered"?((hash(String(group))%7)-3)*1.4:((tier[node.kind]??2)-2)*3.2;
   if(mode==="radial"){const angle=(index/Math.max(1,items.length))*Math.PI*2,r=2.4+Math.sqrt(items.length)*.48;x=offset+Math.cos(angle)*r;z=Math.sin(angle)*r;}
   result.set(node.id,{x,y,z,phase:(hash(node.id)%628)/100});
  });
 });
 return nodes.map(node=>result.get(node.id)||{x:0,y:0,z:0,phase:0});
}function hash(s){let h=2166136261;for(let i=0;i<s.length;i++){h^=s.charCodeAt(i);h=Math.imul(h,16777619);}return h>>>0;}
function rotate(p){let cy=Math.cos(rotationY),sy=Math.sin(rotationY),cx=Math.cos(rotationX),sx=Math.sin(rotationX);let x=p.x*cy-p.z*sy,z=p.x*sy+p.z*cy,y=p.y*cx-z*sx;z=p.y*sx+z*cx;return{x,y,z};}
function project(p,w,h){const q=rotate(p),f= Math.min(w,h)*.82*zoom,depth=12+q.z;const scale=f/Math.max(3,depth);return{x:w/2+panX+q.x*scale,y:h/2+panY-q.y*scale,scale,z:q.z};}
function resize(){const rect=canvas.getBoundingClientRect(),dpr=Math.min(window.devicePixelRatio||1,2),w=Math.max(1,Math.floor(rect.width*dpr)),h=Math.max(1,Math.floor(rect.height*dpr));if(canvas.width!==w||canvas.height!==h){canvas.width=w;canvas.height=h;ctx.setTransform(dpr,0,0,dpr,0,0);}lastSize=[rect.width,rect.height];draw();drawMinimap();}
function visibleNode(n){const q=$("search").value.trim().toLowerCase(),k=$("kindFilter").value,c=$("classFilter").value,zone=$("zoneFilter")?.value||"all",risk=$("riskFilter")?.value||"all",port=$("portFilter")?.value.trim()||"",protocol=$("protocolFilter")?.value||"all";const nodeRisk=riskForNode(n.id).score;const linked=services.filter(service=>[n.identity,n.attributes?.address,n.attributes?.ip,...(Array.isArray(n.attributes?.addresses)?n.attributes.addresses:[])].some(value=>value&&String(value)===String(service.address||service.target||service.host||"")));const portMatch=!port||linked.some(service=>String(service.port)===port)||String(n.attributes?.port||"")===port;const protocolMatch=protocol==="all"||linked.some(service=>String(service.transport||service.protocol||"tcp").toLowerCase()===protocol)||trafficFlows.some(flow=>([n.identity,n.attributes?.address,n.attributes?.ip,...(Array.isArray(n.attributes?.addresses)?n.attributes.addresses:[])].some(value=>String(value||"")===String(flow.source||flow.src||""))||[n.identity,n.attributes?.address,n.attributes?.ip,...(Array.isArray(n.attributes?.addresses)?n.attributes.addresses:[])].some(value=>String(value||"")===String(flow.destination||flow.dst||"")))&&String(flow.protocol||"").toLowerCase()===protocol);return visibleLayer(n)&&(k==="all"||n.kind===k)&&(c==="all"||n.classification===c)&&(zone==="all"||networkGroup(n)===zone)&&(risk==="all"||(risk==="high"&&nodeRisk>=75)||(risk==="medium"&&nodeRisk>=50&&nodeRisk<75)||(risk==="low"&&nodeRisk>0&&nodeRisk<50)||(risk==="none"&&nodeRisk===0))&&portMatch&&protocolMatch&&(!q||[n.label,n.id,n.identity,n.kind,JSON.stringify(n.attributes)].join(" ").toLowerCase().includes(q));}
function drawDeviceMark(x,y,r,type,color,active){ctx.save();ctx.translate(x,y);ctx.strokeStyle=active?"#e9fbff":color;ctx.fillStyle="#0a1420";ctx.lineWidth=1.35;ctx.shadowColor=color;ctx.shadowBlur=active?8:3;const box=(w,h)=>{ctx.beginPath();ctx.rect(-w/2,-h/2,w,h);ctx.fill();ctx.stroke();};if(type==="router"||type==="gateway"){ctx.beginPath();ctx.moveTo(0,-r);ctx.lineTo(r,0);ctx.lineTo(0,r);ctx.lineTo(-r,0);ctx.closePath();ctx.fill();ctx.stroke();ctx.beginPath();ctx.moveTo(-r*.45,0);ctx.lineTo(r*.45,0);ctx.moveTo(0,-r*.45);ctx.lineTo(0,r*.45);ctx.stroke();}else if(type==="switch"){box(r*1.65,r*1.35);for(let row=-1;row<=1;row++)for(let col=-2;col<=2;col++){ctx.beginPath();ctx.arc(col*r*.25,row*r*.3,Math.max(1,r*.07),0,Math.PI*2);ctx.fillStyle=color;ctx.fill();}}else if(type==="server"){for(let j=-1;j<=1;j++){ctx.beginPath();ctx.rect(-r*.72,j*r*.48-r*.2,r*1.44,r*.38);ctx.fill();ctx.stroke();ctx.beginPath();ctx.arc(r*.48,j*r*.48,Math.max(1,r*.06),0,Math.PI*2);ctx.fillStyle=color;ctx.fill();}}else if(type==="firewall"){ctx.beginPath();for(let j=0;j<6;j++){const ang=Math.PI/3*j-Math.PI/6,px=Math.cos(ang)*r,py=Math.sin(ang)*r;j?ctx.lineTo(px,py):ctx.moveTo(px,py);}ctx.closePath();ctx.fill();ctx.stroke();ctx.beginPath();ctx.moveTo(-r*.55,0);ctx.lineTo(r*.55,0);ctx.moveTo(0,-r*.55);ctx.lineTo(0,r*.55);ctx.stroke();}else if(type==="printer"){box(r*1.7,r*1.1);ctx.beginPath();ctx.rect(-r*.48,-r*.95,r*.96,r*.55);ctx.stroke();ctx.beginPath();ctx.moveTo(-r*.45,r*.25);ctx.lineTo(r*.45,r*.25);ctx.stroke();}else if(type==="phone"){ctx.beginPath();ctx.roundRect(-r*.48,-r,r*.96,r*2,r*.22);ctx.fill();ctx.stroke();ctx.beginPath();ctx.arc(0,r*.72,r*.07,0,Math.PI*2);ctx.stroke();}else if(type==="access_point"){ctx.beginPath();ctx.arc(0,0,r*.3,0,Math.PI*2);ctx.stroke();ctx.beginPath();ctx.arc(0,0,r*.75,Math.PI*1.15,Math.PI*1.85);ctx.stroke();ctx.beginPath();ctx.arc(0,0,r*.75,Math.PI*.15,Math.PI*.85);ctx.stroke();}else if(type==="camera"){ctx.beginPath();ctx.rect(-r*.85,-r*.5,r*1.25,r);ctx.fill();ctx.stroke();ctx.beginPath();ctx.moveTo(r*.4,-r*.3);ctx.lineTo(r,r*.0);ctx.lineTo(r*.4,r*.3);ctx.stroke();}else{box(r*1.35,r*1.35);ctx.beginPath();ctx.arc(0,0,r*.22,0,Math.PI*2);ctx.stroke();}ctx.restore();}
function drawTrafficFlows(projectedById,visible){const now=performance.now()/1000;for(let index=0;index<trafficFlows.length;index++){const flow=trafficFlows[index],src=String(flow.source||flow.src||""),dst=String(flow.destination||flow.dst||""),source=nodes.find(n=>[n.identity,n.attributes?.address,n.attributes?.ip,...(Array.isArray(n.attributes?.addresses)?n.attributes.addresses:[]),n.label].some(v=>String(v||"")===src)),target=nodes.find(n=>[n.identity,n.attributes?.address,n.attributes?.ip,...(Array.isArray(n.attributes?.addresses)?n.attributes.addresses:[]),n.label].some(v=>String(v||"")===dst));if(!source||!target||!visible.has(source.id)||!visible.has(target.id))continue;const a=projectedById.get(source.id),b=projectedById.get(target.id);if(!a||!b)continue;const width=Math.max(1,Math.min(5,1+Math.log10(Math.max(1,Number(flow.bytes||flow.bytes_total||1)))/2)),dx=b.x-a.x,dy=b.y-a.y,mx=(a.x+b.x)/2,my=(a.y+b.y)/2,protocol=String(flow.protocol||"unknown").toLowerCase(),color=protocol==="udp"?"#b99aff":protocol==="icmp"?"#f2bd66":"#62d8ef";ctx.save();ctx.strokeStyle=color;ctx.fillStyle=color;ctx.globalAlpha=.72;ctx.lineWidth=width;ctx.setLineDash([6,4]);ctx.beginPath();ctx.moveTo(a.x,a.y);ctx.lineTo(b.x,b.y);ctx.stroke();ctx.setLineDash([]);ctx.translate(mx,my);ctx.rotate(Math.atan2(dy,dx));ctx.beginPath();ctx.moveTo(8,0);ctx.lineTo(-5,-4);ctx.lineTo(-5,4);ctx.closePath();ctx.fill();ctx.restore();const t=(now*.32+index*.137)%1,px=a.x+dx*t,py=a.y+dy*t;ctx.save();ctx.shadowColor=color;ctx.shadowBlur=9;ctx.fillStyle="#f5fbff";ctx.beginPath();ctx.arc(px,py,Math.max(2.2,width*.7),0,Math.PI*2);ctx.fill();ctx.restore();}}
function historyStatus(id){const contains=list=>(list||[]).some(item=>(typeof item==="string"?item:item?.id)===id);if(contains(history.added_nodes||history.added))return "added";if(contains(history.changed_nodes||history.changed))return "changed";return "";}
function riskForNode(id){
 const weights={critical:100,high:75,medium:50,low:25,info:10,unknown:0};
 let score=0,level="none";
 for(const finding of findings){
  if(!(finding.entities||[]).includes(id))continue;
  const severity=String(finding.severity||"unknown").toLowerCase();
  const raw=Number(finding.risk_score);
  const hasScore=finding.risk_score!==null&&finding.risk_score!==undefined&&finding.risk_score!==""&&Number.isFinite(raw)&&raw>0;
  const candidate=hasScore?Math.max(0,Math.min(100,raw)):weights[severity]??0;
  if(candidate>score){score=candidate;level=severity;}
 }
 return {score,level,color:score>=75?"#ff6e79":score>=50?"#f2bd66":score>=25?"#91a9ff":score>0?"#8da4ba":""};
}
function drawMinimap(){const map=$("minimap");if(!map)return;const mini=map.getContext("2d");if(!mini)return;const w=map.width,h=map.height;mini.clearRect(0,0,w,h);mini.fillStyle="#0b121b";mini.fillRect(0,0,w,h);mini.strokeStyle="#26384b";mini.strokeRect(.5,.5,w-1,h-1);if(!points.length){mini.fillStyle="#91a1b5";mini.font="10px system-ui";mini.fillText("No topology",8,18);return;}const xs=points.map(p=>p.x),zs=points.map(p=>p.z),minX=Math.min(...xs),maxX=Math.max(...xs),minZ=Math.min(...zs),maxZ=Math.max(...zs),spanX=Math.max(1,maxX-minX),spanZ=Math.max(1,maxZ-minZ),scale=Math.min((w-20)/spanX,(h-20)/spanZ);mini.fillStyle="#62d8ef";for(let i=0;i<points.length;i++){const node=nodes[i];if(!node||!visibleNode(node))continue;mini.fillStyle=COLORS[node.kind]||COLORS.unknown;const x=10+(points[i].x-minX)*scale,y=10+(points[i].z-minZ)*scale;mini.fillRect(x-1.5,y-1.5,3,3);}mini.strokeStyle="#f2bd66";mini.lineWidth=1;mini.strokeRect(Math.max(2,w/2-12),Math.max(2,h/2-9),24,18);}
$("minimap").addEventListener("click",event=>{if(!points.length)return;const rect=$("minimap").getBoundingClientRect(),x=(event.clientX-rect.left)/rect.width*$("minimap").width,y=(event.clientY-rect.top)/rect.height*$("minimap").height,xs=points.map(point=>point.x),zs=points.map(point=>point.z),minX=Math.min(...xs),maxX=Math.max(...xs),minZ=Math.min(...zs),maxZ=Math.max(...zs),scale=Math.min(($("minimap").width-20)/Math.max(1,maxX-minX),($("minimap").height-20)/Math.max(1,maxZ-minZ));let nearest=-1,distance=Infinity;for(let i=0;i<points.length;i++){if(!visibleNode(nodes[i]))continue;const px=10+(points[i].x-minX)*scale,py=10+(points[i].z-minZ)*scale,d=Math.hypot(px-x,py-y);if(d<distance){distance=d;nearest=i;}}if(nearest>=0){const target=project(points[nearest],lastSize[0],lastSize[1]);panX+=lastSize[0]/2-target.x;panY+=lastSize[1]/2-target.y;draw();drawMinimap();}});
function draw(){const w=lastSize[0]||canvas.clientWidth,h=lastSize[1]||canvas.clientHeight;if(!w||!h)return;ctx.clearRect(0,0,w,h);ctx.save();ctx.globalAlpha=.16;ctx.strokeStyle=UI_COLORS.grid;ctx.lineWidth=1;for(let i=-5;i<=5;i++){const a=project({x:i*1.7,y:-4,z:-4},w,h),b=project({x:i*1.7,y:-4,z:4},w,h),c=project({x:-8.5,y:-4,z:i*1.7},w,h),d=project({x:8.5,y:-4,z:i*1.7},w,h);ctx.beginPath();ctx.moveTo(a.x,a.y);ctx.lineTo(b.x,b.y);ctx.stroke();ctx.beginPath();ctx.moveTo(c.x,c.y);ctx.lineTo(d.x,d.y);ctx.stroke();}ctx.restore();
projected=points.map((p,i)=>({...project(p,w,h),i,node:nodes[i]}));const projectedById=new Map(projected.map(p=>[p.node.id,p]));const visible=new Set(projected.filter(p=>visibleNode(p.node)).map(p=>p.node.id));
if(showZones){const zoneGroups=new Map();for(const p of projected){if(!visible.has(p.node.id)||!["host","device","interface","gateway"].includes(p.node.kind))continue;const key=networkGroup(p.node);if(!zoneGroups.has(key))zoneGroups.set(key,[]);zoneGroups.get(key).push(p);}let zoneIndex=0;for(const [zone,items] of zoneGroups){if(items.length<2)continue;const xs=items.map(p=>p.x),ys=items.map(p=>p.y),left=Math.min(...xs)-24,right=Math.max(...xs)+24,top=Math.min(...ys)-24,bottom=Math.max(...ys)+24;ctx.save();ctx.fillStyle=zoneIndex%2?"rgba(108,156,255,.035)":"rgba(98,216,239,.035)";ctx.strokeStyle=zoneIndex%2?"rgba(108,156,255,.25)":"rgba(98,216,239,.25)";ctx.setLineDash([5,5]);ctx.beginPath();ctx.rect(left,top,right-left,bottom-top);ctx.fill();ctx.stroke();ctx.setLineDash([]);ctx.fillStyle="#829bb1";ctx.font="10px system-ui";ctx.fillText(zone,left+7,top+14);ctx.restore();zoneIndex++;}}
if(showEdges){const now=performance.now()/1000;for(let edgeIndex=0;edgeIndex<edges.length;edgeIndex++){const e=edges[edgeIndex];if(!visible.has(e.source)||!visible.has(e.target))continue;const a=projectedById.get(e.source),b=projectedById.get(e.target);if(!a||!b)continue;const isSelected=selected&&(selected.id===e.id||selected.id===e.source||selected.id===e.target);const bend=((hash(e.id)%9)-4)*4,midX=(a.x+b.x)/2-(b.y-a.y)*bend/80,midY=(a.y+b.y)/2+(b.x-a.x)*bend/80;ctx.beginPath();ctx.moveTo(a.x,a.y);ctx.quadraticCurveTo(midX,midY,b.x,b.y);ctx.strokeStyle=isSelected?UI_COLORS.focus:e.classification==="inferred"?"rgba("+UI_COLORS.inferredRgb+",.32)":UI_COLORS.edgeObserved;ctx.lineWidth=isSelected?2:1;ctx.setLineDash(e.classification==="inferred"?[4,5]:[]);ctx.stroke();ctx.setLineDash([]);if(signalsEnabled&&e.classification==="observed"){const t=(now*.22+(edgeIndex*.173))%1,px=a.x+(b.x-a.x)*t,py=a.y+(b.y-a.y)*t;ctx.beginPath();ctx.arc(px,py,isSelected?3.5:2.2,0,Math.PI*2);ctx.fillStyle=isSelected?"#e9fbff":UI_COLORS.observed;ctx.globalAlpha=.85;ctx.fill();ctx.globalAlpha=1;}}}
drawTrafficFlows(projectedById,visible);projected.sort((a,b)=>a.z-b.z);for(const p of projected){const n=p.node;if(!visible.has(n.id))continue;const radius=Math.max(3.2,Math.min(11,5.2*p.scale/40));const color=COLORS[n.kind]||COLORS.unknown,active=selected?.id===n.id,hot=hovered===n.id;ctx.beginPath();ctx.arc(p.x,p.y,radius+(active?3:hot?2:0),0,Math.PI*2);const sphere=ctx.createRadialGradient(p.x-radius*.38,p.y-radius*.42,Math.max(.5,radius*.08),p.x,p.y,radius*1.45);sphere.addColorStop(0,"#ffffff");sphere.addColorStop(.18,color);sphere.addColorStop(1,"#07111d");ctx.fillStyle=sphere;ctx.globalAlpha=n.classification==="inferred"?.76:.96;ctx.shadowColor=color;ctx.shadowBlur=active?14:hot?9:4;ctx.fill();ctx.shadowBlur=0;ctx.globalAlpha=1;if(["device","host","gateway"].includes(n.kind))drawDeviceMark(p.x,p.y,radius,deviceType(n),color,active);const historyMark=historyStatus(n.id),risk=riskForNode(n.id);if(historyMark||risk.score>0){ctx.beginPath();ctx.arc(p.x,p.y,radius+8,0,Math.PI*2);ctx.strokeStyle=risk.score>0?risk.color:historyMark==="added"?UI_COLORS.observed:UI_COLORS.historical;ctx.lineWidth=risk.score>=75?3:risk.score>=50?2.5:1.8;if(risk.score>0&&risk.score<50)ctx.setLineDash([3,3]);ctx.stroke();ctx.setLineDash([]);}if(investigationPath.includes(n.id)){ctx.beginPath();ctx.arc(p.x,p.y,radius+12,0,Math.PI*2);ctx.strokeStyle="#62d8ef";ctx.lineWidth=2;ctx.stroke();}if(n.classification==="inferred"){ctx.strokeStyle=UI_COLORS.inferred;ctx.setLineDash([2,2]);ctx.lineWidth=1.2;ctx.stroke();ctx.setLineDash([]);}if(active||hot){ctx.beginPath();ctx.arc(p.x,p.y,radius+6,0,Math.PI*2);ctx.strokeStyle=active?"#e9fbff":"#9ab8cb";ctx.lineWidth=1.3;ctx.stroke();}if(showLabels&&(radius>3.5||active||hot)){ctx.font=(active?"600 ":"500 ")+"11px system-ui";ctx.fillStyle=active?"#fff":"#b9c9d8";ctx.shadowColor="#07101a";ctx.shadowBlur=5;ctx.fillText(n.label.slice(0,28),p.x+radius+5,p.y+4);ctx.shadowBlur=0;}}
if(!nodes.length){ctx.fillStyle="#91a1b5";ctx.textAlign="center";ctx.font="14px system-ui";ctx.fillText("No topology entities in this snapshot",w/2,h/2);ctx.textAlign="start";}}
$("inventoryToggle").addEventListener("click",()=>{$("left").classList.toggle("mobile-open");$("right").classList.remove("mobile-open");});$("inspectorToggle").addEventListener("click",()=>{$("right").classList.toggle("mobile-open");$("left").classList.remove("mobile-open");});
function init(){points=makePositions();$("snapshot").textContent=activeTopology.snapshot_id+" · schema "+(activeTopology.topology_schema?.version||"unknown");$("stageSub").textContent=nodes.length+" entities · "+edges.length+" relationships · "+findings.length+" findings";$("findingTabCount").textContent=findings.length?"("+findings.length+")":"";const kinds=[...new Set(nodes.map(n=>n.kind))].sort();for(const k of kinds){const o=document.createElement("option");o.value=k;o.textContent=kindName(k);$("kindFilter").append(o);}const zones=[...new Set(nodes.map(networkGroup))].sort();for(const zone of zones){const o=document.createElement("option");o.value=zone;o.textContent=zone;$("zoneFilter").append(o);}renderInventory();renderFindings();renderTraffic();renderHistory();renderPhases();renderOverview();resize();connectDiscoveryStream();window.addEventListener("resize",resize);$("layoutMode").addEventListener("change",e=>{currentLayout=e.target.value;points=makePositions(currentLayout);fitView();});$("fitView").addEventListener("click",fitView);$("signalToggle").addEventListener("click",()=>{signalsEnabled=!signalsEnabled;$("signalToggle").textContent="Signals: "+(signalsEnabled?"on":"off");$("signalToggle").setAttribute("aria-pressed",String(signalsEnabled));if(signalsEnabled&&hasObservedSignals)animateSignals();draw();});if(signalsEnabled&&(hasObservedSignals||trafficFlows.length))animateSignals();}
function renderInventory(){const list=$("inventory");list.replaceChildren();const visible=nodes.filter(visibleNode).sort((a,b)=>networkGroup(a).localeCompare(networkGroup(b))||a.kind.localeCompare(b.kind)||a.label.localeCompare(b.label));const groups=new Map();for(const n of visible){const key=["host","device","interface","gateway"].includes(n.kind)?networkGroup(n):kindName(n.kind)+" inventory";if(!groups.has(key))groups.set(key,[]);groups.get(key).push(n);}for(const [group,items] of groups){const section=document.createElement("details");section.className="inventory-group";section.open=true;const heading=document.createElement("summary");heading.className="tree-group";heading.textContent=group+" · "+items.length;section.append(heading);for(const n of items){const type=deviceType(n),button=document.createElement("button");button.className="item"+(selected?.id===n.id?" active":"")+(investigationPath.includes(n.id)?" path-active":"");button.type="button";button.setAttribute("aria-label",n.label+" "+kindName(n.kind)+" "+n.classification);button.innerHTML='<span class="device-shape" title="'+esc(type)+'">'+esc(DEVICE_GLYPHS[type]||GLYPHS[n.kind]||"?")+'</span><span class="item-main"><span class="item-name">'+esc(n.label)+'</span><span class="item-sub">'+esc(kindName(n.kind))+" · "+esc(type)+" · "+esc(networkGroup(n))+" · "+esc(n.id.slice(0,9))+'</span></span><span class="pill '+esc(n.classification)+'">'+esc(n.classification)+'</span>';button.addEventListener("click",()=>select(n));section.append(button);}list.append(section);}$("inventoryCount").textContent=visible.length+" of "+nodes.length+" entities · "+edges.length+" relationships · "+groups.size+" collapsible groups";}function select(item){
 selected=item;
 renderInventory();
 draw();
 showTab("details");
 if(window.matchMedia("(max-width: 820px)").matches){
  $("right").classList.add("mobile-open");
  $("left").classList.remove("mobile-open");
 }
 const details=$("detailsPane");
 if(item.type==="edge"){
  const source=nodeById.get(item.source),target=nodeById.get(item.target);
  details.innerHTML='<div class="eyebrow">Relationship</div><div class="panel-title">'+
   esc(item.relationship)+'</div>'+kv("Classification",item.classification)+
   kv("Confidence",confidence(item.confidence))+kv("Source",source?.label||item.source)+
   kv("Target",target?.label||item.target)+kv("Relationship ID",item.id)+
   '<div class="section"><h3>Evidence provenance</h3>'+evidenceHtml(item.evidence)+'</div>';
 }else{
  const connected=(adj.get(item.id)||[]).map(link=>{
   const node=nodeById.get(link.other);
   return '<button class="item" data-related="'+esc(link.other)+'"><span class="glyph">'+
    esc(GLYPHS[node?.kind]||"?")+'</span><span class="item-main"><span class="item-name">'+
    esc(node?.label||link.other)+'</span><span class="item-sub">'+esc(link.edge.relationship)+
    ' · '+esc(link.edge.classification)+'</span></span></button>';
  }).join("")||'<div class="muted">No connected entities.</div>';
  details.innerHTML='<div class="node-head"><div class="glyph">'+
   esc(GLYPHS[item.kind]||"?")+'</div><div><h2>'+esc(item.label)+
   '</h2><span class="pill '+esc(item.classification)+'">'+esc(item.classification)+
   '</span></div></div><div class="section"><h3>Identity & confidence</h3>'+
   kv("Entity type",kindName(item.kind))+kv("Confidence",confidence(item.confidence))+
   kv("Stable ID",item.id)+kv("Identity",item.identity)+
   kv("Relationships",(adj.get(item.id)||[]).length)+
   kv("Evidence records",(item.evidence||[]).length)+'</div><div class="section"><h3>Attributes</h3>'+
   Object.entries(item.attributes||{}).map(([key,value])=>
    kv(key,typeof value==="object"?JSON.stringify(value):value)).join("")+
   '</div><div class="section"><h3>Connected entities</h3>'+connected+
   '</div><div class="section"><h3>Evidence provenance</h3>'+
   evidenceHtml(item.evidence)+'</div>';
  const controls=document.createElement("div");
  controls.className="section";
  controls.innerHTML='<h3>Investigation path</h3><div class="toolbar-row">'+
   '<button id="pathSource">Set as source</button><button id="pathTarget">Trace to this asset</button>'+
   '</div><p class="muted">Choose a source asset, then select a destination to trace recorded topology relationships.</p>';
  details.append(controls);
  $("pathSource").addEventListener("click",()=>traceAction("source",item.id));
  $("pathTarget").addEventListener("click",()=>traceAction("target",item.id));
  const linked=services.filter(service=>
   [item.identity,item.attributes?.address,item.attributes?.ip,
    ...(Array.isArray(item.attributes?.addresses)?item.attributes.addresses:[])].some(value=>
      value&&String(value)===String(service.address||service.target||service.host||"")));
  if(linked.length){
   const section=document.createElement("div");
   section.className="section";
   section.innerHTML='<h3>Service exposure</h3>'+linked.map(service=>
    '<article class="evidence"><strong>'+esc(service.service||service.name||"Service")+
    ' · '+esc(service.port??"unknown port")+'/'+esc(service.transport||"tcp")+
    '</strong><p>'+esc(service.state||"state not supplied")+' · TLS '+
    esc(service.tls_version||service.tls?.version||"not supplied")+
    '</p><p>'+esc(service.fingerprint||service.banner||"No fingerprint supplied")+
    '</p></article>').join("");
   details.append(section);
  }
  details.querySelectorAll("[data-related]").forEach(button=>
   button.addEventListener("click",()=>{
    const node=nodeById.get(button.dataset.related);
    if(node)select(node);
   }));
 }
 renderEvidenceTimeline(item);
 $("announcer").textContent="Selected "+(item.label||item.relationship);
}
function renderFindings(){const p=$("findingsPane");if(!findings.length){p.innerHTML='<div class="empty-state">No intelligence findings were supplied with this snapshot.</div>';return;}p.innerHTML='<div class="eyebrow">Evidence-backed review queue</div><div class="panel-title">'+findings.length+' findings</div>'+findings.map(f=>'<article class="finding" tabindex="0" data-finding="'+esc(f.id)+'"><div class="finding-meta"><span class="severity '+esc(f.severity)+'">'+esc(f.severity)+'</span><span class="muted">'+esc(confidence(f.confidence))+' confidence</span><span class="muted">'+esc(f.classification||"unclassified")+'</span></div><div class="finding-title">'+esc(f.title)+'</div><div class="finding-desc">'+esc(f.description)+'</div></article>').join("");p.querySelectorAll("[data-finding]").forEach(el=>{const f=findings.find(x=>x.id===el.dataset.finding);const action=()=>{const n=nodeById.get(f.entities?.[0]);if(n)select(n);else{$("detailsPane").innerHTML='<div class="panel-title">'+esc(f.title)+'</div><p class="muted">'+esc(f.description)+'</p>'+kv("Severity",f.severity)+kv("Confidence",confidence(f.confidence))+kv("Classification",f.classification||"unclassified")+'<div class="section"><h3>Reasoning</h3>'+((f.reasons||[]).map(reason=>'<p>'+esc(reason)+'</p>').join("")||'<p class="muted">No additional reasoning supplied.</p>')+'</div><div class="section"><h3>Evidence</h3>'+evidenceHtml(f.evidence)+'</div>';showTab("details");}};el.addEventListener("click",action);el.addEventListener("keydown",e=>{if(e.key==="Enter"||e.key===" "){e.preventDefault();action();}});});}
function renderTraffic(){const p=$("trafficPane");if(!trafficFlows.length){p.innerHTML='<div class="eyebrow">Communication intelligence</div><div class="panel-title">Directional traffic playback</div><div class="empty-state">No packet or flow records were supplied. Import a flow report containing source, destination, protocol, timestamps and byte or packet counters to enable directional traffic visualization.</div>';return;}const totalBytes=trafficFlows.reduce((sum,f)=>sum+Math.max(0,Number(f.bytes||f.bytes_total||0)),0),totalPackets=trafficFlows.reduce((sum,f)=>sum+Math.max(0,Number(f.packets||f.packet_count||0)),0),protocols=[...new Set(trafficFlows.map(f=>String(f.protocol||"unknown").toLowerCase()))].sort();p.innerHTML='<div class="eyebrow">Captured communication evidence</div><div class="panel-title">Directional traffic playback</div><div class="metric-grid"><div class="metric"><b>'+trafficFlows.length+'</b><span>Flow records</span></div><div class="metric"><b>'+totalBytes.toLocaleString()+'</b><span>Bytes recorded</span></div><div class="metric"><b>'+totalPackets.toLocaleString()+'</b><span>Packets recorded</span></div><div class="metric"><b>'+protocols.length+'</b><span>Protocols</span></div></div><div class="section"><h3>Protocol distribution</h3>'+protocols.map(protocol=>kv(protocol,trafficFlows.filter(flow=>String(flow.protocol||"unknown").toLowerCase()===protocol).length+" flows")).join("")+'</div><div class="section"><h3>Flow records</h3>'+trafficFlows.slice(0,500).map(f=>'<article class="evidence"><strong>'+esc(f.source||f.src||"Unknown source")+' → '+esc(f.destination||f.dst||"Unknown destination")+'</strong><p>'+esc(f.protocol||"Protocol unknown")+' · '+esc(f.source_port??"—")+' → '+esc(f.destination_port??f.port??"—")+'</p><p>'+esc((Number(f.bytes||f.bytes_total||0)).toLocaleString())+' bytes · '+esc((Number(f.packets||f.packet_count||0)).toLocaleString())+' packets</p><p>'+esc(f.started_at||f.timestamp||"Start time not supplied")+' → '+esc(f.ended_at||"End time not supplied")+'</p></article>').join("")+'</div><p class="muted">Directional pulses replay the imported source-to-destination flow records. They are animated playback, not a live packet feed. Use capture again to collect a newer observation.</p>';}
function renderHistory(){const p=$("historyPane"),added=history.added_nodes||history.added||[],removed=history.removed_nodes||history.removed||[],changed=history.changed_nodes||history.changed||[],addedEdges=history.added_edges||[],removedEdges=history.removed_edges||[];let html='<div class="eyebrow">Snapshot navigation</div><div class="panel-title">Historical topology timeline</div>';if(historySnapshots.length){html+='<p class="muted">'+historySnapshots.length+' archived snapshots · select a point to load its actual topology into the 3D scene.</p><div class="toolbar-row"><button id="snapshotPrevious" type="button">Previous</button><button id="snapshotNext" type="button">Next</button><span id="snapshotPosition" class="muted"></span></div><input id="snapshotSlider" type="range" min="0" max="'+(historySnapshots.length-1)+'" value="'+activeSnapshotIndex+'" style="width:100%" aria-label="Historical snapshot timeline"><div id="snapshotTimelineLabel" class="evidence"></div>';}else html+='<div class="empty-state">No archived snapshots were supplied. Use the topology 3d command with --history-dir to load the local snapshot archive.</div>';html+='<div class="section"><h3>Current comparison evidence</h3><div class="metric-grid"><div class="metric"><b>'+added.length+'</b><span>Added assets</span></div><div class="metric"><b>'+removed.length+'</b><span>Not observed</span></div><div class="metric"><b>'+changed.length+'</b><span>Changed assets</span></div><div class="metric"><b>'+(addedEdges.length+removedEdges.length)+'</b><span>Changed links</span></div></div></div>';html+=[["Added assets",added],["Removed / not observed",removed],["Changed assets",changed],["Added relationships",addedEdges],["Removed relationships",removedEdges]].map(([label,rows])=>'<div class="section"><h3>'+label+'</h3>'+(rows.length?rows.slice(0,300).map(row=>'<article class="evidence compare-row" tabindex="0" data-compare-id="'+esc(typeof row==="string"?row:row.id||"")+'"><strong>'+esc(typeof row==="string"?row:row.label||row.id||row.relationship||"Change record")+'</strong><p>'+esc(typeof row==="string"?"Entity identifier":JSON.stringify(row.changes||row.details||row))+'</p></article>').join(""):'<p class="muted">No changes recorded.</p>')+'</div>').join("")+'<p class="muted">Removed means absent from the newer observation; it does not prove that an asset was deleted or is offline.</p>';p.innerHTML=html;if(historySnapshots.length){const slider=$("snapshotSlider"),update=()=>{const item=historySnapshots[activeSnapshotIndex],isHistorical=activeSnapshotIndex<historySnapshots.length-1;$("snapshotPosition").textContent=(activeSnapshotIndex+1)+" / "+historySnapshots.length;$("snapshotTimelineLabel").innerHTML='<strong>'+esc(item.topology.snapshot_id)+'</strong>'+(isHistorical?'<span class="pill historical">Historical snapshot</span>':'<span class="pill current">Latest snapshot</span>')+'<p>'+item.topology.nodes.length+' entities · '+item.topology.edges.length+' relationships</p>'+(item.diff?'<p>'+esc(JSON.stringify(item.diff.summary||{}))+'</p>':'<p>Baseline snapshot</p>');};slider.addEventListener("input",()=>{activeSnapshotIndex=Number(slider.value);update();});slider.addEventListener("change",()=>activateSnapshot(activeSnapshotIndex));$("snapshotPrevious").addEventListener("click",()=>{activeSnapshotIndex=Math.max(0,activeSnapshotIndex-1);slider.value=activeSnapshotIndex;update();activateSnapshot(activeSnapshotIndex);});$("snapshotNext").addEventListener("click",()=>{activeSnapshotIndex=Math.min(historySnapshots.length-1,activeSnapshotIndex+1);slider.value=activeSnapshotIndex;update();activateSnapshot(activeSnapshotIndex);});update();}p.querySelectorAll("[data-compare-id]").forEach(el=>{const open=()=>{const id=el.dataset.compareId,node=nodeById.get(id);if(node)select(node);else{$("detailsPane").innerHTML='<div class="eyebrow">Historical comparison record</div><div class="panel-title">'+esc(id||"Relationship change")+'</div><p class="muted">'+esc(el.querySelector("p")?.textContent||"No additional comparison detail.")+'</p>';showTab("details");}};el.addEventListener("click",open);el.addEventListener("keydown",event=>{if(event.key==="Enter"||event.key===" "){event.preventDefault();open();}});});}
function activateSnapshot(index){const item=historySnapshots[index];if(!item||!item.topology)return;activeTopology=item.topology;nodes=activeTopology.nodes||[];edges=activeTopology.edges||[];findings=Array.isArray(item.findings)?item.findings:[];services=Array.isArray(item.services)?item.services:[];trafficFlows=Array.isArray(item.traffic_flows)?item.traffic_flows:[];removedHistory=item.history?.removed_nodes||item.history?.removed||[];history=item.diff||{};selected=null;investigationPath=[];rebuildIndexes();points=makePositions(currentLayout);$("snapshot").textContent=activeTopology.snapshot_id+" · schema "+(activeTopology.topology_schema?.version||"unknown");$("stageSub").textContent=nodes.length+" entities · "+edges.length+" relationships · "+findings.length+" findings · historical snapshot";$("findingTabCount").textContent=findings.length?"("+findings.length+")":"";$("zoneFilter").replaceChildren(new Option("All network zones","all"));for(const zone of [...new Set(nodes.map(networkGroup))].sort())$("zoneFilter").append(new Option(zone,zone));$("kindFilter").replaceChildren(new Option("All entity types","all"));for(const kind of [...new Set(nodes.map(n=>n.kind))].sort())$("kindFilter").append(new Option(kindName(kind),kind));renderInventory();renderFindings();renderTraffic();renderOverview();renderHistory();draw();drawMinimap();fitView();showTab("history");}
function renderEvidenceTimeline(item){const records=Array.isArray(item.evidence)?item.evidence:[];const section=document.createElement("div");section.className="section";section.innerHTML='<h3>Evidence observation timeline</h3>'+(records.length?records.map((record,index)=>{const timestamp=record.observed_at||record.timestamp||record.details?.timestamp||record.details?.observed_at||"Time not supplied";return '<article class="evidence"><strong>'+esc(timestamp)+' · '+esc(record.method||"Observation")+'</strong><p>'+esc(record.source||"Unknown source")+'</p><p>'+esc(JSON.stringify(record.details||{}))+'</p></article>';}).join(""):'<p class="muted">No evidence timestamps or provenance records are attached to this entity.</p>');$("detailsPane").append(section);}
function shortestPath(start,end){if(!nodeById.has(start)||!nodeById.has(end))return[];const queue=[start],previous=new Map([[start,null]]);while(queue.length){const id=queue.shift();if(id===end)break;for(const link of adj.get(id)||[]){if(!previous.has(link.other)){previous.set(link.other,id);queue.push(link.other);}}}if(!previous.has(end))return[];const path=[];for(let at=end;at!==null;at=previous.get(at))path.push(at);return path.reverse();}
function traceAction(kind,id){if(kind==="source"){pathSource=id;pathTarget=null;investigationPath=[];showToast("Path source selected. Choose a destination asset.");}else{if(!pathSource){showToast("Choose a path source first.");return;}pathTarget=id;investigationPath=shortestPath(pathSource,pathTarget);showToast(investigationPath.length?"Path contains "+investigationPath.length+" entities.":"No recorded relationship path found.");}draw();renderInventory();if(investigationPath.length){$("detailsPane").innerHTML='<div class="eyebrow">Investigation path</div><div class="panel-title">Relationship trace</div>'+investigationPath.map((nodeId,index)=>{const n=nodeById.get(nodeId);return '<div class="path-step"><span class="glyph">'+esc(DEVICE_GLYPHS[deviceType(n)]||"?")+'</span><div><b>'+esc(n.label)+'</b><small>'+esc(kindName(n.kind))+' · '+(index+1)+' / '+investigationPath.length+'</small></div></div>';}).join("")+kv("Path length",investigationPath.length-1)+"<div class=\"toolbar-row\"><button id=\"clearPath\">Clear path</button></div>";$("clearPath").addEventListener("click",()=>{pathSource=null;pathTarget=null;investigationPath=[];draw();});showTab("details");}}
function showToast(message){const el=$("toast");el.textContent=message;el.classList.add("show");window.setTimeout(()=>el.classList.remove("show"),2200);}
function connectDiscoveryStream(){const endpoint=discoveryStatus.stream_url;if(typeof endpoint!=="string"||!endpoint)return;const streamLabel=discoveryStatus.stream_type==="traffic"?"Live traffic":"Live discovery";let url;try{url=new URL(endpoint,window.location.href);}catch(_error){return;}if(!["http:","https:"].includes(url.protocol)||(url.origin!==window.location.origin&&!(window.location.protocol==="file:"&&["127.0.0.1","localhost","[::1]"].includes(url.hostname)))||typeof EventSource==="undefined")return;const stream=new EventSource(url.href,{withCredentials:false});$("stageSub").textContent=streamLabel+" · connecting";stream.addEventListener("progress",event=>{try{const update=JSON.parse(event.data);Object.assign(discoveryStatus,update);$("stageSub").textContent="Live discovery · "+String(update.status||"running")+" · "+String(update.progress?.percent??update.percent??0)+"%";renderOverview();}catch(_error){$("stageSub").textContent="Live discovery · invalid progress event";}});stream.addEventListener("asset",event=>{
 try{
  const update=JSON.parse(event.data),incomingNodes=Array.isArray(update.nodes)?update.nodes:(update.node?[update.node]:[]);
  for(const node of incomingNodes){
   if(!node||typeof node.id!=="string"||!/^([a-z][a-z0-9_-]{0,31}):[a-f0-9]{24}$/.test(node.id)||nodeById.has(node.id)||!["network","subnet","host","interface","service","port","domain","gateway","device","finding","unknown"].includes(node.kind)||!["observed","inferred","unidentified"].includes(node.classification)||typeof node.label!=="string"||!node.label||!Array.isArray(node.evidence)||(node.classification==="observed"&&!node.evidence.length))continue;
   nodes.push(node);nodeById.set(node.id,node);adj.set(node.id,[]);
  }
  for(const edge of Array.isArray(update.edges)?update.edges:[]){
   if(!edge||typeof edge.id!=="string"||!/^([a-z][a-z0-9_-]{0,31}):[a-f0-9]{24}$/.test(edge.id)||!["observed","inferred"].includes(edge.classification)||typeof edge.relationship!=="string"||!Array.isArray(edge.evidence)||!nodeById.has(edge.source)||!nodeById.has(edge.target)||edges.some(existing=>existing.id===edge.id))continue;
   edges.push(edge);if(edge.classification==="observed")hasObservedSignals=true;adj.get(edge.source)?.push({edge,other:edge.target});adj.get(edge.target)?.push({edge,other:edge.source});
  }
  points=makePositions(currentLayout);renderInventory();renderOverview();draw();
  if(signalsEnabled&&hasObservedSignals)animateSignals();
  $("stageSub").textContent="Live discovery · "+nodes.length+" entities";
 }catch(_error){$("stageSub").textContent="Live discovery · asset event rejected";}
});
stream.addEventListener("traffic",event=>{
 try{
  const update=JSON.parse(event.data),rows=Array.isArray(update.flows)?update.flows:(update.flow?[update.flow]:[update]);
  let accepted=0;
  for(const row of rows){
   if(!row||typeof row!=="object"||Array.isArray(row))continue;
   const source=String(row.source||row.src||"").trim(),destination=String(row.destination||row.dst||"").trim();
   const protocol=String(row.protocol||row.proto||"").trim().toLowerCase();
   const bytes=Number(row.bytes??row.byte_count??0),packets=Number(row.packets??row.packet_count??0);
   if(!source||!destination||source.length>64||destination.length>64||!/^[0-9a-f:.]+$/i.test(source)||!/^[0-9a-f:.]+$/i.test(destination)||!protocol||protocol.length>24||!/^[a-z0-9_-]+$/.test(protocol)||!Number.isSafeInteger(bytes)||bytes<0||!Number.isSafeInteger(packets)||packets<0)continue;
   trafficFlows.push({...row,source,destination,protocol,bytes,packets});
   accepted++;
  }
  if(trafficFlows.length>20000)trafficFlows.splice(0,trafficFlows.length-20000);
  renderTraffic();draw();
  if(signalsEnabled&&trafficFlows.length)animateSignals();
  $("stageSub").textContent="Live traffic · "+trafficFlows.length+" flow records"+(accepted?" · "+accepted+" updated":"");
 }catch(_error){$("stageSub").textContent="Live traffic · invalid flow event";}
});
stream.addEventListener("complete",event=>{try{Object.assign(discoveryStatus,JSON.parse(event.data));}catch(_error){}stream.close();renderOverview();$("stageSub").textContent=(discoveryStatus.stream_type==="traffic"?"Traffic capture complete · ":"Discovery complete · ")+nodes.length+" entities";});stream.onerror=()=>{$("stageSub").textContent=streamLabel+" · connection interrupted";};}
function renderPhases(){const p=$("phasesPane");p.replaceChildren();if(!phaseReports.length){p.innerHTML='<div class="empty-state">No additional analysis reports were imported. Use the topology 3d command with repeatable --reports arguments.</div>';return;}const head=document.createElement("div");head.innerHTML='<div class="eyebrow">Unified analysis</div><div class="panel-title">'+phaseReports.length+' imported reports</div><p class="muted">Report data is displayed as inert JSON. Findings are also normalized into the shared evidence review queue.</p>';p.append(head);phaseReports.forEach((r,i)=>{const details=document.createElement("details");details.className="evidence";const summary=document.createElement("summary");summary.textContent=(r.source||"Imported report")+" · "+(r.schema||"unknown schema");const body=document.createElement("pre");body.style.whiteSpace="pre-wrap";body.style.overflowWrap="anywhere";body.textContent=JSON.stringify(r.data??r,null,2);details.append(summary,body);p.append(details);});}
function renderOverview(){const count=k=>nodes.filter(n=>n.kind===k).length,observed=nodes.filter(n=>n.classification==="observed").length,inferred=nodes.filter(n=>n.classification==="inferred").length,observedEdges=edges.filter(e=>e.classification==="observed").length,inferredEdges=edges.filter(e=>e.classification==="inferred").length,evidenceCount=[...nodes,...edges].reduce((sum,item)=>sum+(item.evidence?.length||0),0),critical=findings.filter(f=>["critical","high"].includes(String(f.severity).toLowerCase())).length,openServices=services.filter(service=>String(service.state||"").toLowerCase()==="open").length,tlsServices=services.filter(service=>service.tls_version||service.tls).length,unknown=count("unknown"),status=discoveryStatus.status||"No discovery report supplied",progress=Number(discoveryStatus.progress?.percent??discoveryStatus.progress??0),hostCount=Array.isArray(discoveryStatus.hosts)?discoveryStatus.hosts.length:Number(discoveryStatus.hosts??0);const severities=["critical","high","medium","low","info"].map(level=>[level,findings.filter(f=>String(f.severity).toLowerCase()===level).length]);$("overviewPane").innerHTML='<div class="eyebrow">Snapshot overview</div><div class="panel-title">Network security posture</div><div class="stats">'+[["Entities",nodes.length],["Relationships",edges.length],["Services",services.length],["Open services",openServices],["TLS records",tlsServices],["Findings",findings.length],["Critical / high",critical],["Evidence records",evidenceCount],["Observed entities",observed],["Inferred entities",inferred],["Observed links",observedEdges],["Inferred links",inferredEdges],["Unknown entities",unknown],["Traffic flows",trafficFlows.length]].map(([label,value])=>'<div class="stat"><b>'+Number(value).toLocaleString()+'</b><span>'+label+'</span></div>').join("")+'</div><div class="section"><h3>Discovery report status · imported snapshot</h3>'+kv("Status",status)+kv("Started",discoveryStatus.started_at||"Not supplied")+kv("Completed",discoveryStatus.completed_at||"Not supplied")+kv("Reported hosts",hostCount||"Not supplied")+(Number.isFinite(progress)&&progress>0?'<div class="status-bar"><i style="width:'+Math.max(0,Math.min(100,progress))+'%"></i></div>':'<p class="muted">This is report status, not a live scan connection. Generate a new report to refresh the snapshot.</p>')+'</div><div class="section"><h3>Entity distribution</h3>'+Object.keys(COLORS).filter(k=>count(k)).map(k=>kv(kindName(k),count(k))).join("")+'</div><div class="section"><h3>Security severity</h3>'+severities.map(([k,v])=>kv(k,v)).join("")+'</div><div class="section"><h3>Schema & provenance</h3>'+kv("Schema",activeTopology.topology_schema?.name)+kv("Version",activeTopology.topology_schema?.version)+kv("Snapshot",activeTopology.snapshot_id)+kv("Intelligence",activeTopology.metadata?.intelligence_version||"Not supplied")+'</div><div class="section"><h3>Evidence interpretation</h3><p class="muted">Observed records are backed by supplied evidence. Inferred entities and relationships remain hypotheses. Traffic arrows and security rings represent imported evidence, not live capture or proof of exploitability. A removed historical asset means it was not observed in the newer snapshot.</p></div>';}
function showTab(tab){activeTab=tab;for(const b of document.querySelectorAll("[data-tab]"))b.classList.toggle("active",b.dataset.tab===tab);for(const [id,p] of [["details","detailsPane"],["findings","findingsPane"],["traffic","trafficPane"],["history","historyPane"],["phases","phasesPane"],["overview","overviewPane"]])$(p).hidden=id!==tab;}
document.querySelectorAll("[data-tab]").forEach(b=>b.addEventListener("click",()=>showTab(b.dataset.tab)));
function hit(x,y){let best=null,dist=18;for(const p of projected){if(!visibleNode(p.node))continue;const d=Math.hypot(p.x-x,p.y-y);if(d<dist){dist=d;best=p.node;}}return best;}
function hitEdge(x,y){if(!showEdges)return null;let best=null,dist=7;const byId=new Map(projected.map(p=>[p.node.id,p]));for(const edge of edges){const a=byId.get(edge.source),b=byId.get(edge.target);if(!a||!b||!visibleNode(a.node)||!visibleNode(b.node))continue;const dx=b.x-a.x,dy=b.y-a.y,len=dx*dx+dy*dy;if(!len)continue;const t=Math.max(0,Math.min(1,((x-a.x)*dx+(y-a.y)*dy)/len));const d=Math.hypot(x-(a.x+t*dx),y-(a.y+t*dy));if(d<dist){dist=d;best={...edge,type:"edge"};}}return best;}
canvas.addEventListener("pointerdown",e=>{canvas.setPointerCapture(e.pointerId);drag={x:e.clientX,y:e.clientY,rx:rotationX,ry:rotationY,px:panX,py:panY,moved:false,shift:e.shiftKey||e.button===1};canvas.classList.add("dragging");});
canvas.addEventListener("pointermove",e=>{const r=canvas.getBoundingClientRect(),x=e.clientX-r.left,y=e.clientY-r.top;if(drag){const dx=e.clientX-drag.x,dy=e.clientY-drag.y;if(Math.abs(dx)+Math.abs(dy)>3)drag.moved=true;if(drag.shift){panX=drag.px+dx;panY=drag.py+dy;}else{rotationY=drag.ry+dx*.008;rotationX=Math.max(-1.45,Math.min(1.45,drag.rx+dy*.008));}draw();}else{const n=hit(x,y);hovered=n?.id||null;canvas.style.cursor=n?"pointer":"grab";draw();}});
canvas.addEventListener("pointerup",e=>{if(!drag)return;const wasMoved=drag.moved,shift=drag.shift;drag=null;canvas.classList.remove("dragging");if(!wasMoved&&!shift){const r=canvas.getBoundingClientRect(),x=e.clientX-r.left,y=e.clientY-r.top,n=hit(x,y),edge=n?null:hitEdge(x,y);if(n)select(n);else if(edge)select(edge);}});
canvas.addEventListener("pointercancel",()=>{drag=null;canvas.classList.remove("dragging");});
canvas.addEventListener("wheel",e=>{e.preventDefault();zoom=Math.max(.35,Math.min(3.5,zoom*(e.deltaY>0?.9:1.1)));draw();},{passive:false});
canvas.addEventListener("keydown",e=>{if(e.key==="+"||e.key==="="){zoom=Math.min(3.5,zoom*1.1);draw();}if(e.key==="-"){zoom=Math.max(.35,zoom*.9);draw();}if(e.key==="Escape"){selected=null;renderInventory();draw();$("detailsPane").innerHTML='<div class="empty-state">Selection cleared.</div>';$("right").classList.remove("mobile-open"); }});
function fitView(){if(!points.length){reset();return;}const xs=points.map(p=>p.x),ys=points.map(p=>p.y),zs=points.map(p=>p.z);const span=Math.max(8,Math.max(xs.reduce((a,b)=>Math.max(a,b),-Infinity)-xs.reduce((a,b)=>Math.min(a,b),Infinity),ys.reduce((a,b)=>Math.max(a,b),-Infinity)-ys.reduce((a,b)=>Math.min(a,b),Infinity),zs.reduce((a,b)=>Math.max(a,b),-Infinity)-zs.reduce((a,b)=>Math.min(a,b),Infinity)));zoom=Math.max(.35,Math.min(2.4,11/span));panX=0;panY=0;draw();drawMinimap();}
function reset(){rotationX=-.28;rotationY=.48;zoom=1;panX=0;panY=0;draw();drawMinimap();}
let signalFrame=0;
function animateSignals(){if(signalFrame)return;const tick=()=>{signalFrame=0;if(!signalsEnabled||(!showEdges&&!trafficFlows.length)||(!hasObservedSignals&&!trafficFlows.length))return;draw();signalFrame=requestAnimationFrame(tick);};signalFrame=requestAnimationFrame(tick);}
$("resetView").addEventListener("click",reset);$("toggleLabels").addEventListener("click",()=>{showLabels=!showLabels;$("toggleLabels").textContent="Labels: "+(showLabels?"on":"off");draw();});
$("showEdges").addEventListener("change",e=>{showEdges=e.target.checked;if(showEdges&&signalsEnabled&&hasObservedSignals)animateSignals();draw();});
for(const id of ["search","kindFilter","classFilter","layerFilter","zoneFilter","riskFilter","portFilter","protocolFilter"])$(id).addEventListener(id==="search"||id==="portFilter"?"input":"change",()=>{renderInventory();draw();drawMinimap();});$("showZones").addEventListener("change",e=>{showZones=e.target.checked;draw();});
$("exportJson").addEventListener("click",()=>download(JSON.stringify({...DATA,topology:activeTopology,findings,services,traffic_flows:trafficFlows},null,2),"spectrascan-topology-"+safeName(activeTopology.snapshot_id)+".json","application/json"));
$("exportPng").addEventListener("click",()=>{draw();const a=document.createElement("a");a.href=canvas.toDataURL("image/png");a.download="spectrascan-topology.png";a.click();});
$("fullscreen").addEventListener("click",()=>{if(!document.fullscreenElement)document.documentElement.requestFullscreen?.();else document.exitFullscreen?.();});
function safeName(s){return String(s||"snapshot").replace(/[^a-z0-9._-]+/gi,"_").slice(0,80)||"snapshot";}
function download(text,name,type){const blob=new Blob([text],{type}),url=URL.createObjectURL(blob),a=document.createElement("a");a.href=url;a.download=name;a.click();setTimeout(()=>URL.revokeObjectURL(url),1000);}
window.addEventListener("keydown",e=>{if(e.target instanceof HTMLInputElement||e.target instanceof HTMLSelectElement)return;if(e.key==="/"){e.preventDefault();$("search").focus();}if(e.key.toLowerCase()==="r")reset();if(e.key.toLowerCase()==="f")$("fullscreen").click();if(e.key==="Escape"&&document.fullscreenElement)document.exitFullscreen?.();});
init();
</script>
</body></html>'''

def _valid_confidence(value: Any) -> bool:
    if value is None:
        return True
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return False
    try:
        return math.isfinite(value) and 0 <= value <= 1
    except OverflowError:
        return False

def _normalize_payload(source: Any) -> dict[str, Any]:
    if isinstance(source, NetworkGraph):
        payload: Any = {"topology": source.to_dict()}
    elif hasattr(source, "to_dict") and callable(source.to_dict):
        payload = source.to_dict()
    else:
        payload = source
    if not isinstance(payload, Mapping):
        raise ValueError("viewer input must be a NetworkGraph, intelligence report, or mapping")
    payload = dict(payload)
    topology = payload.get("topology", payload)
    if not isinstance(topology, Mapping):
        raise ValueError("topology must be an object")
    schema = topology.get("topology_schema")
    if not isinstance(schema, Mapping) or schema.get("name") != TOPOLOGY_SCHEMA_NAME:
        raise ValueError("unsupported or missing topology schema name")
    if schema.get("version") != TOPOLOGY_SCHEMA_VERSION:
        raise ValueError("unsupported topology schema version")
    raw_nodes, raw_edges = topology.get("nodes"), topology.get("edges")
    if not isinstance(raw_nodes, list) or not isinstance(raw_edges, list):
        raise ValueError("topology nodes and edges must be arrays")
    if len(raw_nodes) > MAX_VIEWER_NODES or len(raw_edges) > MAX_VIEWER_EDGES:
        raise ValueError("topology exceeds viewer entity limits")
    if not isinstance(topology.get("snapshot_id"), str) or not topology["snapshot_id"].strip():
        raise ValueError("topology snapshot_id must be non-empty text")
    if not isinstance(topology.get("metadata", {}), Mapping):
        raise ValueError("topology metadata must be an object")
    allowed_kinds = {"network", "subnet", "host", "interface", "service", "port",
                     "domain", "gateway", "device", "finding", "unknown"}
    allowed_classes = {"observed", "inferred", "unidentified"}
    ids: set[str] = set()
    for node in raw_nodes:
        if not isinstance(node, Mapping) or not isinstance(node.get("id"), str):
            raise ValueError("each topology node must have a string ID")
        if not re.fullmatch(r"[a-z][a-z0-9_-]{0,31}:[a-f0-9]{24}", node["id"]):
            raise ValueError("topology node ID is not a canonical entity ID")
        if node["id"] in ids:
            raise ValueError("topology contains duplicate node IDs")
        if node.get("kind") not in allowed_kinds or node.get("classification") not in allowed_classes:
            raise ValueError("topology node kind or classification is invalid")
        if not isinstance(node.get("label"), str) or not node["label"] or len(node["label"]) > 300:
            raise ValueError("topology node label must be non-empty text of at most 300 characters")
        if not isinstance(node.get("attributes", {}), Mapping):
            raise ValueError("topology node attributes must be an object")
        node_evidence = node.get("evidence")
        if not isinstance(node_evidence, list):
            raise ValueError("topology node evidence must be an array")
        if node.get("classification") == "observed" and not node_evidence:
            raise ValueError("observed topology nodes require evidence")
        if any(not isinstance(item, Mapping) or not isinstance(item.get("source"), str)
               or not isinstance(item.get("method"), str) or
               not isinstance(item.get("details", {}), Mapping) for item in node_evidence):
            raise ValueError("topology node evidence records are malformed")
        confidence_value = node.get("confidence")
        if not _valid_confidence(confidence_value):
            raise ValueError("topology node confidence must be null or a finite value from 0 to 1")
        ids.add(node["id"])
    edge_ids: set[str] = set()
    for edge in raw_edges:
        if not isinstance(edge, Mapping) or not isinstance(edge.get("id"), str):
            raise ValueError("each topology edge must have a string ID")
        if not re.fullmatch(r"[a-z][a-z0-9_-]{0,31}:[a-f0-9]{24}", edge["id"]):
            raise ValueError("topology edge ID is not a canonical entity ID")
        if edge["id"] in edge_ids:
            raise ValueError("topology contains duplicate edge IDs")
        if edge.get("classification") not in {"observed", "inferred"}:
            raise ValueError("topology edge classification is invalid")
        if not isinstance(edge.get("relationship"), str) or not edge["relationship"] or len(edge["relationship"]) > 80:
            raise ValueError("topology edge relationship must be non-empty text of at most 80 characters")
        if not isinstance(edge.get("attributes", {}), Mapping):
            raise ValueError("topology edge attributes must be an object")
        edge_evidence = edge.get("evidence")
        if not isinstance(edge_evidence, list):
            raise ValueError("topology edge evidence must be an array")
        if edge.get("classification") == "observed" and not edge_evidence:
            raise ValueError("observed topology edges require evidence")
        if any(not isinstance(item, Mapping) or not isinstance(item.get("source"), str)
               or not isinstance(item.get("method"), str) or
               not isinstance(item.get("details", {}), Mapping) for item in edge_evidence):
            raise ValueError("topology edge evidence records are malformed")
        confidence_value = edge.get("confidence")
        if confidence_value is not None and (isinstance(confidence_value, bool) or
                not isinstance(confidence_value, (int, float)) or
                not math.isfinite(confidence_value) or not 0 <= confidence_value <= 1):
            raise ValueError("topology edge confidence must be null or a finite value from 0 to 1")
        edge_ids.add(edge["id"])
        if not isinstance(edge.get("source"), str) or edge["source"] not in ids:
            raise ValueError("topology edge references an unknown source node")
        if not isinstance(edge.get("target"), str) or edge["target"] not in ids:
            raise ValueError("topology edge references an unknown target node")
        if edge["source"] == edge["target"]:
            raise ValueError("topology self-referencing edges are not supported")
    normalized = {
        "topology": dict(topology),
        "services": payload.get("services", []),
        "findings": payload.get("findings", []),
        "phase_reports": payload.get("phase_reports", []),
        "device_fingerprints": payload.get("device_fingerprints", {}),
        "network_overlaps": payload.get("network_overlaps", []),
        "traffic_flows": payload.get("traffic_flows", []),
        "history": payload.get("history", {}),
        "discovery_status": payload.get("discovery_status", {}),
        "history_snapshots": payload.get("history_snapshots", []),
        "active_snapshot_diff": payload.get("active_snapshot_diff"),
    }
    if not isinstance(normalized["history_snapshots"], list) or len(normalized["history_snapshots"]) > 50:
        raise ValueError("history_snapshots must be an array of at most 50 snapshots")
    normalized_snapshots = []
    snapshot_ids = set()
    for item in normalized["history_snapshots"]:
        if not isinstance(item, Mapping) or not isinstance(item.get("topology"), Mapping):
            raise ValueError("each historical snapshot must contain a topology object")
        snapshot = _normalize_payload({"topology": item["topology"]})["topology"]
        if snapshot["snapshot_id"] in snapshot_ids:
            raise ValueError("historical snapshot IDs must be unique")
        snapshot_ids.add(snapshot["snapshot_id"])
        diff = item.get("diff")
        if diff is not None and not isinstance(diff, Mapping):
            raise ValueError("historical snapshot diff must be an object")
        normalized_snapshots.append({"topology": snapshot, **({"diff": dict(diff)} if diff is not None else {})})
    normalized["history_snapshots"] = normalized_snapshots
    if normalized["active_snapshot_diff"] is not None and not isinstance(normalized["active_snapshot_diff"], Mapping):
        raise ValueError("active_snapshot_diff must be an object")
    for key in ("services", "findings", "network_overlaps", "phase_reports", "traffic_flows"):
        if not isinstance(normalized[key], list):
            raise ValueError(f"{key} must be an array")
    if any(not isinstance(item, Mapping) for item in normalized["services"]):
        raise ValueError("service entries must be objects")
    if any(not isinstance(item, Mapping) for item in normalized["findings"]):
        raise ValueError("finding entries must be objects")
    if any(not isinstance(item, Mapping) for item in normalized["phase_reports"]):
        raise ValueError("phase report entries must be objects")
    if any(not isinstance(item, Mapping) for item in normalized["traffic_flows"]):
        raise ValueError("traffic flow entries must be objects")
    if not isinstance(normalized["device_fingerprints"], Mapping):
        raise ValueError("device_fingerprints must be an object")
    if not isinstance(normalized["history"], Mapping) or not isinstance(normalized["discovery_status"], Mapping):
        raise ValueError("history and discovery_status must be objects")
    if any(key in normalized["history"] and not isinstance(normalized["history"][key], list)
           for key in ("added_nodes", "removed_nodes", "changed_nodes", "added_edges", "removed_edges")):
        raise ValueError("historical change collections must be arrays")
    encoded = json.dumps(normalized, ensure_ascii=False, separators=(",", ":"), allow_nan=False)
    if len(encoded.encode("utf-8")) > MAX_VIEWER_INPUT_BYTES:
        raise ValueError("topology payload exceeds the 32 MiB viewer limit")
    return normalized

def render_topology_html(source: Any, *, title: str = "SpectraScan — Network Investigation Workbench") -> str:
    """Render a fully self-contained, offline-capable interactive 3D workbench."""
    if not isinstance(title, str) or not title.strip() or len(title) > 160:
        raise ValueError("title must be non-empty text of at most 160 characters")
    payload = _normalize_payload(source)
    encoded = json.dumps(payload, ensure_ascii=False, separators=(",", ":"), allow_nan=False)
    # Prevent a supplied label/banner from terminating the script element.
    encoded = encoded.replace("<", "\\u003c").replace(">", "\\u003e").replace("&", "\\u0026")
    encoded = encoded.replace("\u2028", "\\u2028").replace("\u2029", "\\u2029")
    html = _HTML.replace("__TOPOLOGY_DATA__", encoded)
    safe_title = title.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;").replace('"', "&quot;")
    html = html.replace("<title>SpectraScan — Network Investigation Workbench</title>",
                        f"<title>{safe_title}</title>")
    return html

def write_topology_html(source: Any, destination: os.PathLike[str] | str, *,
                        title: str = "SpectraScan — Network Investigation Workbench",
                        overwrite: bool = False) -> Path:
    """Atomically write an HTML viewer; refuse overwrites unless explicitly allowed."""
    target = Path(destination).expanduser()
    if not target.name or target.is_dir():
        raise ValueError("destination must be a file path")
    target.parent.mkdir(parents=True, exist_ok=True)
    if target.is_symlink():
        raise ValueError("refusing to write through a symbolic-link destination")
    if target.exists() and not overwrite:
        raise FileExistsError(f"refusing to overwrite existing viewer: {target}")
    content = render_topology_html(source, title=title)
    temporary: str | None = None
    try:
        with tempfile.NamedTemporaryFile("w", encoding="utf-8", newline="\n",
                                         dir=target.parent, prefix=f".{target.name}.",
                                         suffix=".tmp", delete=False) as handle:
            temporary = handle.name
            handle.write(content)
            handle.flush()
            os.fsync(handle.fileno())
        if overwrite:
            os.replace(temporary, target)
            temporary = None
        else:
            # Prefer atomic hard-link creation; fall back to exclusive creation
            # on filesystems that do not support hard links.
            try:
                os.link(temporary, target)
            except FileExistsError:
                raise
            except OSError:
                descriptor = os.open(target, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
                with os.fdopen(descriptor, "w", encoding="utf-8", newline="\n") as handle:
                    handle.write(content)
                    handle.flush()
                    os.fsync(handle.fileno())
            else:
                os.unlink(temporary)
            temporary = None
    finally:
        if temporary is not None:
            with contextlib.suppress(OSError):
                os.unlink(temporary)
    return target

def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Generate an offline SpectraScan 3D topology investigation workbench.")
    parser.add_argument("input", help="Phase A topology JSON or Phase C intelligence-report JSON")
    parser.add_argument("-o", "--output", required=True, help="Destination HTML file")
    parser.add_argument("--title", default="SpectraScan — Network Investigation Workbench")
    parser.add_argument("--overwrite", action="store_true", help="Allow replacing an existing output file")
    args = parser.parse_args(argv)
    source = Path(args.input)
    if source.stat().st_size > MAX_VIEWER_INPUT_BYTES:
        parser.error("input exceeds the 32 MiB viewer limit")
    try:
        payload = json.loads(source.read_text(encoding="utf-8"))
        output = write_topology_html(payload, args.output, title=args.title, overwrite=args.overwrite)
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        parser.error(str(exc))
    print(f"3D topology workbench written to {output}")
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
