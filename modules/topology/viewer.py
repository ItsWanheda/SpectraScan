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
from .history import build_temporal_twin
from .security_relationships import build_security_relationship_graph
from .frontend.build import build_frontend_bundle

MAX_VIEWER_INPUT_BYTES = 32 * 1024 * 1024
MAX_VIEWER_OUTPUT_BYTES = 64 * 1024 * 1024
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
.app{height:100%;display:grid;grid-template-rows:58px 1fr;min-height:0}.topbar{display:flex;align-items:center;gap:14px;padding:0 18px;border-bottom:1px solid var(--line);background:#0d131d;z-index:3}.brand{display:flex;align-items:center;gap:10px;font-weight:750;letter-spacing:.02em;white-space:nowrap}.mark{width:28px;height:28px;border:1px solid #3c6179;border-radius:8px;display:grid;place-items:center;color:var(--cyan);font-size:16px;background:#102332}.brand small{display:block;color:var(--muted);font-weight:500;font-size:10px;letter-spacing:.11em;text-transform:uppercase}.snapshot{color:var(--muted);overflow:hidden;text-overflow:ellipsis;white-space:nowrap;max-width:28vw}.top-actions{margin-left:auto;display:flex;gap:7px}.top-actions #inventoryToggle,.top-actions #inspectorToggle{display:none}.layout{min-height:0;display:grid;grid-template-columns:270px minmax(0,1fr) 320px}.left,.right{min-height:0;background:var(--panel);display:flex;flex-direction:column}.left{border-right:1px solid var(--line)}.right{border-left:1px solid var(--line)}.panel-head{padding:14px 14px 10px;border-bottom:1px solid var(--line)}.eyebrow{font-size:10px;color:var(--muted);text-transform:uppercase;letter-spacing:.13em;font-weight:700}.panel-title{font-size:14px;font-weight:700;margin-top:3px}.search{width:100%;margin-top:11px;background:#0b111a;color:var(--text);border:1px solid var(--line);border-radius:7px;padding:9px 10px}.filters{display:flex;gap:6px;flex-wrap:wrap;margin-top:9px}.filters select{min-width:0;flex:1;background:#0b111a;color:var(--text);border:1px solid var(--line);border-radius:6px;padding:7px}.check{display:flex;align-items:center;gap:7px;color:var(--muted);font-size:11px;margin-top:9px}.scroll{overflow:auto;min-height:0;scrollbar-color:#33465c transparent}.inventory{padding:8px}.item{width:100%;display:flex;align-items:center;gap:9px;text-align:left;background:transparent;border:1px solid transparent;padding:8px;border-radius:7px;margin:2px 0}.item:hover{background:#172231}.item.active{background:#162b3a;border-color:#28546a}.tree-group{margin:8px 0 3px;padding:7px 8px 5px;color:#8da4ba;font-size:10px;font-weight:750;letter-spacing:.1em;text-transform:uppercase;border-bottom:1px solid #263647}.device-shape{width:28px;height:28px;flex:none;display:grid;place-items:center;color:#c6d9eb}.device-shape svg{width:25px;height:25px;overflow:visible}.metric-grid{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:7px}.metric{background:#0d1621;border:1px solid #243448;border-radius:8px;padding:9px}.metric b{display:block;font-size:18px}.metric span{font-size:10px;color:var(--muted)}.path-step{display:flex;align-items:center;gap:8px;padding:7px;border-bottom:1px solid #1d2a39}.path-step b{font-size:11px}.path-step small{display:block;color:var(--muted)}.tabs{overflow-x:auto;scrollbar-width:thin}.tabs button{white-space:nowrap}.glyph{width:25px;height:25px;flex:none;border-radius:7px;display:grid;place-items:center;background:#1a2b3b;color:var(--cyan);font-size:12px}.item-main{min-width:0;flex:1}.item-name{font-size:12px;font-weight:650;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}.item-sub{font-size:10px;color:var(--muted);margin-top:2px}.pill{font-size:9px;border-radius:20px;padding:2px 6px;border:1px solid #31445a;color:#aab8c8;white-space:nowrap}.pill.inferred{color:var(--amber);border-color:#66502c}.pill.observed{color:var(--green);border-color:#285b4a}.pill.unidentified{color:#a1aab8}.stage{position:relative;min-width:0;min-height:0;overflow:hidden;background:radial-gradient(ellipse at 50% 42%,#152536 0%,#0b1420 46%,#080d15 100%)}canvas{display:block;width:100%;height:100%;touch-action:none;cursor:grab}canvas.dragging{cursor:grabbing}#sceneWebGL{position:absolute;inset:0;z-index:0;pointer-events:none}#scene{position:absolute;inset:0;z-index:1;background:transparent}.stage-top{z-index:3}.layer-guide,#minimap,.legend,#hud{z-index:2}.stage-top{position:absolute;top:14px;left:16px;right:16px;display:flex;justify-content:space-between;align-items:flex-start;pointer-events:none}.stage-title{font-size:12px;font-weight:700;text-shadow:0 1px 5px #000}.stage-sub{font-size:10px;color:#91a7bc;margin-top:3px}.stage-tools{display:flex;gap:6px;pointer-events:auto}.stage-tools button{background:#101b28d9;backdrop-filter:blur(8px)}.stage-tools select{max-width:145px;background:#101b28d9;color:var(--text);border:1px solid #2a3a4d;border-radius:7px;padding:7px}.stage-tools button[aria-pressed="false"]{color:var(--muted);border-color:#344252}.layer-guide{position:absolute;left:50%;transform:translateX(-50%);top:48px;color:#7790a7;font-size:9px;letter-spacing:.1em;text-transform:uppercase;pointer-events:none;white-space:nowrap}#minimap{position:absolute;top:66px;right:15px;width:180px;height:120px;background:#0b121bd9;border:1px solid #27384b;border-radius:8px;opacity:.92;cursor:crosshair;touch-action:manipulation}.inventory-group{margin:0}.inventory-group>summary{list-style:none;cursor:pointer}.inventory-group>summary::-webkit-details-marker{display:none}.inventory-group>summary:before{content:"▾";display:inline-block;width:14px;color:#62d8ef}.inventory-group:not([open])>summary:before{content:"▸"}.legend{position:absolute;bottom:15px;left:15px;display:flex;gap:12px;flex-wrap:wrap;background:#0b121bd9;border:1px solid #27384b;border-radius:8px;padding:8px 10px;font-size:10px;color:#b1bfce;pointer-events:none}.legend span{display:flex;align-items:center;gap:5px}.dot{width:7px;height:7px;border-radius:50%;display:inline-block}.hud{position:absolute;bottom:15px;right:15px;background:#0b121bd9;border:1px solid #27384b;border-radius:8px;padding:8px 10px;color:#a6b6c8;font-size:10px;pointer-events:none}.empty{padding:22px 12px;color:var(--muted);text-align:center}.right-content{padding:13px;overflow:auto;min-height:0}.empty-state{border:1px dashed #34465b;border-radius:9px;padding:20px;color:var(--muted);text-align:center}.node-head{display:flex;gap:10px;align-items:flex-start}.node-head .glyph{width:34px;height:34px;font-size:16px}.node-head h2{font-size:15px;margin:0 0 4px;overflow-wrap:anywhere}.muted{color:var(--muted)}.section{border-top:1px solid var(--line);margin-top:14px;padding-top:12px}.section h3{font-size:10px;letter-spacing:.12em;text-transform:uppercase;color:#9eb0c4;margin:0 0 8px}.kv{display:grid;grid-template-columns:94px minmax(0,1fr);gap:7px;padding:5px 0;border-bottom:1px solid #1d2a39;font-size:11px}.kv .key{color:var(--muted)}.kv .value{overflow-wrap:anywhere}.evidence{border:1px solid #26384b;border-radius:7px;padding:9px;margin:7px 0;background:#0d151f}.evidence strong{display:block;font-size:11px}.evidence p{margin:4px 0;color:#aab9c9;font-size:10px;overflow-wrap:anywhere}.severity{font-size:9px;text-transform:uppercase;letter-spacing:.07em;padding:3px 7px;border-radius:5px;border:1px solid #3b4656}.severity.high,.severity.critical{color:#ff8790;border-color:#75414a}.severity.medium{color:#f3c477;border-color:#6b542d}.severity.low{color:#a9b9ce}.finding{padding:10px;border:1px solid #2a394b;border-radius:8px;margin:7px 0;background:#0d151f;cursor:pointer}.finding:hover{border-color:#57758e}.finding-title{font-weight:650;font-size:11px;margin:5px 0}.finding-desc{font-size:10px;color:#a7b6c7}.finding-meta{display:flex;justify-content:space-between;align-items:center;gap:8px}.stats{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:7px}.stat{padding:9px;border:1px solid #253548;border-radius:7px;background:#0c141e}.stat b{display:block;font-size:17px}.stat span{font-size:9px;color:var(--muted);text-transform:uppercase;letter-spacing:.08em}.tabs{display:flex;gap:5px;padding:10px 12px;border-bottom:1px solid var(--line)}.tabs button{flex:1;font-size:10px;padding:7px 5px}.tabs button.active{border-color:#38708a;background:#173043;color:#b9effb}.tab-pane[hidden]{display:none}.foot{padding:9px 13px;border-top:1px solid var(--line);font-size:10px;color:var(--muted)}.toast{position:absolute;left:50%;bottom:60px;transform:translateX(-50%);background:#152638;border:1px solid #3c6279;border-radius:8px;padding:8px 12px;opacity:0;pointer-events:none;transition:opacity .2s}.toast.show{opacity:1}.sr-only{position:absolute;width:1px;height:1px;padding:0;margin:-1px;overflow:hidden;clip:rect(0,0,0,0);white-space:nowrap;border:0}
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


/* K15 — workspace shell and responsive panel model. */
html{min-width:320px;min-height:100%;background:var(--ss-color-canvas)}
body{min-width:320px;min-height:100dvh;overflow:hidden}
.app{height:100dvh;min-height:0;grid-template-rows:58px minmax(0,1fr);isolation:isolate}
.topbar{position:relative;min-width:0;min-height:58px;gap:clamp(8px,1.2vw,16px);padding-inline:clamp(10px,1.4vw,20px)}
.brand{flex:none}.snapshot{min-width:0;flex:1;max-width:none}
.top-actions{flex:none;align-items:center;min-width:0}
.top-actions button{white-space:nowrap;min-height:34px}
.layout{position:relative;min-width:0;min-height:0;grid-template-columns:minmax(230px,clamp(250px,19vw,300px)) minmax(0,1fr) minmax(290px,clamp(300px,23vw,360px));overflow:hidden}
.left,.right{min-width:0;min-height:0;max-height:100%;overscroll-behavior:contain}
.left{z-index:2}.right{z-index:2}
.stage{z-index:1;min-width:0;min-height:0;contain:layout paint}
.stage-top{z-index:5}
#workspace:focus{outline:none}
.skip-link{position:fixed;z-index:20;top:8px;left:8px;transform:translateY(-160%);padding:9px 12px;border:1px solid var(--ss-color-focus);border-radius:var(--ss-radius-control);background:var(--ss-color-surface-raised);color:var(--ss-color-text);font-weight:700}
.skip-link:focus{transform:translateY(0);outline:0;box-shadow:var(--ss-focus-ring)}
.layout-scrim{display:none}
@media(min-width:821px){
 .layout{grid-template-columns:minmax(230px,clamp(250px,19vw,300px)) minmax(0,1fr) minmax(290px,clamp(300px,23vw,360px))}
 .left,.right{position:relative;inset:auto;width:auto;height:auto;box-shadow:none;border-radius:0}
 .top-actions #inventoryToggle,.top-actions #inspectorToggle{display:none}
}
@media(max-width:1100px) and (min-width:821px){
 .layout{grid-template-columns:minmax(220px,25vw) minmax(0,1fr) minmax(270px,29vw)}
 .snapshot{max-width:18vw}
 .top-actions{gap:5px}
}
@media(max-width:820px){
 body{overflow:hidden}
 .app{grid-template-rows:58px minmax(0,1fr)}
 .layout{display:grid;grid-template-columns:minmax(0,1fr);overflow:hidden}
 .stage{grid-column:1;grid-row:1}
 .left,.right{display:flex;position:fixed;top:58px;bottom:0;height:auto;max-height:none;z-index:6;visibility:hidden;pointer-events:none;transition:transform var(--ss-motion-normal) ease,visibility var(--ss-motion-normal) ease;overscroll-behavior:contain}
 .left{left:0;right:auto;width:min(86vw,350px);transform:translateX(-105%);border-right:1px solid var(--ss-color-border);box-shadow:var(--ss-shadow-panel)}
 .right{right:0;left:auto;width:min(90vw,410px);transform:translateX(105%);border-left:1px solid var(--ss-color-border);box-shadow:var(--ss-shadow-panel)}
 .left.mobile-open,.right.mobile-open{visibility:visible;pointer-events:auto;transform:translateX(0)}
 .layout-scrim:not([hidden]){display:block;position:fixed;z-index:5;inset:58px 0 0;background:rgba(2,7,13,.62);backdrop-filter:blur(2px)}
 .top-actions #inventoryToggle,.top-actions #inspectorToggle{display:inline-flex;align-items:center;justify-content:center}
 .top-actions button[aria-expanded="true"]{border-color:var(--ss-color-focus);background:var(--ss-color-surface-raised);color:var(--ss-color-focus)}
 .snapshot{display:none}
}
@media(max-width:560px){
 .app{grid-template-rows:52px minmax(0,1fr)}
 .topbar{min-height:52px;padding-inline:8px}
 .top-actions{gap:4px}
 .top-actions button{min-height:32px;padding:5px 7px}
 .left,.right{top:52px}
 .layout-scrim:not([hidden]){inset:52px 0 0}
 .right{top:auto;bottom:0;left:0;right:0;width:100%;height:min(76dvh,680px);border:1px solid var(--ss-color-border);border-bottom:0;border-radius:var(--ss-radius-panel) var(--ss-radius-panel) 0 0;transform:translateY(105%)}
 .right.mobile-open{transform:translateY(0)}
 .left{width:min(90vw,350px)}
 .brand{gap:7px}
}
@media(prefers-reduced-motion:reduce){.left,.right{transition:none}}
@media(forced-colors:active){
 .layout-scrim:not([hidden]){background:Canvas}
 .left.mobile-open,.right.mobile-open{border:2px solid CanvasText}
}

/* K16 dashboard surface */
.stage.dashboard-active{overflow:hidden}
.stage.dashboard-active #scene,.stage.dashboard-active #sceneWebGL,.stage.dashboard-active .stage-top,.stage.dashboard-active #minimap,.stage.dashboard-active .legend,.stage.dashboard-active #hud{display:none}
.dashboard-pane{position:absolute;inset:0;z-index:2;overflow:auto;padding:clamp(16px,2.4vw,34px);background:var(--ss-color-canvas)}
.dashboard-head{display:flex;align-items:flex-start;justify-content:space-between;gap:16px;margin:0 auto 22px;max-width:1500px}
.dashboard-title{font-size:clamp(22px,2.5vw,30px);font-weight:760;margin:4px 0}
.dashboard-subtitle{color:var(--ss-color-text-muted);font-size:12px}
.dashboard-actions{display:flex;flex-wrap:wrap;gap:8px}
.dashboard-grid{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:12px;max-width:1500px;margin:0 auto 18px}
.dashboard-card{min-width:0;padding:16px;border:1px solid var(--ss-color-border);border-radius:var(--ss-radius-card);background:var(--ss-color-surface);text-align:left;cursor:pointer}
.dashboard-card strong{display:block;font-size:clamp(23px,2.2vw,30px);line-height:1.1;font-variant-numeric:tabular-nums}
.dashboard-card span,.dashboard-card small{display:block;margin-top:7px;color:var(--ss-color-text-muted);font-size:11px}
.dashboard-card small{font-size:10px}.dashboard-card:hover{border-color:var(--ss-color-focus);background:var(--ss-color-surface-raised)}
.dashboard-columns{display:grid;grid-template-columns:minmax(0,1.15fr) minmax(280px,.85fr);gap:14px;max-width:1500px;margin:0 auto}
.dashboard-section{min-width:0;padding:16px;border:1px solid var(--ss-color-border);border-radius:var(--ss-radius-card);background:var(--ss-color-surface)}
.dashboard-section h2{font-size:13px;margin:0 0 13px}
.dashboard-health{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:10px}
.dashboard-health-item{padding:11px;border-radius:6px;background:var(--ss-color-surface-raised);min-width:0}
.dashboard-health-item span{display:block;color:var(--ss-color-text-muted);font-size:10px;margin-bottom:5px}
.dashboard-health-item strong{font-size:12px;overflow-wrap:anywhere}
.dashboard-list{display:grid;gap:8px}
.dashboard-row{display:flex;align-items:flex-start;justify-content:space-between;gap:12px;padding:10px 0;border-bottom:1px solid var(--ss-color-border);background:transparent;border-radius:0;width:100%;text-align:left}
.dashboard-row:last-child{border-bottom:0}.dashboard-row-main{min-width:0}
.dashboard-row-main strong{display:block;font-size:12px;overflow-wrap:anywhere}
.dashboard-row-main small{display:block;margin-top:4px;color:var(--ss-color-text-muted);font-size:10px}
.dashboard-row time,.dashboard-severity{flex:none;color:var(--ss-color-text-muted);font-size:10px}
.dashboard-empty{padding:16px;border:1px dashed var(--ss-color-border);border-radius:6px;color:var(--ss-color-text-muted);font-size:11px}
@media(max-width:1050px){.dashboard-grid{grid-template-columns:repeat(2,minmax(0,1fr))}.dashboard-columns{grid-template-columns:minmax(0,1fr)}}
@media(max-width:820px){.top-actions #attackSurfaceToggle{display:none}}
@media(max-width:560px){.dashboard-pane{padding:14px 10px}.dashboard-head{display:block}.dashboard-actions{margin-top:12px}.dashboard-grid{gap:8px}.dashboard-card{padding:12px}.dashboard-health{grid-template-columns:minmax(0,1fr)}.dashboard-row{display:block}.dashboard-row time{display:block;margin-top:5px}}


/* K24 — evidence-grounded network intelligence dashboard. */
.dashboard-intelligence{max-width:1500px;margin:16px auto 0}
.dashboard-intelligence-heading{font-size:16px;font-weight:750;margin:0 0 12px}
.dashboard-intelligence-grid{display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:12px;margin-bottom:12px}
.dashboard-intelligence-grid+.dashboard-intelligence-grid{grid-template-columns:repeat(4,minmax(0,1fr))}
.dashboard-breakdown{display:grid;gap:2px}
.dashboard-breakdown-row{display:flex;justify-content:space-between;align-items:center;gap:12px;padding:8px 0;border-bottom:1px solid var(--ss-color-border)}
.dashboard-breakdown-row:last-child{border-bottom:0}
.dashboard-breakdown-row strong{font-size:11px;overflow-wrap:anywhere}
.dashboard-breakdown-row small{display:block;margin-top:3px;color:var(--ss-color-text-muted);font-size:9px}
.dashboard-breakdown-value{flex:none;font-size:13px;font-variant-numeric:tabular-nums}
.dashboard-quality{max-width:1500px;margin:12px auto 24px}
.dashboard-quality-grid{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:9px}
.dashboard-quality-grid .dashboard-health-item strong{display:block;font-size:18px;font-variant-numeric:tabular-nums}
.dashboard-quality-grid .dashboard-health-item small{display:block;color:var(--ss-color-text-muted);font-size:9px;margin-top:4px}
@media(max-width:1100px){.dashboard-intelligence-grid,.dashboard-intelligence-grid+.dashboard-intelligence-grid{grid-template-columns:repeat(2,minmax(0,1fr))}.dashboard-quality-grid{grid-template-columns:repeat(2,minmax(0,1fr))}}
@media(max-width:560px){.dashboard-intelligence-grid,.dashboard-intelligence-grid+.dashboard-intelligence-grid{grid-template-columns:minmax(0,1fr)}.dashboard-quality-grid{grid-template-columns:repeat(2,minmax(0,1fr))}.dashboard-quality-grid .dashboard-health-item{padding:8px}}

/* K27 — historical timeline, comparison and replay. */
.history-replay-controls{display:flex;align-items:center;gap:7px;flex-wrap:wrap;margin:10px 0}
.history-replay-controls button{font-size:10px}
.history-replay-controls .muted{margin-left:auto;font-variant-numeric:tabular-nums}
.history-slider{display:block;width:100%;margin:10px 0 13px;accent-color:var(--ss-color-focus)}
.history-current-snapshot{display:grid;grid-template-columns:minmax(0,1fr) auto;gap:8px 12px;align-items:center;padding:12px;border:1px solid var(--ss-color-border);border-radius:var(--ss-radius-card);background:var(--ss-color-surface-raised)}
.history-current-snapshot strong{min-width:0;overflow-wrap:anywhere}
.history-current-snapshot p{grid-column:1/-1;margin:0;color:var(--ss-color-text-muted);font-size:10px}
.history-current-snapshot button{grid-column:1/-1;justify-self:start}
.history-status{margin:8px 0;color:var(--ss-color-text-muted);font-size:10px}
.history-comparison{margin-top:16px}
.history-compare-selects{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:9px;margin:10px 0}
.history-select-label{display:grid;gap:5px;color:var(--ss-color-text-muted);font-size:10px;min-width:0}
.history-select-label select{width:100%;min-width:0;padding:8px;background:var(--ss-color-surface-inset);color:var(--ss-color-text);border:1px solid var(--ss-color-border);border-radius:6px}
.history-compare-summary{display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:7px;margin:10px 0}
.history-compare-metric{min-width:0;padding:9px;border:1px solid var(--ss-color-border);border-radius:7px;background:var(--ss-color-surface-raised)}
.history-compare-metric strong,.history-compare-metric span{display:block}
.history-compare-metric strong{font-size:17px;font-variant-numeric:tabular-nums}
.history-compare-metric span{margin-top:3px;color:var(--ss-color-text-muted);font-size:9px}
.history-compare-section{margin-top:12px}
.history-compare-section h3{font-size:11px}
.history-change-list{display:grid;gap:6px}
.history-change{min-width:0;padding:9px;border:1px solid var(--ss-color-border);border-radius:7px;background:var(--ss-color-surface-raised)}
.history-change strong,.history-change small{display:block;overflow-wrap:anywhere}
.history-change small{margin-top:3px;color:var(--ss-color-text-subtle);font-size:9px}
.history-change p{margin:5px 0;color:var(--ss-color-text-muted);font-size:9px}
.history-inspect{margin-top:5px;font-size:9px}
.history-event-list{position:relative;display:grid;gap:7px;margin:12px 0 0;padding:0 0 0 16px;list-style:none}
.history-event-list:before{content:"";position:absolute;top:3px;bottom:3px;left:4px;width:1px;background:var(--ss-color-border-strong)}
.history-event{position:relative;min-width:0;padding:9px 10px;border:1px solid var(--ss-color-border);border-radius:7px;background:var(--ss-color-surface-raised)}
.history-event:before{content:"";position:absolute;left:-16px;top:14px;width:7px;height:7px;border-radius:50%;background:var(--ss-color-focus);border:2px solid var(--ss-color-canvas)}
.history-event.snapshot:before{background:var(--ss-evidence-observed)}
.history-event.change:before{background:var(--ss-evidence-inferred)}
.history-event-meta{display:flex;align-items:center;justify-content:space-between;gap:8px;margin-bottom:5px;color:var(--ss-color-text-subtle);font-size:9px}
.history-event-meta time{text-align:right;overflow-wrap:anywhere}
.history-event-kind{font-weight:700;text-transform:uppercase;letter-spacing:.04em}
.history-event strong{display:block;font-size:10px;overflow-wrap:anywhere}
.history-event p{margin:4px 0;color:var(--ss-color-text-muted);font-size:9px;overflow-wrap:anywhere}
.history-event small{color:var(--ss-color-text-subtle);font-size:8px;overflow-wrap:anywhere}
@media(max-width:560px){.history-compare-selects{grid-template-columns:minmax(0,1fr)}.history-compare-summary{grid-template-columns:repeat(2,minmax(0,1fr))}.history-current-snapshot{grid-template-columns:minmax(0,1fr)}.history-current-snapshot .pill{justify-self:start}.history-replay-controls .muted{margin-left:0;width:100%}}
 
/* K25 — evidence-qualified attack surface workspace. */
.stage.attack-surface-active{overflow:hidden}
.stage.attack-surface-active #scene,.stage.attack-surface-active #sceneWebGL,.stage.attack-surface-active .stage-top,.stage.attack-surface-active #minimap,.stage.attack-surface-active .legend,.stage.attack-surface-active #hud{display:none}
.attack-surface-pane{position:absolute;inset:0;z-index:3;overflow:auto;padding:clamp(16px,2.4vw,34px);background:var(--ss-color-canvas)}
.attack-surface-head{display:flex;align-items:flex-start;justify-content:space-between;gap:16px;max-width:1500px;margin:0 auto 18px}
.attack-surface-metrics{display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:11px;max-width:1500px;margin:0 auto 14px}
.attack-surface-metric{min-width:0;padding:15px;border:1px solid var(--ss-color-border);border-radius:var(--ss-radius-card);background:var(--ss-color-surface)}
.attack-surface-metric strong{display:block;font-size:clamp(22px,2.1vw,29px);font-variant-numeric:tabular-nums}
.attack-surface-metric span,.attack-surface-metric small{display:block;margin-top:5px;color:var(--ss-color-text-muted);font-size:11px}
.attack-surface-metric small{font-size:9px;line-height:1.4}
.attack-surface-controls{max-width:1500px;margin:0 auto 12px;padding:12px;border:1px solid var(--ss-color-border);border-radius:var(--ss-radius-card);background:var(--ss-color-surface)}
.attack-surface-search{width:100%;margin:0 0 10px}
.attack-surface-filter-buttons{display:flex;flex-wrap:wrap;gap:6px}
.attack-surface-filter{font-size:10px;padding:6px 9px}
.attack-surface-filter.active{border-color:var(--ss-color-focus);background:var(--ss-color-surface-raised);color:var(--ss-color-text)}
.attack-surface-inventory,.attack-surface-leads,.attack-surface-limitations{max-width:1500px;margin:0 auto 12px}
.attack-surface-list{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:8px}
.attack-surface-row{display:flex;flex-direction:column;gap:9px;min-width:0;padding:12px;text-align:left;border:1px solid var(--ss-color-border);background:var(--ss-color-surface-raised);border-radius:var(--ss-radius-card)}
.attack-surface-row:hover{border-color:var(--ss-color-focus);background:var(--ss-color-surface-raised)}
.attack-surface-row-top{display:flex;align-items:flex-start;justify-content:space-between;gap:10px}
.attack-surface-row-title{min-width:0}
.attack-surface-row-title strong,.attack-surface-row-title small{display:block;overflow-wrap:anywhere}
.attack-surface-row-title strong{font-size:13px}
.attack-surface-row-title small{margin-top:4px;color:var(--ss-color-text-muted);font-size:10px}
.attack-surface-state{flex:none;max-width:42%;padding:4px 7px;border:1px solid var(--ss-color-border-strong);border-radius:999px;font-size:9px;line-height:1.35;text-align:center;overflow-wrap:anywhere}
.attack-surface-state.verified{color:var(--ss-evidence-observed);border-color:var(--ss-evidence-observed)}
.attack-surface-state.external{color:var(--ss-evidence-inferred);border-color:var(--ss-evidence-inferred)}
.attack-surface-state.reachable{color:var(--ss-color-focus);border-color:var(--ss-color-focus)}
.attack-surface-state.unknown{color:var(--ss-color-text-muted)}
.attack-surface-row-meta{display:flex;flex-wrap:wrap;gap:5px 12px;color:var(--ss-color-text-muted);font-size:9px}
.attack-surface-row-context{color:var(--ss-color-text-muted);font-size:10px;line-height:1.45}
.attack-surface-leads{display:grid;gap:8px}
.attack-surface-lead{padding:11px;border:1px solid var(--ss-color-border);border-radius:var(--ss-radius-card);background:var(--ss-color-surface-raised)}
.attack-surface-lead-head{display:flex;align-items:flex-start;justify-content:space-between;gap:10px}
.attack-surface-lead-head strong{font-size:12px;overflow-wrap:anywhere}
.attack-surface-severity{flex:none;padding:3px 7px;border:1px solid var(--ss-color-border-strong);border-radius:999px;font-size:9px;text-transform:uppercase}
.attack-surface-severity.critical,.attack-surface-severity.high{color:var(--ss-color-risk-high);border-color:var(--ss-color-risk-high)}
.attack-surface-severity.medium{color:var(--ss-color-risk-medium);border-color:var(--ss-color-risk-medium)}
.attack-surface-lead p{margin:7px 0;color:var(--ss-color-text-muted);font-size:10px;overflow-wrap:anywhere}
.attack-surface-lead-meta{display:block;margin-top:5px;color:var(--ss-color-text-subtle);font-size:9px;overflow-wrap:anywhere}
@media(max-width:1050px){.attack-surface-metrics{grid-template-columns:repeat(2,minmax(0,1fr))}.attack-surface-list{grid-template-columns:minmax(0,1fr)}}
@media(max-width:560px){.attack-surface-pane{padding:13px 10px}.attack-surface-head{display:block}.attack-surface-head .dashboard-actions{margin-top:10px}.attack-surface-metrics{gap:7px}.attack-surface-metric{padding:10px}.attack-surface-row{padding:10px}.attack-surface-row-top{display:block}.attack-surface-state{display:inline-block;max-width:100%;margin-top:8px}.attack-surface-filter-buttons{gap:5px}.attack-surface-filter{font-size:9px;padding:6px 7px}}
 


/* K29 — evidence-qualified security relationship graph. */
.stage.security-graph-active{overflow:hidden}
.stage.security-graph-active #scene,.stage.security-graph-active #sceneWebGL,.stage.security-graph-active .stage-top,.stage.security-graph-active #minimap,.stage.security-graph-active .legend,.stage.security-graph-active #hud{display:none}
.security-graph-pane{position:absolute;inset:0;z-index:3;overflow:auto;padding:clamp(14px,2.2vw,30px);background:var(--ss-color-canvas)}
.security-graph-head,.security-graph-controls,.security-graph-canvas-wrap,.security-graph-limitations,.security-graph-relationship-list,.security-graph-selection{max-width:1600px;margin:0 auto 13px}
.security-graph-head{display:flex;align-items:flex-start;justify-content:space-between;gap:14px}
.security-graph-head h1{margin:3px 0;font-size:clamp(20px,2vw,28px)}
.security-graph-metrics{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:8px;max-width:1600px;margin:0 auto 12px}
.security-graph-metric{min-width:0;padding:11px;border:1px solid var(--ss-color-border);border-radius:var(--ss-radius-card);background:var(--ss-color-surface)}
.security-graph-metric strong,.security-graph-metric span,.security-graph-metric small{display:block}
.security-graph-metric strong{font-size:clamp(19px,2vw,26px);font-variant-numeric:tabular-nums}
.security-graph-metric span{margin-top:4px;font-size:10px}
.security-graph-metric small{margin-top:3px;color:var(--ss-color-text-muted);font-size:9px}
.security-graph-controls{display:grid;grid-template-columns:minmax(0,2fr) repeat(3,minmax(130px,1fr));gap:7px;padding:11px;border:1px solid var(--ss-color-border);border-radius:var(--ss-radius-card);background:var(--ss-color-surface)}
.security-graph-controls .search{width:100%;min-width:0;margin:0}
.security-graph-controls select{width:100%;min-width:0;padding:8px;border:1px solid var(--ss-color-border);border-radius:6px;background:var(--ss-color-surface-inset);color:var(--ss-color-text);font-size:10px}
.security-graph-status{max-width:1600px;margin:0 auto 9px;color:var(--ss-color-text-muted);font-size:10px}
.security-graph-canvas-wrap{padding:11px;border:1px solid var(--ss-color-border);border-radius:var(--ss-radius-card);background:var(--ss-color-surface);overflow-x:auto;overflow-y:hidden}
.security-graph-canvas-wrap h2,.security-graph-limitations h2,.security-graph-relationship-list h2{margin:0 0 9px;font-size:13px}
.security-graph-legend{display:flex;gap:12px;flex-wrap:wrap;margin:0 0 8px;color:var(--ss-color-text-muted);font-size:9px}
.security-graph-legend span{display:inline-flex;align-items:center;gap:5px}
.security-graph-legend .observed:before,.security-graph-legend .inferred:before{content:"";display:inline-block;width:18px;border-top:2px solid var(--ss-evidence-observed)}
.security-graph-legend .inferred:before{border-top-style:dashed;border-color:var(--ss-evidence-inferred)}
.security-graph-svg{display:block;width:100%;min-width:1120px;height:auto;max-height:none;overflow:visible}
.security-graph-lane-title{fill:var(--ss-color-text-muted);font-size:12px;font-weight:700;text-anchor:middle}
.security-graph-edge{stroke:var(--ss-evidence-observed);stroke-width:2;opacity:.7;cursor:pointer;fill:none}
.security-graph-edge.inferred{stroke:var(--ss-evidence-inferred);stroke-dasharray:6 5}
.security-graph-edge.selected{stroke:var(--ss-color-focus);stroke-width:4;opacity:1}
.security-graph-arrow{fill:var(--ss-color-text-muted)}
.security-graph-node{cursor:pointer;outline:none}
.security-graph-node rect{fill:var(--ss-color-surface-raised);stroke:var(--ss-color-border-strong);stroke-width:1.2}
.security-graph-node.asset rect{stroke:var(--ss-color-host)}
.security-graph-node.service rect{stroke:var(--ss-color-service)}
.security-graph-node.identity rect{stroke:var(--ss-color-device)}
.security-graph-node.vulnerability rect,.security-graph-node.finding rect{stroke:var(--ss-color-risk-high)}
.security-graph-node.threat_indicator rect{stroke:var(--ss-color-risk-medium)}
.security-graph-node.selected rect,.security-graph-node:focus rect{stroke:var(--ss-color-focus);stroke-width:3}
.security-graph-node-label{fill:var(--ss-color-text);font-size:11px;font-weight:700}
.security-graph-node-kind{fill:var(--ss-color-text-muted);font-size:8px}
.security-graph-limitations,.security-graph-relationship-list,.security-graph-selection{padding:12px;border:1px solid var(--ss-color-border);border-radius:var(--ss-radius-card);background:var(--ss-color-surface)}
.security-graph-limitations>p{margin:5px 0;color:var(--ss-color-text-muted);font-size:10px;line-height:1.5}
.security-graph-unresolved{display:flex;gap:7px;flex-wrap:wrap;margin-top:8px}
.security-graph-unresolved div{padding:6px 8px;border:1px solid var(--ss-color-border);border-radius:6px;color:var(--ss-color-text-muted);font-size:9px}
.security-graph-relationship-rows{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:6px}
.security-graph-relationship{display:grid;gap:4px;min-width:0;padding:9px;text-align:left;border:1px solid var(--ss-color-border);border-radius:7px;background:var(--ss-color-surface-raised)}
.security-graph-relationship.selected{border-color:var(--ss-color-focus)}
.security-graph-relationship strong{font-size:10px;overflow-wrap:anywhere}
.security-graph-relationship span,.security-graph-relationship small{color:var(--ss-color-text-muted);font-size:9px;overflow-wrap:anywhere}
.security-graph-selection h2{margin:3px 0 6px;font-size:15px;overflow-wrap:anywhere}
.security-graph-json{max-height:240px;overflow:auto;white-space:pre-wrap;overflow-wrap:anywhere;padding:9px;border:1px solid var(--ss-color-border);border-radius:7px;background:var(--ss-color-surface-inset);color:var(--ss-color-text-muted);font-size:9px}
.security-graph-evidence-list{display:grid;gap:6px;margin-top:10px}
.security-graph-evidence-list h3{margin:0;font-size:11px}
.security-graph-evidence{padding:8px;border-left:2px solid var(--ss-evidence-observed);background:var(--ss-color-surface-raised);color:var(--ss-color-text-muted);font-size:9px;overflow-wrap:anywhere}
.security-graph-evidence small{display:block;margin-top:4px;color:var(--ss-color-text-subtle);font-size:8px}
.security-graph-open-entity{margin-top:10px}
@media(max-width:1100px){.security-graph-controls{grid-template-columns:repeat(2,minmax(0,1fr))}.security-graph-metrics{grid-template-columns:repeat(2,minmax(0,1fr))}.security-graph-relationship-rows{grid-template-columns:minmax(0,1fr)}}
@media(max-width:820px){.top-actions #securityGraphToggle{display:none}}
@media(max-width:560px){.security-graph-pane{padding:12px 9px}.security-graph-head{display:block}.security-graph-controls{grid-template-columns:minmax(0,1fr)}.security-graph-metrics{gap:6px}.security-graph-metric{padding:9px}.security-graph-canvas-wrap{padding:7px}.security-graph-svg{max-height:none}.security-graph-relationship-rows{grid-template-columns:minmax(0,1fr)}}

/* K28 — time-aware network digital twin. */
.stage.digital-twin-active{overflow:hidden}
.stage.digital-twin-active #scene,.stage.digital-twin-active #sceneWebGL,.stage.digital-twin-active .stage-top,.stage.digital-twin-active #minimap,.stage.digital-twin-active .legend,.stage.digital-twin-active #hud{display:none}
.digital-twin-pane{position:absolute;inset:0;z-index:3;overflow:auto;padding:clamp(16px,2.4vw,34px);background:var(--ss-color-canvas)}
.digital-twin-head{display:flex;align-items:flex-start;justify-content:space-between;gap:16px;max-width:1500px;margin:0 auto 16px}
.digital-twin-head h1{margin:3px 0;font-size:clamp(20px,2vw,28px)}
.digital-twin-controls,.digital-twin-keyframes,.digital-twin-inventory,.digital-twin-selection{max-width:1500px;margin:0 auto 13px}
.digital-twin-controls{display:grid;grid-template-columns:minmax(190px,1fr) minmax(190px,1.4fr);gap:10px;align-items:center;padding:12px;border:1px solid var(--ss-color-border);border-radius:var(--ss-radius-card);background:var(--ss-color-surface)}
.digital-twin-field{display:grid;gap:5px;min-width:0;color:var(--ss-color-text-muted);font-size:10px}
.digital-twin-field select,.digital-twin-filters select{width:100%;min-width:0;padding:8px;background:var(--ss-color-surface-inset);color:var(--ss-color-text);border:1px solid var(--ss-color-border);border-radius:6px}
.digital-twin-time-state{display:grid;gap:3px;min-width:0}
.digital-twin-time-state strong{font-size:12px;overflow-wrap:anywhere}
.digital-twin-time-state span,.digital-twin-time-state small{color:var(--ss-color-text-muted);font-size:9px;overflow-wrap:anywhere}
.digital-twin-controls input[type=range]{grid-column:1/-1;width:100%;accent-color:var(--ss-color-focus)}
.digital-twin-time-actions{grid-column:1/-1;display:flex;gap:7px;flex-wrap:wrap}
.digital-twin-time-actions button{font-size:10px}
.digital-twin-metrics{display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:9px;max-width:1500px;margin:0 auto 14px}
.digital-twin-metric{min-width:0;padding:13px;border:1px solid var(--ss-color-border);border-radius:var(--ss-radius-card);background:var(--ss-color-surface)}
.digital-twin-metric strong,.digital-twin-metric span,.digital-twin-metric small{display:block}
.digital-twin-metric strong{font-size:clamp(19px,2vw,26px);font-variant-numeric:tabular-nums}
.digital-twin-metric span{margin-top:4px;font-size:10px}
.digital-twin-metric small{margin-top:4px;color:var(--ss-color-text-muted);font-size:9px}
.digital-twin-keyframes{padding:12px;border:1px solid var(--ss-color-border);border-radius:var(--ss-radius-card);background:var(--ss-color-surface)}
.digital-twin-keyframes h2,.digital-twin-inventory h2,.digital-twin-selection h2{margin:0 0 8px;font-size:13px}
.digital-twin-keyframe-list{display:flex;gap:6px;flex-wrap:wrap}
.digital-twin-keyframe{min-width:34px;padding:7px 9px;font-size:10px;font-variant-numeric:tabular-nums}
.digital-twin-keyframe.active{border-color:var(--ss-color-focus);background:var(--ss-color-surface-raised);color:var(--ss-color-text)}
.digital-twin-inventory{padding:12px;border:1px solid var(--ss-color-border);border-radius:var(--ss-radius-card);background:var(--ss-color-surface)}
.digital-twin-filters{display:grid;grid-template-columns:minmax(0,1.5fr) repeat(2,minmax(130px,1fr));gap:7px;margin:9px 0}
.digital-twin-filters .search{width:100%;margin:0}
.digital-twin-record-list{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:7px}
.digital-twin-record{display:grid;gap:6px;min-width:0;padding:10px;text-align:left;border:1px solid var(--ss-color-border);border-radius:8px;background:var(--ss-color-surface-raised)}
.digital-twin-record.selected{border-color:var(--ss-color-focus);background:var(--ss-color-surface-inset)}
.digital-twin-record-top{display:flex;align-items:flex-start;justify-content:space-between;gap:8px}
.digital-twin-record-top strong{min-width:0;font-size:11px;overflow-wrap:anywhere}
.digital-twin-status{flex:none;max-width:54%;font-size:9px;color:var(--ss-color-text-muted);text-align:right;overflow-wrap:anywhere}
.digital-twin-record small{color:var(--ss-color-text-subtle);font-size:8px;overflow-wrap:anywhere}
.digital-twin-selection{padding:13px;border:1px solid var(--ss-color-border);border-radius:var(--ss-radius-card);background:var(--ss-color-surface)}
.digital-twin-selected-head h2{margin:3px 0;font-size:15px;overflow-wrap:anywhere}
.digital-twin-selected-head p{font-size:9px;overflow-wrap:anywhere}
.digital-twin-track{display:grid;gap:7px;margin:12px 0;padding:0;list-style:none}
.digital-twin-version{display:grid;gap:5px;padding:10px;border:1px solid var(--ss-color-border);border-radius:8px;background:var(--ss-color-surface-raised)}
.digital-twin-version strong{font-size:11px;overflow-wrap:anywhere}
.digital-twin-version time,.digital-twin-version p{margin:0;color:var(--ss-color-text-muted);font-size:9px;overflow-wrap:anywhere}
.digital-twin-classification{justify-self:start;padding:3px 6px;border:1px solid var(--ss-color-border-strong);border-radius:999px;font-size:8px;color:var(--ss-color-text-muted)}
.digital-twin-provenance{display:grid;gap:4px}
.digital-twin-evidence{padding:6px 8px;border-left:2px solid var(--ss-evidence-observed);background:var(--ss-color-surface-inset);color:var(--ss-color-text-muted);font-size:9px;overflow-wrap:anywhere}
.digital-twin-inspect{justify-self:start}
.digital-twin-limitations{max-width:1500px;margin:10px auto 20px;color:var(--ss-color-text-muted);font-size:9px;line-height:1.55}
@media(max-width:820px){.top-actions #digitalTwinToggle{display:none}}
@media(max-width:1050px){.digital-twin-metrics{grid-template-columns:repeat(2,minmax(0,1fr))}.digital-twin-record-list{grid-template-columns:minmax(0,1fr)}}
@media(max-width:560px){.digital-twin-pane{padding:13px 10px}.digital-twin-head{display:block}.digital-twin-head .dashboard-actions{margin-top:9px}.digital-twin-controls{grid-template-columns:minmax(0,1fr)}.digital-twin-controls input[type=range],.digital-twin-time-actions{grid-column:auto}.digital-twin-filters{grid-template-columns:minmax(0,1fr)}.digital-twin-metrics{gap:6px}.digital-twin-metric{padding:9px}.digital-twin-record{padding:9px}}

/* K26 — evidence-aware attack-path workspace. */
.stage.attack-paths-active{overflow:hidden}
.stage.attack-paths-active #scene,.stage.attack-paths-active #sceneWebGL,.stage.attack-paths-active .stage-top,.stage.attack-paths-active #minimap,.stage.attack-paths-active .legend,.stage.attack-paths-active #hud{display:none}
.attack-paths-pane{position:absolute;inset:0;z-index:3;overflow:auto;padding:clamp(16px,2.4vw,34px);background:var(--ss-color-canvas)}
.attack-path-head{display:flex;align-items:flex-start;justify-content:space-between;gap:16px;max-width:1500px;margin:0 auto 18px}
.attack-path-controls,.attack-path-results{max-width:1500px;margin:0 auto 14px}
.attack-path-form{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:12px;align-items:end}
.attack-path-field{display:grid;gap:5px;min-width:0;color:var(--ss-color-text-muted);font-size:10px}
.attack-path-field select{width:100%;min-width:0;padding:9px;background:var(--ss-color-surface-inset);color:var(--ss-color-text);border:1px solid var(--ss-color-border)}
.attack-path-settings{grid-column:1/-1;display:flex;align-items:end;gap:12px;flex-wrap:wrap}
.attack-path-check{display:flex;align-items:center;gap:7px;min-height:34px;color:var(--ss-color-text-muted);font-size:10px}
.attack-path-form>.primary{justify-self:start}
.attack-path-status{margin:4px 0 12px}
.attack-path-card{margin:0 0 12px}
.attack-path-card-head{display:flex;align-items:center;justify-content:space-between;gap:10px}
.attack-path-card-title{font-size:13px;font-weight:750}
.attack-path-hops{padding:4px 8px;border:1px solid var(--ss-color-border-strong);border-radius:999px;color:var(--ss-color-text-muted);font-size:9px}
.attack-path-edge-summary{display:flex;gap:8px;flex-wrap:wrap;margin:10px 0}
.attack-path-edge-summary span{padding:4px 7px;border-radius:6px;background:var(--ss-color-surface-raised);color:var(--ss-color-text-muted);font-size:9px}
.attack-path-steps{display:grid;gap:7px;margin:10px 0 14px}
.attack-path-node{display:grid;grid-template-columns:24px minmax(0,1fr);gap:4px 8px;align-items:center;padding:9px;border:1px solid var(--ss-color-border);border-radius:8px;background:var(--ss-color-surface-raised)}
.attack-path-step-index{grid-row:1/4;align-self:start;display:grid;place-items:center;width:22px;height:22px;border:1px solid var(--ss-color-border-strong);border-radius:50%;font-size:9px;color:var(--ss-color-text-muted)}
.attack-path-node-link{justify-self:start;padding:0;border:0;background:transparent;text-align:left;font-size:11px;font-weight:700;overflow-wrap:anywhere}
.attack-path-node-kind,.attack-path-context{font-size:9px;color:var(--ss-color-text-muted);overflow-wrap:anywhere}
.attack-path-edge{display:grid;gap:4px;margin-left:32px;padding:8px 10px;border-left:2px solid var(--ss-color-border-strong);background:var(--ss-color-surface-inset)}
.attack-path-edge.validated{border-color:var(--ss-evidence-validated)}
.attack-path-edge.observed{border-color:var(--ss-evidence-observed)}
.attack-path-edge.inferred{border-left-style:dashed;border-color:var(--ss-evidence-inferred)}
.attack-path-edge-direction{font-size:9px;color:var(--ss-color-text-muted);overflow-wrap:anywhere}
.attack-path-edge-label{font-size:11px}
.attack-path-edge-status,.attack-path-edge-confidence,.attack-path-provenance{font-size:9px;color:var(--ss-color-text-muted);overflow-wrap:anywhere}
@media(max-width:820px){.top-actions #attackPathsToggle{display:none}}
@media(max-width:560px){.attack-paths-pane{padding:13px 10px}.attack-path-head{display:block}.attack-path-head .dashboard-actions{margin-top:10px}.attack-path-form{grid-template-columns:minmax(0,1fr)}.attack-path-settings{grid-column:auto;align-items:stretch;display:grid;grid-template-columns:repeat(2,minmax(0,1fr))}.attack-path-form>.primary{width:100%}}
 
/* K17 — global search and command palette. */
.command-dialog{width:min(720px,calc(100vw - 28px));max-width:none;max-height:min(760px,calc(100dvh - 36px));padding:0;border:1px solid var(--ss-color-border-strong);border-radius:14px;background:var(--ss-color-surface-overlay);color:var(--ss-color-text);box-shadow:0 28px 90px #000b}
.command-dialog::backdrop{background:rgba(2,7,13,.72);backdrop-filter:blur(5px)}
.command-shell{display:flex;flex-direction:column;max-height:min(760px,calc(100dvh - 36px));padding:16px}
.command-heading{display:flex;align-items:center;justify-content:space-between;gap:12px;margin-bottom:12px}
.command-heading h2{margin:3px 0 0;font-size:18px}
.command-shell>input{width:100%;padding:13px 14px;border:1px solid var(--ss-color-border-strong);border-radius:9px;background:var(--ss-color-surface-inset);color:var(--ss-color-text);font-size:14px}
.command-status{min-height:30px;padding:9px 3px 5px;color:var(--ss-color-text-muted);font-size:11px}
.command-results{display:flex;flex-direction:column;gap:4px;overflow:auto;min-height:0;max-height:min(500px,55dvh)}
.command-result{display:grid;grid-template-columns:minmax(0,1fr) auto;gap:3px 12px;width:100%;padding:10px 12px;text-align:left;background:transparent;border-color:transparent}
.command-result strong{min-width:0;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;font-size:12px}
.command-result span{grid-column:1;color:var(--ss-color-text-muted);font-size:10px;overflow-wrap:anywhere}
.command-result small{grid-column:2;grid-row:1/3;align-self:center;color:var(--ss-color-text-subtle);font-size:9px;text-transform:uppercase;letter-spacing:.06em}
.command-result[aria-selected="true"],.command-result:hover{background:var(--ss-color-surface-raised);border-color:var(--ss-color-border-strong)}
.command-footer{display:flex;justify-content:flex-end;gap:12px;flex-wrap:wrap;padding-top:12px;margin-top:8px;border-top:1px solid var(--ss-color-border);color:var(--ss-color-text-muted);font-size:10px}
.command-footer kbd{font:inherit;color:var(--ss-color-text);border:1px solid var(--ss-color-border-strong);border-radius:4px;padding:2px 5px}
@media(max-width:560px){.command-dialog{width:calc(100vw - 16px);max-height:calc(100dvh - 20px)}.command-shell{padding:11px}.command-footer{justify-content:center;gap:8px}}

/* Evidence-aware advanced investigation filters. */
.advanced-filters{margin-top:12px;padding:11px;border:1px solid var(--ss-color-border);border-radius:9px;background:var(--ss-color-surface-raised)}
.advanced-filter-head{display:flex;align-items:center;justify-content:space-between;gap:8px;margin-bottom:8px}
.advanced-filter-head h3{margin:0;font-size:11px}
.advanced-filter-head .muted{font-size:9px}
.advanced-filter-row{display:grid;grid-template-columns:68px minmax(0,1fr);align-items:center;gap:7px;margin:6px 0}
.advanced-filter-row label,.advanced-filter-presets>label{color:var(--ss-color-text-muted);font-size:10px}
.advanced-filter-row select,.advanced-filter-presets select{width:100%;min-width:0;padding:6px 7px;border:1px solid var(--ss-color-border);border-radius:6px;background:var(--ss-color-surface-inset);color:var(--ss-color-text);font-size:10px}
.advanced-filter-actions{display:flex;gap:5px;flex-wrap:wrap;margin-top:7px}
.advanced-filter-actions button{padding:5px 7px;font-size:9px}
.advanced-filter-chips{display:flex;flex-wrap:wrap;gap:5px;margin-top:8px}
.advanced-filter-chip{display:inline-flex;align-items:center;gap:5px;max-width:100%;padding:3px 5px;border:1px solid var(--ss-color-border-strong);border-radius:5px;background:var(--ss-color-surface-inset);font-size:9px}
.advanced-filter-chip span{overflow-wrap:anywhere}
.advanced-filter-chip button{padding:0 3px;border:0;background:transparent;color:var(--ss-color-text-muted);font-size:13px}
.advanced-filter-summary,.advanced-filter-status{margin-top:7px;color:var(--ss-color-text-muted);font-size:9px;line-height:1.5;overflow-wrap:anywhere}
.advanced-filter-presets{margin-top:9px;padding-top:8px;border-top:1px solid var(--ss-color-border)}
.advanced-filter-presets select{margin-top:4px}

.advanced-filter-head{cursor:pointer;list-style:none}
.advanced-filter-head::-webkit-details-marker{display:none}
.advanced-filter-head::after{content:"+";font-size:14px;color:var(--ss-color-text-muted)}
.advanced-filters[open]>.advanced-filter-head::after{content:"−"}
.advanced-filter-body{padding-top:8px}

.device-inspector{min-width:0}.inspector-summary{display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:6px;margin-top:12px}.inspector-summary span{min-width:0;padding:8px 6px;border:1px solid var(--ss-color-border);border-radius:7px;background:var(--ss-color-surface-inset);font-size:9px;color:var(--muted);text-align:center}.inspector-summary b{display:block;font-size:16px;color:var(--text)}.device-inspector-tabs{display:flex;gap:4px;overflow-x:auto;margin:12px -2px 0;padding:0 2px 7px;border-bottom:1px solid var(--line);scrollbar-width:thin}.device-inspector-tabs button{flex:0 0 auto;padding:7px 9px;font-size:10px}.device-inspector-tabs button[aria-selected="true"]{border-color:#38708a;background:#173043;color:#b9effb}.inspector-tab-content[hidden]{display:none}.inspector-tab-content .section:first-child{margin-top:10px}@media(max-width:560px){.inspector-summary{gap:4px}.inspector-summary span{font-size:8px;padding:7px 3px}.inspector-summary b{font-size:14px}.device-inspector-tabs button{padding:7px 10px}}

/* K30 — local-first investigation case workspace. */
.stage.investigation-active{overflow:hidden}
.stage.investigation-active #scene,.stage.investigation-active #sceneWebGL,.stage.investigation-active .stage-top,.stage.investigation-active #minimap,.stage.investigation-active .legend,.stage.investigation-active #hud{display:none}
.investigation-pane{position:absolute;inset:0;z-index:4;overflow:auto;padding:clamp(14px,2.2vw,30px);background:var(--ss-color-canvas)}
.investigation-head{display:flex;align-items:flex-start;justify-content:space-between;gap:16px;max-width:1500px;margin:0 auto 16px}
.investigation-title{margin:3px 0;font-size:clamp(20px,2vw,28px)}
.investigation-subtitle{margin:4px 0;color:var(--ss-color-text-muted);font-size:10px;line-height:1.55}
.investigation-actions{display:flex;gap:7px;flex-wrap:wrap}
.investigation-actions button,.investigation-primary{min-height:34px;padding:7px 11px}
.investigation-controls{display:grid;grid-template-columns:minmax(0,1.4fr) minmax(120px,.7fr) minmax(180px,1fr);gap:10px;max-width:1500px;margin:0 auto 12px;padding:12px;border:1px solid var(--ss-color-border);border-radius:var(--ss-radius-card);background:var(--ss-color-surface)}
.investigation-field{display:grid;gap:5px;min-width:0;color:var(--ss-color-text-muted);font-size:9px}
.investigation-field select{width:100%;min-width:0;padding:8px;background:var(--ss-color-surface-inset);color:var(--ss-color-text);border:1px solid var(--ss-color-border);border-radius:6px}
.investigation-field strong,.investigation-field small{display:block;overflow-wrap:anywhere}
.investigation-field small{font-size:8px}
.investigation-grid{display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:10px;max-width:1500px;margin:0 auto}
.investigation-card{min-width:0;padding:12px;border:1px solid var(--ss-color-border);border-radius:var(--ss-radius-card);background:var(--ss-color-surface)}
.investigation-card h2{margin:0 0 9px;font-size:13px}
.investigation-card textarea,.investigation-card input{box-sizing:border-box;width:100%;min-height:38px;padding:9px;background:var(--ss-color-surface-inset);color:var(--ss-color-text);border:1px solid var(--ss-color-border);border-radius:6px;font:inherit;font-size:10px}
.investigation-card textarea{min-height:105px;resize:vertical}
.investigation-primary{margin-top:7px}
.investigation-record{margin-top:8px;padding:9px;border:1px solid var(--ss-color-border);border-radius:7px;background:var(--ss-color-surface-raised);overflow-wrap:anywhere}
.investigation-record strong,.investigation-record small{display:block}
.investigation-record strong{font-size:10px}
.investigation-record small{margin-top:3px;color:var(--ss-color-text-muted);font-size:8px}
.investigation-record p{margin:5px 0 0;color:var(--ss-color-text-muted);font-size:9px;white-space:pre-wrap}
.investigation-empty{padding:12px 0;color:var(--ss-color-text-muted);font-size:9px}
.investigation-limitations{max-width:1500px;margin:12px auto;color:var(--ss-color-text-muted);font-size:9px;line-height:1.6}
.investigation-status{position:fixed;z-index:20;right:14px;bottom:12px;max-width:min(560px,calc(100vw - 28px));padding:7px 10px;border:1px solid var(--ss-color-border);border-radius:7px;background:var(--ss-color-surface-raised);color:var(--ss-color-text-muted);font-size:9px;pointer-events:none}
.investigation-status:empty{display:none}.investigation-status[data-state="error"]{border-color:var(--ss-color-risk-high);color:var(--ss-color-risk-high)}
@media(max-width:1050px){.investigation-grid{grid-template-columns:repeat(2,minmax(0,1fr))}.investigation-card:first-child{grid-column:1/-1}}
@media(max-width:820px){.top-actions #investigationToggle{display:none}}
@media(max-width:560px){.investigation-pane{padding:12px 9px}.investigation-head{display:block}.investigation-actions{margin-top:10px}.investigation-controls,.investigation-grid{grid-template-columns:minmax(0,1fr)}.investigation-card:first-child{grid-column:auto}.investigation-card{padding:10px}}


/* K31 — evidence-grounded local investigation assistant. */
.stage.investigation-assistant-active{overflow:hidden}
.stage.investigation-assistant-active #scene,.stage.investigation-assistant-active #sceneWebGL,.stage.investigation-assistant-active .stage-top,.stage.investigation-assistant-active #minimap,.stage.investigation-assistant-active .legend,.stage.investigation-assistant-active #hud{display:none}
.investigation-assistant-pane{position:absolute;inset:0;z-index:4;overflow:auto;padding:clamp(14px,2.2vw,30px);background:var(--ss-color-canvas)}
.investigation-assistant-head,.investigation-assistant-form,.investigation-assistant-scope,.investigation-assistant-history,.investigation-assistant-limitations{max-width:1120px;margin-left:auto;margin-right:auto}
.investigation-assistant-head h1{margin:3px 0;font-size:clamp(20px,2vw,28px)}
.investigation-assistant-form{display:flex;align-items:stretch;gap:9px;margin-top:14px}
.investigation-assistant-form textarea{box-sizing:border-box;flex:1;min-width:0;min-height:76px;padding:12px;background:var(--ss-color-surface);color:var(--ss-color-text);border:1px solid var(--ss-color-border);border-radius:8px;font:inherit;font-size:12px;resize:vertical}
.investigation-assistant-form button{align-self:flex-end;min-height:38px}
.investigation-assistant-scope,.investigation-assistant-limitations{color:var(--ss-color-text-muted);font-size:9px;line-height:1.65}
.investigation-assistant-result{margin:12px 0;padding:14px;border:1px solid var(--ss-color-border);border-radius:var(--ss-radius-card);background:var(--ss-color-surface)}
.investigation-assistant-result h2{margin:0 0 9px;font-size:13px}
.investigation-assistant-answer{font-size:11px;line-height:1.7}
.investigation-assistant-uncertainty{padding:8px 10px;border-left:2px solid var(--ss-color-risk-medium,var(--ss-color-border));background:var(--ss-color-surface-inset);font-size:9px;line-height:1.6}
.investigation-assistant-sources h3{margin:12px 0 7px;font-size:10px}
.investigation-assistant-source{display:grid;gap:4px;margin:7px 0;padding:9px;border:1px solid var(--ss-color-border);border-radius:7px;background:var(--ss-color-surface-raised);overflow-wrap:anywhere}
.investigation-assistant-source strong{font-size:10px}
.investigation-assistant-source small{color:var(--ss-color-text-muted);font-size:8px;line-height:1.5}
.investigation-assistant-open{justify-self:start;margin-top:3px;min-height:27px;padding:4px 8px;font-size:9px}
@media(max-width:820px){.top-actions #investigationAssistantToggle{display:none}}
@media(max-width:560px){.investigation-assistant-pane{padding:12px 9px}.investigation-assistant-form{display:grid;grid-template-columns:1fr}.investigation-assistant-form button{justify-self:start}}


/* UI-01 — shared component, depth, status and motion tokens. */
:root{
 --ss-color-surface-hover:#1b2b3c;--ss-color-surface-active:#1c3548;
 --ss-color-divider:var(--ss-color-border);--ss-color-overlay-scrim:rgba(2,7,13,.68);
 --ss-color-state-loading:var(--ss-color-focus);--ss-color-state-error:var(--ss-color-risk-critical);
 --ss-color-state-warning:var(--ss-color-risk-medium);--ss-color-state-success:var(--ss-color-risk-low);
 --ss-shadow-control:0 2px 6px rgba(0,0,0,.18);
 --ss-shadow-floating:0 12px 32px rgba(0,0,0,.28);
 --ss-shadow-dialog:0 28px 90px rgba(0,0,0,.58);
 --ss-motion-slow:240ms;--ss-ease-standard:cubic-bezier(.2,.7,.2,1);
 --ss-ease-emphasized:cubic-bezier(.2,.8,.2,1);
 --ss-header-height:58px;
}
button{min-height:32px;border-color:var(--ss-color-border-strong);background:var(--ss-color-surface-raised);box-shadow:0 1px 0 rgba(255,255,255,.025) inset;transition:background-color var(--ss-motion-fast) var(--ss-ease-standard),border-color var(--ss-motion-fast) var(--ss-ease-standard),color var(--ss-motion-fast) var(--ss-ease-standard),box-shadow var(--ss-motion-fast) var(--ss-ease-standard),transform var(--ss-motion-fast) var(--ss-ease-standard)}
button:hover:not(:disabled){background:var(--ss-color-surface-hover);border-color:var(--ss-color-focus)}
button:active:not(:disabled){background:var(--ss-color-surface-active);transform:translateY(1px)}
button[aria-pressed="true"],button.active{border-color:var(--ss-color-focus);background:var(--ss-color-surface-active);color:var(--ss-color-text)}
button:disabled{opacity:.48;box-shadow:none}
input,select,textarea{accent-color:var(--ss-color-focus)}
input::placeholder,textarea::placeholder{color:var(--ss-color-text-subtle);opacity:1}
:where(button,a,input,select,textarea,[tabindex]):focus-visible{outline:0;box-shadow:var(--ss-focus-ring)}
:where(a){color:var(--ss-color-accent)}
:where(dialog){box-shadow:var(--ss-shadow-dialog)}


/* UI-02 — navigation hierarchy and constrained responsive shell. */
.topbar{min-width:0;gap:clamp(7px,1vw,14px)}
.primary-nav{display:flex;align-items:center;gap:5px;min-width:0;flex:none}
.primary-nav>button,.nav-overflow>summary{min-height:34px;padding:6px 9px;font-size:10px;white-space:nowrap}
.nav-overflow{position:relative}
.nav-overflow>summary{display:flex;align-items:center;gap:7px;list-style:none;border:1px solid var(--ss-color-border-strong);border-radius:var(--ss-radius-control);background:var(--ss-color-surface-raised);cursor:pointer}
.nav-overflow>summary::-webkit-details-marker{display:none}
.nav-overflow[open]>summary{border-color:var(--ss-color-focus);background:var(--ss-color-surface-active)}
.nav-overflow-menu{position:absolute;top:calc(100% + 8px);right:0;z-index:30;display:grid;grid-template-columns:minmax(0,1fr);gap:4px;min-width:210px;padding:8px;border:1px solid var(--ss-color-border-strong);border-radius:var(--ss-radius-panel);background:var(--ss-color-surface-overlay);box-shadow:var(--ss-shadow-floating)}
.nav-overflow-menu button{text-align:left;min-height:34px;background:transparent;border-color:transparent}
.nav-overflow-menu button:hover{background:var(--ss-color-surface-hover);border-color:var(--ss-color-border)}
.nav-menu-divider{height:1px;margin:4px 2px;background:var(--ss-color-divider)}
.top-actions{gap:5px}
.top-actions button{min-height:34px;padding:6px 9px;font-size:10px}
.workbench-empty-state{position:absolute;z-index:2;inset:0;display:grid;align-content:center;justify-items:center;gap:10px;padding:clamp(20px,4vw,48px);text-align:center;background:radial-gradient(ellipse at 50% 42%,rgba(24,49,68,.72),rgba(8,13,21,.96) 68%)}
.workbench-empty-state[hidden]{display:none}
.workbench-empty-mark{width:50px;height:50px;display:grid;place-items:center;border:1px solid var(--ss-color-border-strong);border-radius:15px;background:var(--ss-color-surface-raised);color:var(--ss-color-focus);font-size:25px;box-shadow:var(--ss-shadow-control)}
.workbench-empty-state h2{margin:4px 0 0;font-size:clamp(17px,2vw,22px)}
.workbench-empty-state p{max-width:440px;margin:0;color:var(--ss-color-text-muted);font-size:11px;line-height:1.6}
.workbench-empty-actions{display:flex;justify-content:center;gap:8px;flex-wrap:wrap;margin-top:4px}
.workbench-empty-actions .primary{border-color:var(--ss-color-focus);background:var(--ss-color-surface-active)}
.investigation-status{display:flex;align-items:center;gap:8px;box-shadow:var(--ss-shadow-floating);pointer-events:none}
.investigation-status[data-state="loading"]:before{content:"";width:11px;height:11px;flex:none;border:2px solid var(--ss-color-border-strong);border-top-color:var(--ss-color-state-loading);border-radius:50%;animation:ss-status-spin .8s linear infinite}
.investigation-status[data-state="loading"]{border-color:var(--ss-color-focus);color:var(--ss-color-text)}
.investigation-status[data-state="error"]{border-color:var(--ss-color-state-error);color:var(--ss-color-state-error)}
@keyframes ss-status-spin{to{transform:rotate(360deg)}}
@media(max-width:1100px){
 .primary-nav{gap:3px}.primary-nav>button,.nav-overflow>summary{padding-inline:7px}
 .snapshot{max-width:12vw}.top-actions button{padding-inline:7px}
}
@media(max-width:820px){
 .topbar{gap:7px;padding-inline:8px}.brand{font-size:11px}.brand small{display:none}
 .snapshot{display:none}.primary-nav{margin-left:auto}.primary-nav>button,.nav-overflow>summary{font-size:9px;padding:6px 7px}
 .top-actions{gap:4px}.top-actions button{font-size:9px;padding:5px 7px}
 .top-actions #inventoryToggle,.top-actions #inspectorToggle{display:inline-flex}
}
@media(max-width:560px){
 .brand{gap:6px;font-size:10px;letter-spacing:0}.mark{width:25px;height:25px}
 .primary-nav{gap:3px}.primary-nav>button,.nav-overflow>summary{min-height:31px;padding:5px 6px;font-size:9px}
 #dashboardToggle,#topologyToggle{font-size:0;min-width:31px}
 #dashboardToggle:after{content:"Home";font-size:9px}
 #topologyToggle:after{content:"3D";font-size:9px}
 .top-actions{gap:3px}.top-actions button{min-height:31px;padding:5px 6px;font-size:9px}
 #commandOpen{font-size:0;min-width:31px}
 #commandOpen:after{content:"⌕";font-size:17px}
 #inventoryToggle,#inspectorToggle{font-size:0;min-width:31px}
 #inventoryToggle:after{content:"Inv";font-size:9px}
 #inspectorToggle:after{content:"Info";font-size:9px}
 .nav-overflow-menu{position:fixed;top:54px;right:8px;max-height:calc(100dvh - 70px);overflow:auto}
 .workbench-empty-state{padding:18px 12px}
 .workbench-empty-actions{display:grid;width:min(100%,230px)}
 .workbench-empty-actions button{width:100%;min-height:40px}
}
@media(prefers-reduced-motion:reduce){.investigation-status[data-state="loading"]:before{animation:none;border-top-color:var(--ss-color-focus)}}


/* UI-05 — deliberate report review, merge/replace confirmation. */
.report-import-dialog{width:min(620px,calc(100vw - 24px));max-width:620px;max-height:min(88dvh,760px);padding:0;overflow:auto;border:1px solid var(--ss-color-border-strong);border-radius:14px;background:var(--ss-color-surface);color:var(--ss-color-text);box-shadow:var(--ss-shadow-dialog)}
.report-import-dialog::backdrop{background:var(--ss-color-overlay-scrim);backdrop-filter:blur(4px)}
.report-import-shell{display:grid;gap:15px;padding:clamp(16px,3vw,24px)}
.report-import-head{display:flex;align-items:flex-start;justify-content:space-between;gap:12px}
.report-import-head h2{margin:0;font-size:18px;letter-spacing:-.02em}
.report-import-head p,.report-import-file{margin:5px 0 0;color:var(--ss-color-text-muted);font-size:11px;line-height:1.55;overflow-wrap:anywhere}
.report-import-metrics{display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:8px;margin:0}
.report-import-metric{display:grid;gap:4px;padding:12px;border:1px solid var(--ss-color-border);border-radius:9px;background:var(--ss-color-surface-raised)}
.report-import-metric dt{color:var(--ss-color-text-muted);font-size:10px}
.report-import-metric dd{margin:0;font-size:20px;font-weight:700;font-variant-numeric:tabular-nums}
.report-import-warnings{padding:10px 12px;border:1px solid color-mix(in srgb,var(--ss-color-state-warning) 42%,var(--ss-color-border));border-radius:9px;background:color-mix(in srgb,var(--ss-color-state-warning) 7%,var(--ss-color-surface))}
.report-import-warnings[hidden]{display:none}
.report-import-warnings strong{font-size:11px;color:var(--ss-color-state-warning)}
.report-import-warnings ul{display:grid;gap:5px;margin:7px 0 0;padding-left:18px;color:var(--ss-color-text-muted);font-size:10px;line-height:1.5}
.report-import-safety{margin:0;color:var(--ss-color-text-muted);font-size:10px;line-height:1.6}
.report-import-actions{display:flex;justify-content:flex-end;gap:8px;flex-wrap:wrap;padding-top:4px;border-top:1px solid var(--ss-color-divider)}
.report-import-actions button{min-height:38px;padding:8px 12px}
.report-import-actions .primary{border-color:var(--ss-color-focus);background:var(--ss-color-surface-active);color:var(--ss-color-text)}
@media(max-width:480px){.report-import-metrics{grid-template-columns:repeat(2,minmax(0,1fr))}.report-import-actions{display:grid;grid-template-columns:1fr}.report-import-actions button{width:100%}}
@media(prefers-reduced-motion:reduce){.report-import-dialog::backdrop{backdrop-filter:none}}


/* UI-06 — operational dashboard visual system and responsive composition. */
.dashboard-pane{
 padding:clamp(14px,2.15vw,30px) clamp(12px,2.5vw,36px) 34px;
 background:
  radial-gradient(ellipse at 84% 0%,rgba(59,130,160,.11),transparent 34rem),
  linear-gradient(180deg,#0c1420 0%,var(--ss-color-canvas) 38rem);
 scrollbar-gutter:stable;
}
.dashboard-pane:focus{outline:none}
.dashboard-pane :where(button):focus-visible{outline:0;box-shadow:var(--ss-focus-ring)}
.dashboard-hero,.dashboard-metrics-section,.dashboard-main-grid,.dashboard-panel,
.dashboard-intelligence,.dashboard-quality{width:100%;max-width:1500px;margin-inline:auto}
.dashboard-hero{
 position:relative;isolation:isolate;overflow:hidden;display:grid;
 grid-template-columns:minmax(0,1fr) auto;align-items:center;gap:24px;
 min-height:178px;padding:clamp(20px,2.6vw,34px);
 border:1px solid #2a4054;border-radius:14px;
 background:linear-gradient(116deg,rgba(17,34,49,.98),rgba(15,25,38,.97) 60%,rgba(20,35,52,.94));
 box-shadow:0 16px 36px rgba(0,0,0,.17),inset 0 1px 0 rgba(255,255,255,.035);
}
.dashboard-hero:before{
 content:"";position:absolute;z-index:-1;inset:0 0 0 auto;width:min(48%,520px);
 background:radial-gradient(ellipse at 70% 48%,rgba(79,190,214,.12),transparent 68%);
 pointer-events:none;
}
.dashboard-hero:after{
 content:"";position:absolute;z-index:-1;top:-45%;right:15%;width:280px;height:280px;
 border:1px solid rgba(111,170,195,.09);border-radius:50%;
 box-shadow:0 0 0 28px rgba(111,170,195,.025),0 0 0 58px rgba(111,170,195,.02);
 pointer-events:none;
}
.dashboard-hero-main{min-width:0}
.dashboard-hero-eyebrow{display:flex;align-items:center;gap:8px;color:#9bb5c8;font-size:9px;font-weight:750;letter-spacing:.16em}
.dashboard-eyebrow-mark{width:7px;height:7px;border-radius:2px;background:var(--ss-color-focus);box-shadow:0 0 14px rgba(98,216,239,.55)}
.dashboard-eyebrow-divider{color:#4c6579}
.dashboard-title{margin:13px 0 7px;font-size:clamp(25px,3vw,36px);font-weight:760;line-height:1.08;letter-spacing:-.045em;color:#f0f5fa}
.dashboard-hero-copy{max-width:680px;margin:0;color:#a9bacb;font-size:12px;line-height:1.65}
.dashboard-snapshot-line{display:flex;align-items:center;gap:8px;flex-wrap:wrap;margin-top:15px;color:#8ca1b5;font:10px/1.4 var(--ss-font-mono)}
.dashboard-snapshot-id{max-width:min(70vw,480px);overflow-wrap:anywhere;color:#c4d5e4}
.dashboard-snapshot-separator{color:#526a7f}
.dashboard-hero-aside{display:grid;justify-items:end;align-content:start;gap:16px;min-width:180px}
.dashboard-stream-badge{display:inline-flex;align-items:center;gap:8px;padding:7px 10px;border:1px solid #354a5e;border-radius:var(--ss-radius-pill);background:rgba(8,16,25,.58);color:#c4d2df;font-size:10px;font-weight:700;white-space:nowrap}
.dashboard-stream-dot{width:7px;height:7px;border-radius:50%;background:#91a1b2}
.dashboard-stream-active{border-color:rgba(100,214,160,.5);color:#9ce6c2}
.dashboard-stream-active .dashboard-stream-dot{background:#64d6a0;box-shadow:0 0 10px rgba(100,214,160,.55)}
.dashboard-stream-connecting{border-color:rgba(242,189,102,.5);color:#f2cb8c}
.dashboard-stream-connecting .dashboard-stream-dot{background:#f2bd66}
.dashboard-stream-interrupted{border-color:rgba(255,110,121,.5);color:#ff9da5}
.dashboard-stream-interrupted .dashboard-stream-dot{background:#ff6e79}
.dashboard-stream-complete{border-color:rgba(108,156,255,.5);color:#a8c4ff}
.dashboard-stream-complete .dashboard-stream-dot{background:#6c9cff}
.dashboard-actions{grid-column:1/-1;display:flex;justify-content:flex-start;gap:7px;flex-wrap:wrap;padding-top:13px;border-top:1px solid rgba(112,151,177,.18)}
.dashboard-actions button{min-height:32px;padding:6px 10px;border-color:#354a5e;background:#152333;color:#c2d2df;font-size:9px;font-weight:680}
.dashboard-actions .dashboard-action-primary{border-color:#438ba0;background:#174052;color:#d8f6fb}
.dashboard-actions .dashboard-route-shortcut{background:transparent;border-color:#2b3e51;color:#a7bac9}
.dashboard-actions button:hover{border-color:var(--ss-color-focus);background:#1a3546}
.dashboard-metrics-section{margin-top:24px}
.dashboard-section-heading{display:flex;align-items:end;justify-content:space-between;gap:12px;margin:0 0 12px}
.dashboard-section-kicker{color:#7893a8;font-size:9px;font-weight:750;letter-spacing:.14em}
.dashboard-section-title{margin:4px 0 0;color:#e6edf5;font-size:16px;font-weight:740;letter-spacing:-.02em}
.dashboard-section-note{color:#8498ac;font-size:10px;text-align:right}
.dashboard-grid{grid-template-columns:repeat(4,minmax(0,1fr));gap:10px;margin:0}
.dashboard-card{
 position:relative;display:grid;grid-template-columns:minmax(0,1fr);align-content:start;gap:0;
 min-height:139px;padding:14px 15px 13px;overflow:hidden;
 border:1px solid #29394c;border-radius:10px;background:linear-gradient(145deg,#121d2a,#101823);
 box-shadow:inset 0 1px 0 rgba(255,255,255,.025);
 transition:transform var(--ss-motion-fast) ease,border-color var(--ss-motion-fast) ease,background var(--ss-motion-fast) ease,box-shadow var(--ss-motion-fast) ease;
}
.dashboard-card:before{content:"";position:absolute;left:0;top:14px;bottom:14px;width:2px;border-radius:0 2px 2px 0;background:#3b8298;opacity:.65}
.dashboard-card:hover{transform:translateY(-2px);border-color:#47748a;background:linear-gradient(145deg,#162536,#121f2c);box-shadow:0 9px 20px rgba(0,0,0,.18)}
.dashboard-card-top{display:flex;align-items:center;justify-content:space-between;margin-bottom:11px}
.dashboard-card-icon{width:29px;height:29px;display:grid;place-items:center;border:1px solid #304a5e;border-radius:8px;background:#132736;color:#73c9dc}
.dashboard-card-icon svg{width:16px;height:16px}
.dashboard-card-open{color:#718da2;font-size:15px}
.dashboard-card-label{margin:0;color:#9bacbe;font-size:10px;font-weight:650}
.dashboard-card-value{display:block;margin-top:4px;color:#f0f5fa;font-size:clamp(24px,2.4vw,30px);font-weight:760;line-height:1.12;letter-spacing:-.035em;font-variant-numeric:tabular-nums}
.dashboard-card-detail{display:block;margin-top:8px;color:#8194a8;font-size:9px;line-height:1.45;overflow-wrap:anywhere}
.dashboard-main-grid{display:grid;grid-template-columns:minmax(0,1.35fr) minmax(290px,.85fr);gap:12px;margin-top:14px;align-items:stretch}
.dashboard-panel{min-width:0;margin-top:14px;padding:17px;border:1px solid #29394c;border-radius:10px;background:linear-gradient(145deg,#111b28,#0f1722);box-shadow:inset 0 1px 0 rgba(255,255,255,.02)}
.dashboard-main-grid>.dashboard-panel{margin-top:0}
.dashboard-panel-kicker{color:#7893a8;font-size:9px;font-weight:750;letter-spacing:.13em}
.dashboard-panel-title{margin:5px 0 0;color:#e5edf5;font-size:14px;font-weight:730;letter-spacing:-.01em}
.dashboard-panel-description{margin:6px 0 0;color:#8498ac;font-size:10px;line-height:1.5}
.dashboard-panel-toolbar{display:flex;align-items:center;justify-content:space-between;gap:10px;margin-top:14px;padding-bottom:9px;border-bottom:1px solid #263547}
.dashboard-result-count{color:#a3b3c2;font-size:10px;font-variant-numeric:tabular-nums}
.dashboard-text-action{padding:4px 0;border:0;background:transparent;color:#79cfe0;font-size:10px;font-weight:700}
.dashboard-text-action:hover{background:transparent;color:#b9edf5}
.dashboard-findings-list{display:grid}
.dashboard-finding-row{
 display:grid;grid-template-columns:auto minmax(0,1fr) auto;align-items:center;gap:11px;
 width:100%;min-width:0;padding:12px 2px;border:0;border-bottom:1px solid #253345;border-radius:0;
 background:transparent;text-align:left;
}
.dashboard-finding-row:last-child{border-bottom:0}
.dashboard-finding-row:hover{background:rgba(80,130,155,.07)}
.dashboard-severity-badge{display:inline-flex;align-items:center;justify-content:center;min-width:61px;padding:4px 7px;border:1px solid #465465;border-radius:5px;color:#acbac9;font-size:8px;font-weight:800;letter-spacing:.06em;text-transform:uppercase}
.dashboard-severity-critical,.dashboard-severity-high{border-color:rgba(255,110,121,.48);background:rgba(255,110,121,.08);color:#ff9ca4}
.dashboard-severity-medium{border-color:rgba(242,189,102,.45);background:rgba(242,189,102,.07);color:#f1cb8c}
.dashboard-severity-low,.dashboard-severity-info{border-color:rgba(145,169,255,.35);color:#a9b8ee}
.dashboard-finding-content{display:block;min-width:0}
.dashboard-finding-title{display:block;overflow:hidden;color:#dce6ef;font-size:11px;font-weight:680;line-height:1.45;text-overflow:ellipsis;white-space:nowrap}
.dashboard-finding-meta{display:flex;gap:6px;align-items:center;flex-wrap:wrap;margin-top:4px;color:#8397aa;font-size:9px}
.dashboard-meta-separator{color:#4d6378}
.dashboard-finding-tail{display:flex;align-items:center;gap:8px}
.dashboard-finding-evidence{color:#8397aa;font-size:9px;white-space:nowrap}
.dashboard-row-arrow{color:#7090a8;font-size:17px}
.dashboard-context-list{display:grid;margin:14px 0 0}
.dashboard-context-row{display:grid;grid-template-columns:minmax(100px,.8fr) minmax(0,1.2fr);gap:10px;padding:9px 0;border-bottom:1px solid #253345}
.dashboard-context-row:last-child{border-bottom:0}
.dashboard-context-row dt{color:#8498ac;font-size:10px}
.dashboard-context-row dd{margin:0;color:#d0dce7;font-size:10px;font-weight:650;text-align:right;overflow-wrap:anywhere}
.dashboard-context-note{margin:12px 0 0;padding:10px 11px;border-left:2px solid #5a829b;background:rgba(66,108,134,.09);color:#91a5b8;font-size:9px;line-height:1.6}
.dashboard-empty-state{padding:16px 12px;border:1px dashed #34475a;border-radius:7px;color:#8fa1b4;font-size:10px;line-height:1.55}
.dashboard-timeline{display:grid;gap:0;margin:14px 0 0;padding:0;list-style:none}
.dashboard-timeline-item{position:relative;display:grid;grid-template-columns:12px minmax(0,1fr) minmax(130px,auto);align-items:center;gap:10px;min-width:0;padding:10px 0;border-bottom:1px solid #253345}
.dashboard-timeline-item:last-child{border-bottom:0}
.dashboard-timeline-marker{position:relative;width:7px;height:7px;border:1px solid #72b9ca;border-radius:50%;background:#163747;box-shadow:0 0 0 3px rgba(98,216,239,.07)}
.dashboard-timeline-body{display:grid;gap:3px;min-width:0}
.dashboard-timeline-title{overflow:hidden;color:#d4e0eb;font-size:10px;font-weight:650;text-overflow:ellipsis;white-space:nowrap}
.dashboard-timeline-meta{color:#8297aa;font-size:9px;overflow-wrap:anywhere}
.dashboard-timeline-time{color:#9aafc1;font:9px/1.45 var(--ss-font-mono);text-align:right;white-space:nowrap}
.dashboard-intelligence{margin-top:24px}
.dashboard-chart-grid{display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:10px}
.dashboard-chart-card{min-width:0;padding:15px;border:1px solid #29394c;border-radius:9px;background:linear-gradient(145deg,#111b28,#0f1722)}
.dashboard-chart-head{min-height:43px}
.dashboard-chart-title{margin:0;color:#dfe8f0;font-size:11px;font-weight:720}
.dashboard-chart-description{margin:4px 0 0;color:#8397aa;font-size:9px;line-height:1.4}
.dashboard-chart-list{display:grid;gap:10px;margin-top:14px}
.dashboard-chart-row{display:grid;gap:5px;min-width:0}
.dashboard-chart-labels{display:flex;justify-content:space-between;align-items:center;gap:10px;min-width:0}
.dashboard-chart-label{min-width:0;overflow:hidden;color:#adbdcb;font-size:9px;text-overflow:ellipsis;white-space:nowrap}
.dashboard-chart-value{flex:none;color:#e0e9f1;font-size:10px;font-variant-numeric:tabular-nums}
.dashboard-chart-track{height:5px;overflow:hidden;border-radius:var(--ss-radius-pill);background:#202e3d}
.dashboard-chart-fill{display:block;height:100%;min-width:0;border-radius:inherit;background:linear-gradient(90deg,#397d91,#65c6d7)}
.dashboard-chart-detail{color:#748a9e;font-size:8px}
.dashboard-chart-empty{margin-top:13px}
.dashboard-quality{margin-top:14px;margin-bottom:24px}
.dashboard-quality-grid{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:9px;margin-top:14px}
.dashboard-quality-item{min-width:0;padding:12px;border:1px solid #26374a;border-radius:7px;background:#111b27}
.dashboard-quality-label{display:block;color:#94a7b8;font-size:9px;line-height:1.45}
.dashboard-quality-value{display:block;margin-top:6px;color:#e5edf5;font-size:20px;font-weight:750;font-variant-numeric:tabular-nums}
.dashboard-quality-detail{display:block;margin-top:4px;color:#788fa3;font-size:8px;line-height:1.4}
.dashboard-disclaimer{margin:13px 0 0;padding:10px 12px;border:1px solid #293a4d;border-radius:7px;background:rgba(18,31,45,.65);color:#8fa3b6;font-size:9px;line-height:1.6}
@media(max-width:1180px){
 .dashboard-grid{grid-template-columns:repeat(4,minmax(0,1fr))}
 .dashboard-card{padding:12px;min-height:132px}
 .dashboard-main-grid{grid-template-columns:minmax(0,1.15fr) minmax(260px,.85fr)}
 .dashboard-chart-grid{grid-template-columns:repeat(2,minmax(0,1fr))}
}
@media(max-width:900px){
 .dashboard-hero{grid-template-columns:minmax(0,1fr);gap:18px}
 .dashboard-hero-aside{grid-template-columns:minmax(0,1fr);align-items:center;justify-items:start}
 .dashboard-actions{justify-content:flex-start}
 .dashboard-main-grid{grid-template-columns:minmax(0,1fr)}
}
@media(max-width:620px){
 .dashboard-pane{padding:12px 10px 24px}
 .dashboard-hero{min-height:0;padding:18px 15px;border-radius:10px}
 .dashboard-hero:after{right:-15%;top:-65%}
 .dashboard-title{font-size:27px}
 .dashboard-hero-copy{font-size:11px}
 .dashboard-hero-aside{grid-template-columns:minmax(0,1fr);gap:12px}
 .dashboard-actions{gap:6px}
 .dashboard-actions button{min-height:34px;padding:6px 8px}
 .dashboard-actions{justify-content:flex-start}
 .dashboard-actions button{min-height:36px}
 .dashboard-section-heading{align-items:flex-start;flex-direction:column;gap:5px}
 .dashboard-section-note{text-align:left}
 .dashboard-grid{grid-template-columns:repeat(2,minmax(0,1fr));gap:7px}
 .dashboard-card{min-height:125px;padding:11px 10px}
 .dashboard-card-value{font-size:25px}
 .dashboard-card-detail{font-size:8px}
 .dashboard-main-grid{gap:10px;margin-top:10px}
 .dashboard-panel{padding:13px}
 .dashboard-finding-row{grid-template-columns:auto minmax(0,1fr);gap:8px}
 .dashboard-finding-tail{grid-column:2;justify-content:space-between}
 .dashboard-timeline-item{grid-template-columns:10px minmax(0,1fr);gap:8px}
 .dashboard-timeline-time{grid-column:2;text-align:left;font-size:8px}
 .dashboard-chart-grid{grid-template-columns:minmax(0,1fr);gap:8px}
 .dashboard-chart-card{padding:13px}
 .dashboard-chart-head{min-height:0}
 .dashboard-quality-grid{grid-template-columns:repeat(2,minmax(0,1fr));gap:7px}
 .dashboard-quality-item{padding:10px}
}
@media(max-width:360px){
 .dashboard-card{padding:10px 9px}
 .dashboard-card-icon{width:25px;height:25px}
 .dashboard-card-value{font-size:23px}
 .dashboard-card-detail{overflow-wrap:anywhere}
 .dashboard-severity-badge{min-width:54px;padding-inline:5px}
 .dashboard-context-row{grid-template-columns:minmax(85px,.8fr) minmax(0,1.2fr)}
}
@media(prefers-reduced-motion:reduce){
 .dashboard-card{transition:none}
 .dashboard-card:hover{transform:none}
}
@media(forced-colors:active){
 .dashboard-hero,.dashboard-card,.dashboard-panel,.dashboard-chart-card,.dashboard-quality-item{border:1px solid CanvasText}
 .dashboard-stream-badge,.dashboard-severity-badge{border:1px solid CanvasText;color:CanvasText}
 .dashboard-chart-track{border:1px solid CanvasText}
 .dashboard-chart-fill{background:Highlight}
}



/* UI-07 asset inventory and finding review */
.ui07-inventory-toolbar,.ui07-findings-toolbar{display:grid;grid-template-columns:minmax(0,1fr) auto;gap:7px;padding:8px 9px;border-bottom:1px solid var(--line);background:#101a27}
.ui07-findings-toolbar{grid-template-columns:minmax(150px,1fr) auto auto;position:sticky;top:0;z-index:2}
.ui07-search,.ui07-sort{min-width:0;width:100%;background:#0b111a;color:var(--text);border:1px solid var(--line);border-radius:7px;padding:8px;font:inherit;font-size:11px}
.ui07-list-summary,.ui07-finding-summary{padding:8px 11px;color:var(--muted);font-size:10px;border-bottom:1px solid var(--line)}
.ui07-inventory-group{padding:0 3px}
.ui07-asset-row{align-items:flex-start;min-width:0}
.ui07-asset-row .item-main{display:grid;gap:2px}
.ui07-asset-row .item-sub{overflow-wrap:anywhere;white-space:normal}
.ui07-asset-row .pill{margin-top:3px}
.ui07-finding-card{display:flex;width:calc(100% - 16px);flex-direction:column;align-items:stretch;gap:7px;margin:8px;padding:12px;text-align:left;background:#101a27;border:1px solid #293b50;border-radius:9px;color:var(--text);cursor:pointer}
.ui07-finding-card:hover,.ui07-finding-card:focus-visible{border-color:#4b91ad;background:#142334;outline:none}
.ui07-finding-card-top{display:flex;align-items:center;gap:8px;flex-wrap:wrap}
.ui07-finding-card .finding-title{font-size:13px;line-height:1.45}
.ui07-finding-card .finding-desc{display:block;color:var(--muted);font-size:11px;line-height:1.5}
.ui07-finding-footer{color:var(--muted);font-size:10px;border-top:1px solid #263647;padding-top:7px}
.ui07-finding-meta{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:7px;margin-top:12px}
.ui07-meta-cell{display:grid;gap:3px;background:#0d1621;border:1px solid #243448;border-radius:7px;padding:9px;min-width:0}
.ui07-meta-cell strong{overflow-wrap:anywhere;font-size:12px}
.ui07-meta-cell span{color:var(--muted);font-size:10px}
.ui07-linked-asset{border-color:#26394c}
.ui07-integrity-note{border-top:1px solid var(--line);padding-top:10px;line-height:1.5}
.ui07-empty{margin:12px}
@media(max-width:820px){.ui07-findings-toolbar{grid-template-columns:1fr 1fr}.ui07-findings-toolbar .ui07-search{grid-column:1/-1}.ui07-finding-card{width:calc(100% - 12px);margin:6px}.ui07-finding-meta{grid-template-columns:repeat(2,minmax(0,1fr))}}
@media(max-width:420px){.ui07-inventory-toolbar{grid-template-columns:1fr}.ui07-findings-toolbar{grid-template-columns:1fr}.ui07-findings-toolbar .ui07-search{grid-column:auto}.ui07-finding-card-top{gap:5px}}

/* UI-09 — evidence-aware 3D scene layers and responsive interaction surfaces. */
.scene-layer-panel{position:absolute;z-index:4;top:66px;left:14px;display:flex;flex-wrap:wrap;gap:5px;max-width:min(650px,calc(100% - 220px));padding:7px;border:1px solid #2c4054;border-radius:10px;background:rgba(9,16,25,.88);box-shadow:0 10px 28px #0005;backdrop-filter:blur(10px)}
.scene-layer-panel button{min-height:27px;padding:4px 8px;border-color:#354d64;background:#122031;color:#c5d6e8;font-size:9px;white-space:nowrap}
.scene-layer-panel button[aria-pressed="false"]{opacity:.5;text-decoration:line-through;background:#0d151f}
.scene-layer-panel button:focus-visible{outline:2px solid var(--ss-color-focus);outline-offset:2px}
.scene-hover-card{position:absolute;z-index:7;display:grid;gap:4px;min-width:190px;max-width:min(320px,calc(100% - 16px));padding:10px 12px;border:1px solid #52718d;border-radius:9px;background:rgba(7,14,23,.97);box-shadow:0 12px 32px #0009;color:#e5eef7;font-size:10px;pointer-events:none;overflow-wrap:anywhere}
.scene-hover-card[hidden],.scene-context-menu[hidden]{display:none}
.scene-hover-card strong{font-size:12px}.scene-hover-card span{color:#aabed1;line-height:1.45}
.scene-context-menu{position:absolute;z-index:9;display:grid;gap:3px;min-width:190px;padding:6px;border:1px solid #45617c;border-radius:10px;background:#0e1926;box-shadow:0 16px 38px #000a}
.scene-context-menu button{min-height:32px;text-align:left;background:transparent;border-color:transparent;font-size:10px}
.scene-context-menu button:hover,.scene-context-menu button:focus-visible{background:#1b3044;border-color:#38536c}
@media(max-width:820px){.scene-layer-panel{top:94px;left:7px;right:7px;max-width:none;gap:4px;padding:5px}.scene-layer-panel button{min-height:26px;padding:4px 6px;font-size:8px}.scene-hover-card{max-width:min(270px,calc(100% - 12px))}}
@media(max-width:560px){.scene-layer-panel{top:93px;left:5px;right:5px;justify-content:flex-start}.scene-layer-panel button{min-height:25px;padding:3px 5px}}
@media(prefers-reduced-motion:reduce){.scene-layer-panel button,.scene-context-menu button{transition:none!important;scroll-behavior:auto!important}}

/* Keep scene-only hit targets out of every non-topology investigation surface. */
html[data-active-panel]:not([data-active-panel="details"]) .scene-layer-panel,
html[data-active-panel]:not([data-active-panel="details"]) .scene-hover-card,
html[data-active-panel]:not([data-active-panel="details"]) .scene-context-menu{display:none!important}
</style>
</head>
<body>
<div class="app">
<a class="skip-link" href="#scene">Skip to topology workspace</a>
<header class="topbar">
  <div class="brand"><div class="mark">◈</div><div>SPECTRASCAN<small>Network investigation workbench</small></div></div>
  <div class="snapshot" id="snapshot" aria-live="polite"></div>
  <nav class="primary-nav" aria-label="Primary workbench navigation">
    <button id="dashboardToggle" type="button" data-tab="dashboard">Dashboard</button>
    <button id="topologyToggle" type="button" data-tab="details">Topology</button>
    <details class="nav-overflow" id="workbenchMore">
      <summary aria-label="More workbench tools">More <span aria-hidden="true">⌄</span></summary>
      <div class="nav-overflow-menu" role="group" aria-label="Additional workbench tools">
        <button id="attackSurfaceToggle" type="button" data-tab="attack-surface">Attack Surface</button>
        <button id="attackPathsToggle" type="button" data-tab="attack-paths">Attack Paths</button>
        <button id="digitalTwinToggle" type="button" data-tab="digital-twin">Digital Twin</button>
        <button id="securityGraphToggle" type="button" data-tab="security-graph">Security Graph</button>
        <button id="investigationToggle" type="button" data-tab="investigation">Investigation</button>
        <button id="investigationAssistantToggle" type="button" data-tab="investigation-assistant">Assistant</button>
        <div class="nav-menu-divider"></div>
        <button id="exportJson" type="button">Export topology JSON</button>
        <button id="exportPng" type="button">Export view as PNG</button>
        <button id="fullscreen" type="button">Toggle fullscreen</button>
      </div>
    </details>
  </nav>
  <div class="top-actions">
    <button id="commandOpen" type="button" aria-haspopup="dialog" aria-controls="commandDialog" title="Search and commands (Ctrl+K)">Search</button>
    <button id="inventoryToggle" type="button" aria-controls="left" aria-expanded="false">Inventory</button>
    <button id="inspectorToggle" type="button" aria-controls="right" aria-expanded="false">Inspector</button>
  </div>
</header>
<dialog id="commandDialog" class="command-dialog" aria-labelledby="commandTitle"><div class="command-shell"><div class="command-heading"><div><div class="eyebrow">SpectraScan navigation</div><h2 id="commandTitle">Search &amp; commands</h2></div><button id="commandClose" type="button" aria-label="Close command palette">Esc</button></div><input id="commandSearch" type="search" autocomplete="off" placeholder="Search hosts, IPs, services, ports, findings…" aria-label="Search workbench data"><div id="commandStatus" class="command-status" role="status" aria-live="polite"></div><div id="commandResults" class="command-results" role="listbox" aria-label="Search results"></div><div class="command-footer"><span>↑ ↓ Navigate</span><span>Enter Open</span><span>Esc Close</span><kbd>Ctrl K</kbd></div></div></dialog>
<dialog id="reportImportDialog" class="report-import-dialog" aria-labelledby="reportImportTitle" aria-describedby="reportImportFileName">
  <div class="report-import-shell">
    <header class="report-import-head">
      <div><h2 id="reportImportTitle">Review scan report</h2><p id="reportImportFileName">Validate the detected format and contents before applying this report.</p></div>
    </header>
    <dl id="reportImportMetrics" class="report-import-metrics" aria-label="Report contents"></dl>
    <div id="reportImportWarnings" class="report-import-warnings" hidden></div>
    <p class="report-import-safety">Merge keeps existing assets, relationships, findings and available history while combining matching evidence records. Replace loads this report as the current Workbench dataset. Neither option modifies the original report file.</p>
    <form method="dialog" class="report-import-actions">
      <button id="reportImportCancel" value="cancel" type="submit">Cancel import</button>
      <button id="reportImportMerge" value="merge" type="submit">Merge with current data</button>
      <button id="reportImportReplace" class="primary" value="replace" type="submit">Replace current data</button>
    </form>
  </div>
</dialog>
<div class="layout">
<div class="layout-scrim" id="layoutScrim" hidden></div>
<aside class="left" id="left" aria-label="Network inventory">
  <div class="panel-head"><div class="eyebrow">Explore</div><div class="panel-title">Network inventory</div>
    <input id="search" class="search" type="search" placeholder="Search nodes, addresses, services…" aria-label="Search network inventory">
    <div class="filters"><select id="kindFilter" aria-label="Filter node type"><option value="all">All entity types</option></select><select id="classFilter" aria-label="Filter classification"><option value="all">All evidence</option><option value="observed">Observed</option><option value="inferred">Inferred</option><option value="unidentified">Unidentified</option></select></div>
    <div class="filters"><select id="layerFilter" aria-label="Visible topology layer"><option value="all">All layers</option><option value="network">Network infrastructure</option><option value="assets">Devices and hosts</option><option value="services">Services and ports</option><option value="security">Security findings</option></select></div>
    <div class="filters"><select id="zoneFilter" aria-label="Filter VLAN or network zone"><option value="all">All network zones</option></select><select id="riskFilter" aria-label="Filter risk level"><option value="all">All risk levels</option><option value="high">High risk</option><option value="medium">Medium risk</option><option value="low">Low risk</option><option value="none">No linked finding</option></select></div>
    <div class="filters"><input id="portFilter" class="search" style="margin-top:0" inputmode="numeric" placeholder="Port number" aria-label="Filter by service port"><select id="protocolFilter" aria-label="Filter protocol"><option value="all">All protocols</option><option value="tcp">TCP</option><option value="udp">UDP</option><option value="icmp">ICMP</option></select></div><label class="check"><input id="showEdges" type="checkbox" checked> Show relationships</label><label class="check"><input id="showZones" type="checkbox" checked> Show network zones</label>
    <details class="advanced-filters" id="advancedFiltersPanel">
      <summary class="advanced-filter-head"><h3 id="advancedFilterTitle">Advanced investigation filters</h3><span class="muted">Local · evidence-aware</span></summary>
      <div class="advanced-filter-body">
      <div class="advanced-filter-row"><label for="advancedFilterLogic">Combine</label><select id="advancedFilterLogic"><option value="and">All conditions (AND)</option><option value="or">Any condition (OR)</option></select></div>
      <div class="advanced-filter-row"><label for="advancedFilterField">Field</label><select id="advancedFilterField">
        <optgroup label="Assets"><option value="asset.hostname">Hostname</option><option value="asset.ip">IP / identity</option><option value="asset.os">Operating system</option><option value="asset.type">Asset type</option><option value="asset.classification">Evidence classification</option><option value="asset.status">Reported status</option></optgroup>
        <optgroup label="Services"><option value="service.port">Port</option><option value="service.protocol">Protocol</option><option value="service.name">Service name</option><option value="service.state">Service state</option><option value="service.exposure">Exposure / state</option></optgroup>
        <optgroup label="Security findings"><option value="finding.severity">Severity</option><option value="finding.type">Finding type</option><option value="finding.confidence">Confidence (percent)</option><option value="finding.evidence_status">Evidence status</option></optgroup>
        <optgroup label="Relationships"><option value="relationship.type">Relationship type</option><option value="relationship.direction">Direction</option><option value="relationship.classification">Evidence classification</option></optgroup>
      </select></div>
      <div class="advanced-filter-row"><label for="advancedFilterOperator">Operator</label><select id="advancedFilterOperator"><option value="contains">Contains</option><option value="not_contains">Does not contain</option><option value="is">Is</option><option value="is_not">Is not</option><option value="equals">Equals (number)</option><option value="greater">Greater than</option><option value="less">Less than</option><option value="exists">Has a value</option><option value="missing">Is missing</option></select></div>
      <div class="advanced-filter-row"><label for="advancedFilterValue">Value</label><input id="advancedFilterValue" class="search" style="margin:0" placeholder="e.g. 443, linux, observed"></div>
      <div class="advanced-filter-actions"><button id="advancedFilterAdd" type="button">Add condition</button><button id="advancedFilterClear" type="button">Clear filters</button></div>
      <div id="advancedFilterChips" class="advanced-filter-chips" aria-label="Active filter conditions"></div>
      <div id="advancedFilterSummary" class="advanced-filter-summary" role="status" aria-live="polite"></div>
      <div class="advanced-filter-presets"><label for="advancedPresetSelect">Saved presets</label><select id="advancedPresetSelect"><option value="">Saved presets</option></select>
        <div class="advanced-filter-actions"><button id="advancedPresetSave" type="button">Save</button><button id="advancedPresetApply" type="button">Apply</button><button id="advancedPresetRename" type="button">Rename</button><button id="advancedPresetDelete" type="button">Delete</button></div>
      </div>
      <div id="advancedFilterStatus" class="advanced-filter-status" role="status" aria-live="polite"></div>
      </div>
    </details>
  </div>
  <div class="scroll inventory" id="inventory" role="list" aria-label="Network entities"></div>
  <div class="foot" id="inventoryCount"></div>
</aside>
<main class="stage" id="workspace" aria-label="Topology workspace">
  <section id="dashboardPane" class="dashboard-pane" aria-label="Operational dashboard" hidden></section>
  <section id="attackSurfacePane" class="attack-surface-pane" aria-label="Attack surface visualization" hidden></section>
  <section id="attackPathsPane" class="attack-paths-pane" aria-label="Attack path visualization" hidden></section>
  <section id="digitalTwinPane" class="digital-twin-pane" aria-label="Time-aware network digital twin" hidden></section>
  <section id="securityGraphPane" class="security-graph-pane" aria-label="Evidence-qualified security relationship graph" hidden></section>
  <section id="investigationPane" class="investigation-pane" aria-label="Investigation case workspace" hidden></section>
  <section id="investigationAssistantPane" class="investigation-assistant-pane" aria-label="Evidence-grounded investigation assistant" hidden></section>
  <canvas id="scene" aria-label="Interactive three-dimensional network topology. Drag to orbit, Shift-drag or middle-drag to pan, scroll or use +/- to zoom, double-click to focus, right-click for context selection, and use arrow keys to navigate." tabindex="0"></canvas>
  <section class="workbench-empty-state" id="workbenchEmptyState" aria-labelledby="workbenchEmptyTitle" aria-describedby="workbenchEmptyDescription" hidden>
    <div class="workbench-empty-mark" aria-hidden="true">◈</div>
    <h2 id="workbenchEmptyTitle">No topology data loaded</h2>
    <p id="workbenchEmptyDescription">The current snapshot contains no renderable network entities. Import a supported scan report to populate the inventory and investigation views.</p>
    <div class="workbench-empty-actions"><button id="emptyImportReport" class="primary" type="button">Import scan report</button><button id="emptyInventory" type="button">Open inventory</button></div>
  </section>
  <div class="stage-top"><div><div class="stage-title">3D TOPOLOGY / LIVE INSPECTION</div><div class="stage-sub" id="stageSub">Evidence-backed model · animated signals are illustrative, not live packet capture</div></div>
    <div class="stage-tools"><select id="relationshipFilter" aria-label="Relationship category"><option value="all">All relationships</option><option value="physical">Physical</option><option value="logical">Logical</option><option value="routing">Routing</option><option value="service">Service</option><option value="dependency">Dependency</option><option value="other">Other / unclassified</option></select><select id="layoutMode" aria-label="Topology layout"><option value="layered">Type layers</option><option value="hierarchical">Directed hierarchy</option><option value="radial">Radial layout</option><option value="concentric">Relationship degree rings</option><option value="subnet">Subnet layout</option><option value="clustered">Network clusters</option><option value="force">Force-directed layout</option></select><button id="fitView" title="Fit all visible entities">Fit</button><button id="signalToggle" aria-pressed="true" title="Animate observed relationships; this is a visual aid, not live traffic">Signals: on</button><button id="resetView" title="Reset camera (R)">Reset view</button><button id="toggleLabels">Labels: on</button></div></div>
  <div id="sceneLayers" class="scene-layer-panel" role="group" aria-label="3D scene visibility layers">
    <button type="button" data-scene-layer="devices" aria-pressed="true">Devices</button>
    <button type="button" data-scene-layer="segments" aria-pressed="true">Segments</button>
    <button type="button" data-scene-layer="subnets" aria-pressed="true">Subnets</button>
    <button type="button" data-scene-layer="relationships" aria-pressed="true">Relationships</button>
    <button type="button" data-scene-layer="traffic" aria-pressed="true">Recorded traffic</button>
    <button type="button" data-scene-layer="findings" aria-pressed="true">Findings</button>
    <button type="button" data-scene-layer="attackPaths" aria-pressed="true">Attack paths</button>
    <button type="button" data-scene-layer="history" aria-pressed="true">History</button>
    <button type="button" data-scene-layer="boundaries" aria-pressed="true">Boundaries</button>
  </div>
  <div id="sceneHoverCard" class="scene-hover-card" role="status" aria-live="polite" hidden></div>
  <div id="sceneContextMenu" class="scene-context-menu" role="menu" aria-label="Scene entity actions" hidden>
    <button type="button" role="menuitem" data-scene-action="inspect">Inspect selected item</button>
    <button type="button" role="menuitem" data-scene-action="focus">Focus in scene</button>
    <button type="button" role="menuitem" data-scene-action="source">Set source / inspect source endpoint</button>
    <button type="button" role="menuitem" data-scene-action="target">Trace to target / inspect target endpoint</button>
    <button type="button" role="menuitem" data-scene-action="copy">Copy stable identifier</button>
  </div>
  <canvas id="minimap" width="180" height="120" aria-label="Top-down topology minimap. Click to center the main view." title="Topology minimap · click to center"></canvas>
  <div class="legend"><span><i class="dot" style="background:#62d8ef"></i>Host / Network</span><span><i class="dot" style="background:#b99aff"></i>Device</span><span><i class="dot" style="background:#64d6a0"></i>Service</span><span><i class="dot" style="background:#f2bd66"></i>Inferred</span><span><i class="dot" style="background:#64d6a0"></i>Observed signal</span><span><i class="dot" style="background:#ff6e79"></i>High risk</span><span><i class="dot" style="background:#f2bd66"></i>Medium risk</span><span><i class="dot" style="background:#91a9ff"></i>Low risk</span></div>
  <div class="hud" id="hud">Drag to rotate · Wheel to zoom · Click to inspect</div><div class="toast" id="toast" role="status"></div>
</main>
<aside class="right" id="right" aria-label="Investigation inspector">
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
<input id="investigationImportFile" type="file" accept="application/json,.json" hidden><input id="scanReportImportFile" type="file" accept=".json,.xml,.csv,application/json,application/xml,text/xml,text/csv" hidden><div id="investigationStatus" class="investigation-status" role="status" aria-live="polite" aria-atomic="true"></div>
<div class="sr-only" id="announcer" aria-live="polite"></div>
<script>
__FRONTEND_BUNDLE__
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

def _normalize_payload(source: Any, *, include_temporal_twin: bool = True, include_security_relationship_graph: bool = True) -> dict[str, Any]:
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
        "security_intelligence": payload.get("security_intelligence", payload.get("security_intelligence_report", payload.get("security_report"))),
        "identity_records": payload.get("identity_records", []),
    }
    if not isinstance(normalized["history_snapshots"], list) or len(normalized["history_snapshots"]) > 50:
        raise ValueError("history_snapshots must be an array of at most 50 snapshots")
    normalized_snapshots = []
    snapshot_ids = set()
    for item in normalized["history_snapshots"]:
        if not isinstance(item, Mapping) or not isinstance(item.get("topology"), Mapping):
            raise ValueError("each historical snapshot must contain a topology object")
        snapshot = _normalize_payload({"topology": item["topology"]}, include_temporal_twin=False, include_security_relationship_graph=False)["topology"]
        if snapshot["snapshot_id"] in snapshot_ids:
            raise ValueError("historical snapshot IDs must be unique")
        snapshot_ids.add(snapshot["snapshot_id"])
        diff = item.get("diff")
        if diff is not None and not isinstance(diff, Mapping):
            raise ValueError("historical snapshot diff must be an object")
        normalized_snapshots.append({"topology": snapshot, **({"diff": dict(diff)} if diff is not None else {})})
    normalized["history_snapshots"] = normalized_snapshots
    if normalized["security_intelligence"] is not None:
        if hasattr(normalized["security_intelligence"], "to_dict") and callable(normalized["security_intelligence"].to_dict):
            normalized["security_intelligence"] = normalized["security_intelligence"].to_dict()
        if not isinstance(normalized["security_intelligence"], Mapping):
            raise ValueError("security_intelligence must be a report or object")
    if not isinstance(normalized["identity_records"], list) or len(normalized["identity_records"]) > 50000 or any(not isinstance(item, Mapping) for item in normalized["identity_records"]):
        raise ValueError("identity_records must be an array of at most 50000 objects")
    if not normalized["identity_records"] and isinstance(normalized["security_intelligence"], Mapping):
        identity_rows = normalized["security_intelligence"].get("identities", [])
        if not isinstance(identity_rows, list) or len(identity_rows) > 50000 or any(not isinstance(item, Mapping) for item in identity_rows):
            raise ValueError("security intelligence identities must be an array of at most 50000 objects")
        normalized["identity_records"] = identity_rows
    input_encoded = json.dumps(normalized, ensure_ascii=False, separators=(",", ":"), allow_nan=False)
    if len(input_encoded.encode("utf-8")) > MAX_VIEWER_INPUT_BYTES:
        raise ValueError("topology payload exceeds the 32 MiB viewer input limit")
    if include_security_relationship_graph:
        normalized["security_relationship_graph"] = build_security_relationship_graph(
            normalized["topology"], security_intelligence=normalized["security_intelligence"],
            identity_records=normalized["identity_records"])
    twin_snapshots = list(normalized_snapshots)
    if normalized["topology"]["snapshot_id"] not in snapshot_ids:
        twin_snapshots.append({"topology": normalized["topology"], "diff": normalized["active_snapshot_diff"]})
    if include_temporal_twin:
        normalized["temporal_twin"] = build_temporal_twin(twin_snapshots)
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
    if len(encoded.encode("utf-8")) > MAX_VIEWER_OUTPUT_BYTES:
        raise ValueError("viewer bootstrap payload exceeds the 64 MiB output limit")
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
    html = _HTML.replace("__FRONTEND_BUNDLE__", build_frontend_bundle())
    html = html.replace("__TOPOLOGY_DATA__", encoded)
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
