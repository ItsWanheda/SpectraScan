"""Deterministic secure builder for offline frontend modules."""
from __future__ import annotations
import json,os,re,stat
from pathlib import Path
from typing import Any
FRONTEND_DIR=Path(__file__).resolve().parent
MANIFEST_SCHEMA="spectrascan-frontend-manifest"
MAX_MANIFEST_BYTES=65536
MAX_MODULE_BYTES=262144
MAX_BUNDLE_BYTES=2097152
_ID=re.compile(r"^[a-z][a-z0-9_-]{0,31}$")
class FrontendBuildError(ValueError):
    """Invalid frontend manifest or unsafe module source."""
def _read_regular_file(path:Path,limit:int,label:str)->bytes:
    try:
        if path.is_symlink():raise FrontendBuildError(f"{label} must not be a symbolic link")
        before=path.stat()
        if not stat.S_ISREG(before.st_mode):raise FrontendBuildError(f"{label} must be a regular file")
        if before.st_size>limit:raise FrontendBuildError(f"{label} exceeds its {limit}-byte limit")
        with path.open("rb") as handle:
            after=os.fstat(handle.fileno())
            if not stat.S_ISREG(after.st_mode) or (before.st_dev,before.st_ino)!=(after.st_dev,after.st_ino):raise FrontendBuildError(f"{label} changed while being opened")
            data=handle.read(limit+1)
        if len(data)>limit:raise FrontendBuildError(f"{label} exceeds its {limit}-byte limit")
        return data
    except OSError as exc:raise FrontendBuildError(f"unable to read {label}") from exc
def read_frontend_manifest(frontend_dir:Path|str|None=None)->dict[str,Any]:
    root=Path(frontend_dir) if frontend_dir is not None else FRONTEND_DIR
    if root.is_symlink() or not root.is_dir():raise FrontendBuildError("frontend directory must be a real directory")
    raw=_read_regular_file(root/"manifest.json",MAX_MANIFEST_BYTES,"frontend manifest")
    try:m=json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError,json.JSONDecodeError) as exc:raise FrontendBuildError("manifest must be UTF-8 JSON") from exc
    if not isinstance(m,dict) or m.get("schema")!=MANIFEST_SCHEMA:raise FrontendBuildError("unsupported frontend manifest schema")
    if m.get("version")!="1.0.0" or m.get("delivery")!="single-inline-classic-script":raise FrontendBuildError("unsupported manifest version/delivery")
    if m.get("wrapper")!="strict-iife":raise FrontendBuildError("frontend bundle requires strict IIFE wrapper")
    modules=m.get("modules")
    if not isinstance(modules,list) or not modules or len(modules)>32:raise FrontendBuildError("manifest needs 1..32 modules")
    loaded=set()
    for item in modules:
        if not isinstance(item,dict):raise FrontendBuildError("module records must be objects")
        mid,rel,deps=item.get("id"),item.get("path"),item.get("depends_on")
        if not isinstance(mid,str) or not _ID.fullmatch(mid) or mid in loaded:raise FrontendBuildError("module IDs must be unique canonical identifiers")
        if not isinstance(rel,str) or not rel or "\\" in rel:raise FrontendBuildError(f"invalid path for {mid}")
        path=Path(rel)
        if path.is_absolute() or any(part in {"",".",".."} for part in path.parts) or path.suffix!=".js":raise FrontendBuildError(f"unsafe source path for {mid}")
        if not isinstance(deps,list) or any(not isinstance(dep,str) or dep not in loaded for dep in deps) or len(set(deps))!=len(deps):raise FrontendBuildError(f"module {mid} has missing, cyclic or duplicate dependencies")
        loaded.add(mid)
    if m.get("entrypoint") not in loaded or m.get("entrypoint")!=modules[-1].get("id"):raise FrontendBuildError("entrypoint must be the final module")
    return m
def build_frontend_bundle(frontend_dir:Path|str|None=None)->str:
    root=Path(frontend_dir) if frontend_dir is not None else FRONTEND_DIR
    m=read_frontend_manifest(root)
    chunks=["/* SpectraScan frontend bundle 1.0.0; deterministic. */","(function () {",'"use strict";']
    for item in m["modules"]:
        raw=_read_regular_file(root/item["path"],MAX_MODULE_BYTES,f"module {item['id']}")
        try:source=raw.decode("utf-8")
        except UnicodeDecodeError as exc:raise FrontendBuildError(f"module {item['id']} is not UTF-8") from exc
        if "\x00" in source or "</script" in source.casefold():raise FrontendBuildError(f"module {item['id']} contains unsafe inline-script content")
        if re.search(r"(?m)^\s*(?:import|export)\s",source):raise FrontendBuildError(f"module {item['id']} uses runtime imports/exports; use offline closure")
        chunks.append(f"\n/* module:{item['id']} */\n{source.rstrip()}")
    chunks.append("\n})();")
    bundle="\n".join(chunks)
    if len(bundle.encode("utf-8"))>MAX_BUNDLE_BYTES:raise FrontendBuildError("frontend bundle exceeds 2 MiB")
    return bundle
