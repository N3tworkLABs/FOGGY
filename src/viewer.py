"""
viewer.py  —  FortiGate Presidio Anonymization Viewer
======================================================
Servidor web local con interfaz completa:
  - Subida de archivos .conf desde el navegador
  - Botón 'Anonymize' que lanza anonymize_backup.py
  - Visor diff Original vs Anonymized con Sync Scroll
  - Vista de reporte de auditoría

Uso: python viewer.py
"""

import json
import re
import shutil
import subprocess
import sys
import webbrowser
import threading
from pathlib import Path
from http.server import HTTPServer, BaseHTTPRequestHandler
from urllib.parse import urlparse, parse_qs

# ──────────────────────────────────────────────
# CONFIGURACIÓN
# ──────────────────────────────────────────────
BASE_DIR       = Path(__file__).resolve().parent.parent
DIR_INPUT      = BASE_DIR / "data" / "input"
DIR_ANONYMIZED = BASE_DIR / "data" / "anonymized"
DIR_REPORTS    = BASE_DIR / "reports"
ANONYMIZE_SCRIPT = BASE_DIR / "src" / "anonymize.py"
PORT           = 8765

REPORT_LINE_PATTERN = re.compile(r"^\s+(<[^>]+>)\s+<-\s+(.+)$")

# ──────────────────────────────────────────────
# LECTURA DE DATOS
# ──────────────────────────────────────────────

def get_files(folder: Path, ext: str = ".conf") -> list:
    if not folder.exists():
        return []
    return sorted([f.name for f in folder.glob(f"*{ext}")])


def read_file(folder: Path, filename: str) -> list:
    path = folder / filename
    if not path.exists():
        return []
    return path.read_text(encoding="utf-8", errors="replace").splitlines()


def get_latest_report() -> Path | None:
    if not DIR_REPORTS.exists():
        return None
    reports = sorted(DIR_REPORTS.glob("presidio_report_*.txt"), reverse=True)
    return reports[0] if reports else None


def parse_report(report_path: Path) -> dict:
    if not report_path:
        return {}
    data: dict = {"alias_map": {}, "stats": {}, "meta": {}}
    lines = report_path.read_text(encoding="utf-8", errors="replace").splitlines()

    in_alias = False
    in_stats = False
    for line in lines:
        if line.startswith("Date"):
            data["meta"]["date"] = line.split(":", 1)[-1].strip()
        elif line.startswith("Source file"):
            data["meta"]["source"] = line.split(":", 1)[-1].strip()
        elif line.startswith("Lines total"):
            data["meta"]["lines"] = line.split(":", 1)[-1].strip()
        elif "ALIAS MAP" in line:
            in_alias = True
            in_stats = False
        elif "Detections by entity" in line:
            in_alias = False
            in_stats = True
        elif in_alias:
            m = REPORT_LINE_PATTERN.match(line)
            if m:
                data["alias_map"][m.group(1).strip()] = m.group(2).strip()
        elif in_stats and ":" in line and "TOTAL" not in line:
            parts = line.strip().split(":")
            if len(parts) == 2:
                try:
                    data["stats"][parts[0].strip()] = int(parts[1].strip())
                except ValueError:
                    pass

    data["stats"]["TOTAL"] = sum(data["stats"].values())
    return data


def build_diff(original_lines: list, anonymized_lines: list) -> list:
    max_lines = max(len(original_lines), len(anonymized_lines)) if (original_lines or anonymized_lines) else 0
    result = []
    for i in range(max_lines):
        orig = original_lines[i] if i < len(original_lines) else ""
        anon = anonymized_lines[i] if i < len(anonymized_lines) else ""
        result.append({
            "line": i + 1,
            "original": orig,
            "anonymized": anon,
            "changed": orig != anon
        })
    return result


# ──────────────────────────────────────────────
# HTML  (interfaz completa)
# ──────────────────────────────────────────────

HTML_PAGE = r"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>FortiGate Presidio Viewer</title>
<link href="https://fonts.googleapis.com/css2?family=Inter:wght@300;400;500;600;700&family=JetBrains+Mono:wght@400;500&display=swap" rel="stylesheet">
<style>
  :root {
    --bg-base:    #0b0e13;
    --bg-card:    #111720;
    --bg-panel:   #0e1520;
    --bg-row:     #131b25;
    --bg-header:  #0d1421;
    --accent:     #00e676;
    --accent-dim: #00b85a;
    --accent-glow:#00e67633;
    --red:        #ff5252;
    --red-dim:    #ff525220;
    --blue:       #448aff;
    --blue-dim:   #448aff25;
    --green-dim:  #00e67618;
    --orange:     #ffab40;
    --border:     #1e2d3d;
    --text:       #cdd6e0;
    --text-dim:   #667788;
    --text-bright:#e8f0f8;
    --mono:       'JetBrains Mono', monospace;
    --sans:       'Inter', sans-serif;
  }
  * { box-sizing: border-box; margin: 0; padding: 0; }
  body { background: var(--bg-base); color: var(--text); font-family: var(--sans); min-height: 100vh; overflow-x: hidden; }

  /* ── HEADER ── */
  header {
    background: var(--bg-header); border-bottom: 1px solid var(--border);
    padding: 0 24px; height: 58px;
    display: flex; align-items: center; justify-content: space-between;
    position: sticky; top: 0; z-index: 100; backdrop-filter: blur(12px);
  }
  .logo { display: flex; align-items: center; gap: 12px; }
  .logo-icon { width: 32px; height: 32px; background: var(--accent-glow); border: 1px solid var(--accent-dim); border-radius: 8px; display: flex; align-items: center; justify-content: center; font-size: 16px; }
  .logo-text  { font-size: 13px; font-weight: 600; letter-spacing: .05em; text-transform: uppercase; color: var(--text-bright); }
  .logo-sub   { font-size: 10px; color: var(--accent); letter-spacing: .12em; text-transform: uppercase; }
  .header-right { display: flex; align-items: center; gap: 10px; }
  .tab-bar { display: flex; gap: 4px; }
  .tab {
    padding: 6px 14px; border-radius: 6px; font-size: 12px; font-weight: 500;
    cursor: pointer; border: 1px solid transparent; transition: all .2s;
    letter-spacing: .04em; color: var(--text-dim); background: none;
  }
  .tab:hover { color: var(--text); border-color: var(--border); }
  .tab.active { background: var(--accent-glow); border-color: var(--accent-dim); color: var(--accent); }
  .btn { padding: 7px 16px; border-radius: 6px; font-size: 12px; font-weight: 600; cursor: pointer; border: none; letter-spacing: .06em; text-transform: uppercase; transition: all .2s; }
  .btn-primary { background: var(--accent); color: #000; }
  .btn-primary:hover { background: var(--accent-dim); box-shadow: 0 0 16px var(--accent-glow); }
  .btn-primary:disabled { background: #1e3328; color: #334; cursor: not-allowed; }

  /* ── LAYOUT ── */
  .main { display: flex; height: calc(100vh - 58px); overflow: hidden; }

  /* ── SIDEBAR ── */
  .sidebar { width: 272px; min-width: 272px; background: var(--bg-panel); border-right: 1px solid var(--border); display: flex; flex-direction: column; overflow-y: auto; }
  .sidebar-section { padding: 18px; border-bottom: 1px solid var(--border); }
  .section-label { font-size: 9px; letter-spacing: .18em; text-transform: uppercase; color: var(--accent); margin-bottom: 12px; font-weight: 600; }

  /* Upload zone */
  .upload-zone {
    border: 2px dashed var(--border); border-radius: 8px; padding: 16px 12px;
    text-align: center; cursor: pointer; transition: all .2s;
    font-size: 11px; color: var(--text-dim); position: relative;
  }
  .upload-zone:hover, .upload-zone.drag-over { border-color: var(--accent-dim); background: var(--accent-glow); color: var(--accent); }
  .upload-zone input[type=file] { position: absolute; inset: 0; opacity: 0; cursor: pointer; width: 100%; height: 100%; }
  .upload-zone .upload-icon { font-size: 22px; margin-bottom: 6px; display: block; }
  .file-ready { border-color: var(--accent-dim); background: var(--accent-glow); color: var(--accent); }
  .file-ready .upload-icon::after { content: "✓ "; }

  /* Anonymize button */
  .anon-btn {
    width: 100%; padding: 10px; border-radius: 8px;
    background: var(--accent); color: #000;
    font-weight: 700; font-size: 12px; letter-spacing: .1em;
    text-transform: uppercase; border: none; cursor: pointer;
    transition: all .25s; margin-top: 10px; display: flex;
    align-items: center; justify-content: center; gap: 8px;
  }
  .anon-btn:hover { background: var(--accent-dim); box-shadow: 0 0 20px var(--accent-glow); }
  .anon-btn:disabled { background: #1e3328; color: #334; cursor: not-allowed; box-shadow: none; }
  .anon-btn .spinner-sm { width: 14px; height: 14px; border: 2px solid #334; border-top-color: #00e676; border-radius: 50%; animation: spin .7s linear infinite; display: none; }
  .anon-btn.running .spinner-sm { display: block; }
  .anon-progress { margin-top: 8px; font-size: 10px; color: var(--text-dim); text-align: center; min-height: 14px; transition: color .3s; }
  .anon-progress.ok  { color: var(--accent); }
  .anon-progress.err { color: var(--red); }

  /* Export button */
  .export-btn {
    width: 100%; padding: 8px; border-radius: 8px;
    background: transparent; color: var(--accent-dim);
    font-weight: 600; font-size: 11px; letter-spacing: .08em;
    text-transform: uppercase; border: 1px solid var(--accent-dim);
    cursor: pointer; transition: all .25s; margin-top: 6px;
    display: flex; align-items: center; justify-content: center; gap: 6px;
  }
  .export-btn:hover { background: var(--accent-glow); color: var(--accent); box-shadow: 0 0 12px var(--accent-glow); }
  .export-btn:disabled { border-color: var(--border); color: var(--text-dim); cursor: not-allowed; opacity: .5; }

  /* Copy-all buttons in diff header */
  .copy-btn {
    margin-left: auto; padding: 4px 10px; border-radius: 5px;
    background: transparent; border: 1px solid var(--border);
    color: var(--text-dim); font-size: 10px; font-weight: 600;
    letter-spacing: .06em; text-transform: uppercase; cursor: pointer;
    transition: all .2s; white-space: nowrap;
  }
  .copy-btn:hover { background: var(--accent-glow); border-color: var(--accent-dim); color: var(--accent); }
  .copy-btn.copied { border-color: var(--accent-dim); color: var(--accent); }

  /* Stats */
  .stat-card { background: var(--bg-card); border: 1px solid var(--border); border-radius: 10px; padding: 12px 14px; margin-bottom: 8px; transition: border-color .2s; }
  .stat-card:hover { border-color: var(--accent-dim); }
  .stat-label { font-size: 9px; letter-spacing: .14em; text-transform: uppercase; color: var(--text-dim); margin-bottom: 4px; }
  .stat-value { font-size: 24px; font-weight: 700; color: var(--text-bright); line-height: 1; }
  .stat-sub   { font-size: 11px; color: var(--accent); margin-top: 4px; }
  .stat-bar   { height: 2px; background: var(--border); border-radius: 2px; margin-top: 8px; overflow: hidden; }
  .stat-bar-fill { height: 100%; background: var(--accent); border-radius: 2px; transition: width .6s ease; }

  /* Entity pills */
  .entity-list { display: flex; flex-direction: column; gap: 5px; }
  .entity-row { display: flex; align-items: center; justify-content: space-between; padding: 6px 10px; background: var(--bg-card); border-radius: 6px; border: 1px solid var(--border); font-size: 11px; }
  .entity-name  { color: var(--text-dim); font-family: var(--mono); }
  .entity-count { background: var(--accent-glow); color: var(--accent); padding: 2px 8px; border-radius: 4px; font-weight: 700; font-size: 11px; }

  /* Legend */
  .legend { display: flex; flex-direction: column; gap: 7px; }
  .legend-item { display: flex; align-items: center; gap: 10px; font-size: 11px; color: var(--text-dim); }
  .legend-dot  { width: 10px; height: 10px; border-radius: 2px; flex-shrink: 0; }

  /* ── DIFF AREA ── */
  .diff-area { flex: 1; display: flex; flex-direction: column; overflow: hidden; }
  .diff-header { display: flex; background: var(--bg-header); border-bottom: 1px solid var(--border); }
  .diff-col-header { flex: 1; padding: 10px 18px; display: flex; align-items: center; gap: 10px; border-right: 1px solid var(--border); font-size: 11px; font-weight: 600; letter-spacing: .06em; text-transform: uppercase; }
  .diff-col-header:last-child { border-right: none; }
  .col-badge { padding: 3px 8px; border-radius: 4px; font-size: 9px; font-weight: 700; letter-spacing: .1em; }
  .badge-original   { background: #448aff22; color: var(--blue); border: 1px solid #448aff44; }
  .badge-anonymized { background: var(--accent-glow); color: var(--accent); border: 1px solid var(--accent-dim); }

  /* Search bar */
  .search-bar { padding: 8px 14px; background: var(--bg-panel); border-bottom: 1px solid var(--border); display: flex; align-items: center; gap: 8px; flex-wrap: wrap; }
  .search-input { flex: 1; min-width: 160px; background: var(--bg-card); border: 1px solid var(--border); color: var(--text); padding: 6px 10px; border-radius: 6px; font-size: 12px; font-family: var(--mono); }
  .search-input:focus { outline: none; border-color: var(--accent-dim); }
  .filter-btn { padding: 6px 12px; border-radius: 6px; font-size: 11px; cursor: pointer; border: 1px solid var(--border); background: var(--bg-card); color: var(--text-dim); transition: all .2s; letter-spacing: .06em; white-space: nowrap; }
  .filter-btn:hover, .filter-btn.active { background: var(--accent-glow); border-color: var(--accent-dim); color: var(--accent); }
  .diff-count { font-size: 11px; color: var(--text-dim); white-space: nowrap; margin-left: 4px; }
  .diff-count span { color: var(--accent); font-weight: 600; }

  /* Diff panes */
  .diff-scroll { flex: 1; overflow: hidden; display: flex; }
  .diff-pane { flex: 1; border-right: 1px solid var(--border); overflow-x: auto; overflow-y: scroll; min-width: 0; }
  .diff-pane:last-child { border-right: none; }
  .diff-line { display: flex; align-items: stretch; height: 22px; border-bottom: 1px solid transparent; transition: background .12s; overflow: hidden; }
  .diff-line:hover { background: #1a2333 !important; }
  .diff-line.changed-orig { background: var(--blue-dim); border-bottom-color: #448aff11; }
  .diff-line.changed-anon { background: var(--green-dim); border-bottom-color: #00e67611; }
  .diff-line.hidden { display: none; }
  .line-num { width: 46px; min-width: 46px; padding: 3px 8px; text-align: right; font-family: var(--mono); font-size: 11px; color: var(--text-dim); background: var(--bg-panel); border-right: 1px solid var(--border); user-select: none; flex-shrink: 0; }
  .changed-orig .line-num { color: var(--blue); background: #448aff10; }
  .changed-anon .line-num { color: var(--accent); background: #00e67610; }
  .line-content { flex: 1; padding: 0 12px; font-family: var(--mono); font-size: 11.5px; white-space: pre; overflow: hidden; text-overflow: ellipsis; line-height: 22px; }
  .alias-tag { background: var(--accent-glow); color: var(--accent); border: 1px solid var(--accent-dim); border-radius: 3px; padding: 0 4px; font-size: 10px; font-weight: 600; vertical-align: middle; position: relative; top: -1px; }

  /* Empty state */
  .empty-state { flex: 1; display: flex; align-items: center; justify-content: center; flex-direction: column; gap: 14px; color: var(--text-dim); text-align: center; padding: 40px; }
  .empty-icon { font-size: 52px; opacity: .25; }
  .empty-title { font-size: 16px; font-weight: 600; color: var(--text); }
  .empty-sub   { font-size: 13px; max-width: 320px; line-height: 1.6; }

  /* Loading overlay */
  #loading { position: fixed; inset: 0; background: var(--bg-base); display: flex; align-items: center; justify-content: center; flex-direction: column; gap: 16px; z-index: 999; transition: opacity .4s; }
  .spinner     { width: 40px; height: 40px; border: 3px solid var(--border); border-top-color: var(--accent); border-radius: 50%; animation: spin .8s linear infinite; }
  @keyframes spin { to { transform: rotate(360deg); } }
  .loading-text { font-size: 13px; color: var(--text-dim); letter-spacing: .1em; }

  /* Tooltip */
  [data-tip] { position: relative; cursor: help; }
  [data-tip]:hover::after { content: attr(data-tip); position: absolute; bottom: 120%; left: 50%; transform: translateX(-50%); background: #1e2d3d; border: 1px solid var(--accent-dim); color: var(--text-bright); padding: 5px 10px; border-radius: 5px; font-size: 10px; white-space: nowrap; z-index: 999; pointer-events: none; }

  /* Scrollbar */
  ::-webkit-scrollbar { width: 6px; height: 6px; }
  ::-webkit-scrollbar-track { background: transparent; }
  ::-webkit-scrollbar-thumb { background: var(--border); border-radius: 3px; }
  ::-webkit-scrollbar-thumb:hover { background: var(--accent-dim); }
</style>
</head>
<body>

<div id="loading">
  <div class="spinner"></div>
  <div class="loading-text">LOADING INTELLIGENCE SUITE...</div>
</div>

<!-- ══ HEADER ══ -->
<header>
  <div class="logo">
    <div class="logo-icon">🛡️</div>
    <div>
      <div class="logo-text">FortiGate Presidio</div>
      <div class="logo-sub">Anonymization Viewer</div>
    </div>
  </div>
  <div class="header-right">
    <div class="tab-bar">
      <button class="tab active" id="tabDiff"   onclick="setTab('diff')">Diff View</button>
      <button class="tab"        id="tabReport" onclick="setTab('report')">Report</button>
    </div>
    <button class="btn btn-primary" id="refreshBtn" onclick="refresh()">↻ Refresh</button>
  </div>
</header>

<!-- ══ MAIN ══ -->
<div class="main">

  <!-- SIDEBAR -->
  <aside class="sidebar">

    <!-- 1. FILE UPLOAD -->
    <div class="sidebar-section">
      <div class="section-label">Input File</div>

      <div class="upload-zone" id="uploadZone"
           ondragover="onDragOver(event)" ondragleave="onDragLeave(event)" ondrop="onDrop(event)">
        <input type="file" id="fileInput" accept=".conf" onchange="onFileSelected(event)">
        <span class="upload-icon">📂</span>
        <span id="uploadLabel">Drop .conf here or click to browse</span>
      </div>

      <!-- Anonymize trigger -->
      <button class="anon-btn" id="anonBtn" onclick="runAnonymize()" disabled>
        <div class="spinner-sm"></div>
        🔒 Anonymize
      </button>
      <!-- Export anonymized -->
      <button class="export-btn" id="exportBtn" onclick="exportAnonymized()" disabled
              title="Download the anonymized .conf file">
        ⬇ Export Anonymized
      </button>
      <div class="anon-progress" id="anonProgress"></div>
    </div>

    <!-- 2. STATS -->
    <div class="sidebar-section" id="statsSection">
      <div class="section-label">Detections</div>
      <div class="stat-card">
        <div class="stat-label">Total Sensitive Entities</div>
        <div class="stat-value" id="totalCount">0</div>
        <div class="stat-sub"   id="totalSub">0 unique values masked</div>
        <div class="stat-bar"><div class="stat-bar-fill" id="totalBar" style="width:0%"></div></div>
      </div>
      <div class="stat-card">
        <div class="stat-label">Lines Modified</div>
        <div class="stat-value" id="linesModified">0</div>
        <div class="stat-sub"   id="linesModifiedSub">of <span id="linesTotal">0</span> total</div>
        <div class="stat-bar"><div class="stat-bar-fill" id="linesBar" style="width:0%"></div></div>
      </div>
    </div>

    <!-- 3. ENTITY BREAKDOWN -->
    <div class="sidebar-section">
      <div class="section-label">Entity Breakdown</div>
      <div class="entity-list" id="entityList">
        <div style="color:var(--text-dim);font-size:11px;">No report loaded yet.</div>
      </div>
    </div>

    <!-- 4. LEGEND -->
    <div class="sidebar-section">
      <div class="section-label">Legend</div>
      <div class="legend">
        <div class="legend-item"><div class="legend-dot" style="background:var(--blue-dim);border:1px solid var(--blue)"></div>Modified (original)</div>
        <div class="legend-item"><div class="legend-dot" style="background:var(--green-dim);border:1px solid var(--accent)"></div>Modified (anonymized)</div>
        <div class="legend-item"><div class="legend-dot" style="background:var(--accent-glow);border:1px solid var(--accent-dim)"></div>Alias token</div>
      </div>
    </div>

  </aside>

  <!-- DIFF VIEW -->
  <div class="diff-area" id="diffArea">

    <div class="diff-header">
      <div class="diff-col-header">
        <span class="col-badge badge-original">ORIGINAL</span>
        <span id="origFileName" style="color:var(--text-dim);font-family:var(--mono);font-size:11px"></span>
        <button class="copy-btn" id="copyOrigBtn" onclick="copyPane('left')" disabled>⎘ Copy All</button>
      </div>
      <div class="diff-col-header">
        <span class="col-badge badge-anonymized">ANONYMIZED</span>
        <span id="anonFileName" style="color:var(--text-dim);font-family:var(--mono);font-size:11px"></span>
        <button class="copy-btn" id="copyAnonBtn" onclick="copyPane('right')" disabled>⎘ Copy All</button>
      </div>
    </div>

    <div class="search-bar">
      <input class="search-input" id="searchInput" placeholder="🔍  Search in file..." oninput="filterLines()">
      <button class="filter-btn" id="changedOnlyBtn" onclick="toggleChangedOnly()">Changed only</button>
      <button class="filter-btn" id="syncScrollBtn"  onclick="toggleSyncScroll()">⇅ Sync Scroll</button>
      <div class="diff-count"><span id="changedCount">0</span> modified lines</div>
    </div>

    <!-- Empty state -->
    <div class="empty-state" id="emptyState">
      <div class="empty-icon">🔍</div>
      <div class="empty-title">No file loaded</div>
      <div class="empty-sub">Upload a FortiGate <code>.conf</code> file using the panel on the left, then click <strong>Anonymize</strong> to generate a secure output.</div>
    </div>

    <div class="diff-scroll" id="diffScroll" style="display:none">
      <div class="diff-pane" id="leftPane"></div>
      <div class="diff-pane" id="rightPane"></div>
    </div>
  </div>

  <!-- REPORT VIEW -->
  <div class="diff-area" id="reportArea" style="display:none; overflow-y:auto; padding:28px; gap:20px; flex-wrap:wrap; align-content:flex-start;">
    <div class="empty-state">
      <div class="empty-icon">📄</div>
      <div class="empty-title">No report yet</div>
      <div class="empty-sub">Run the anonymizer to generate an audit report.</div>
    </div>
  </div>

</div>

<script>
// ════════════════════════════════════════════
//  STATE
// ════════════════════════════════════════════
let diffData      = [];
let changedOnly   = false;
let syncEnabled   = true;   // Sync scroll ON by default
let isSyncing     = false;
let reportData    = {};
let currentSearch = "";
let pendingFile   = null;   // File object waiting to be uploaded

// ════════════════════════════════════════════
//  INIT
// ════════════════════════════════════════════
async function init() {
  // Enable sync scroll button visually on load
  document.getElementById('syncScrollBtn').classList.add('active');
  try {
    await loadMeta(false);  // loads reportData but we reset display below
    renderStats(null);      // force all counters to 0 on startup
    renderReport(null);     // force report view to empty state on startup
  } catch(e) {
    console.error("Init error:", e);
  } finally {
    const loader = document.getElementById('loading');
    loader.style.opacity = '0';
    setTimeout(() => loader.style.display = 'none', 400);
  }
  // Attach scroll listeners (sync is ON by default)
  const left  = document.getElementById('leftPane');
  const right = document.getElementById('rightPane');
  left.addEventListener('scroll',  onLeftScroll,  { passive: true });
  right.addEventListener('scroll', onRightScroll, { passive: true });
}

async function refresh() {
  const btn = document.getElementById('refreshBtn');
  btn.textContent = '↻ ...';
  btn.disabled = true;
  try { await loadMeta(); } finally {
    btn.textContent = '↻ Refresh';
    btn.disabled = false;
  }
}

async function loadMeta(autoLoad = true) {
  const meta = await fetch('/api/meta').then(r => r.json());
  reportData = meta.report || {};
  renderStats(reportData);
  renderReport(reportData);

  // Auto-load diff only when explicitly requested (not on first init)
  if (autoLoad && meta.orig_files.length > 0 && meta.anon_files.length > 0) {
    await loadDiff(meta.orig_files[0], meta.anon_files[0]);
  }
}

// ════════════════════════════════════════════
//  FILE UPLOAD
// ════════════════════════════════════════════
function onDragOver(e) {
  e.preventDefault();
  document.getElementById('uploadZone').classList.add('drag-over');
}
function onDragLeave(e) {
  document.getElementById('uploadZone').classList.remove('drag-over');
}
function onDrop(e) {
  e.preventDefault();
  document.getElementById('uploadZone').classList.remove('drag-over');
  const file = e.dataTransfer.files[0];
  if (file) acceptFile(file);
}
function onFileSelected(e) {
  const file = e.target.files[0];
  if (file) acceptFile(file);
}

function acceptFile(file) {
  if (!file.name.endsWith('.conf')) {
    showProgress('❌ Only .conf files are supported', 'err');
    return;
  }
  pendingFile = file;
  const zone  = document.getElementById('uploadZone');
  zone.classList.add('file-ready');
  document.getElementById('uploadLabel').textContent = file.name;
  document.getElementById('anonBtn').disabled = false;
  showProgress(`Ready: ${file.name}`, 'ok');
}

// ════════════════════════════════════════════
//  ANONYMIZE
// ════════════════════════════════════════════
async function runAnonymize() {
  if (!pendingFile) return;

  const btn  = document.getElementById('anonBtn');
  btn.disabled  = true;
  btn.classList.add('running');
  showProgress('Uploading file...', '');

  // 1. Upload the file to the server
  try {
    const formData = new FormData();
    formData.append('file', pendingFile);
    const upResp = await fetch('/api/upload', { method: 'POST', body: formData });
    if (!upResp.ok) {
      const err = await upResp.json().catch(() => ({ error: 'Upload failed' }));
      throw new Error(err.error || 'Upload failed');
    }
    showProgress('Anonymizing... (may take 1-2 min)', '');
  } catch(e) {
    showProgress('❌ ' + e.message, 'err');
    btn.disabled  = false;
    btn.classList.remove('running');
    return;
  }

  // 2. Trigger anonymization
  try {
    const runResp = await fetch('/api/anonymize', { method: 'POST' });
    const result  = await runResp.json();
    if (!runResp.ok || result.error) {
      throw new Error(result.error || 'Anonymization failed');
    }
    showProgress('✅ Done! Loading diff...', 'ok');
    await loadMeta();
  } catch(e) {
    showProgress('❌ ' + e.message, 'err');
  } finally {
    btn.disabled  = false;
    btn.classList.remove('running');
  }
}

function showProgress(msg, cls) {
  const el = document.getElementById('anonProgress');
  el.textContent = msg;
  el.className = 'anon-progress' + (cls ? ' ' + cls : '');
}

// ════════════════════════════════════════════
//  DIFF
// ════════════════════════════════════════════
async function loadDiff(origName, anonName) {
  if (!origName || !anonName) return;

  document.getElementById('origFileName').textContent = origName;
  document.getElementById('anonFileName').textContent = anonName;

  try {
    const data = await fetch(
      `/api/diff?orig=${encodeURIComponent(origName)}&anon=${encodeURIComponent(anonName)}`
    ).then(r => r.json());

    diffData = data.lines || [];
    document.getElementById('changedCount').textContent = data.changed || 0;
    renderDiff();
    document.getElementById('emptyState').style.display = 'none';
    document.getElementById('diffScroll').style.display = 'flex';
    // Enable copy + export buttons once diff is loaded
    document.getElementById('copyOrigBtn').disabled = false;
    document.getElementById('copyAnonBtn').disabled = false;
    document.getElementById('exportBtn').disabled   = false;
  } catch(e) {
    console.error('loadDiff error:', e);
  }
}

function renderDiff() {
  const leftPane  = document.getElementById('leftPane');
  const rightPane = document.getElementById('rightPane');
  leftPane.innerHTML  = '';
  rightPane.innerHTML = '';

  const search = currentSearch.toLowerCase();
  const frag_l = document.createDocumentFragment();
  const frag_r = document.createDocumentFragment();

  diffData.forEach(row => {
    const visible = (!changedOnly || row.changed) &&
                    (!search || row.original.toLowerCase().includes(search) ||
                                row.anonymized.toLowerCase().includes(search));
    frag_l.appendChild(makeLineEl(row.line, row.original,   row.changed, 'orig', visible));
    frag_r.appendChild(makeLineEl(row.line, row.anonymized, row.changed, 'anon', visible));
  });

  leftPane.appendChild(frag_l);
  rightPane.appendChild(frag_r);
}

function makeLineEl(lineNum, content, changed, side, visible) {
  const d = document.createElement('div');
  d.className = 'diff-line'
    + (changed ? (side === 'orig' ? ' changed-orig' : ' changed-anon') : '')
    + (visible ? '' : ' hidden');
  const num = document.createElement('div');
  num.className   = 'line-num';
  num.textContent = lineNum;
  const txt = document.createElement('div');
  txt.className = 'line-content';
  txt.innerHTML  = highlightContent(escapeHtml(content));
  d.appendChild(num);
  d.appendChild(txt);
  return d;
}

function escapeHtml(s) {
  return String(s).replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;');
}

function highlightContent(html) {
  return html.replace(/&lt;([A-Z_]+_\d{3})&gt;/g, (_, inner) => {
    const realVal = (reportData.alias_map || {})['<'+inner+'>'] || '?';
    return `<span class="alias-tag" data-tip="${escapeHtml(realVal)}">&lt;${inner}&gt;</span>`;
  });
}

// ════════════════════════════════════════════
//  SYNC SCROLL
// ════════════════════════════════════════════
function toggleSyncScroll() {
  syncEnabled = !syncEnabled;
  const btn   = document.getElementById('syncScrollBtn');
  btn.classList.toggle('active', syncEnabled);

  const left  = document.getElementById('leftPane');
  const right = document.getElementById('rightPane');

  if (syncEnabled) {
    left.addEventListener('scroll',  onLeftScroll,  { passive: true });
    right.addEventListener('scroll', onRightScroll, { passive: true });
    right.scrollTop = left.scrollTop;   // align on enable
  } else {
    left.removeEventListener('scroll',  onLeftScroll);
    right.removeEventListener('scroll', onRightScroll);
  }
}

function onLeftScroll()  {
  if (isSyncing) return;
  isSyncing = true;
  const right = document.getElementById('rightPane');
  right.scrollTop  = document.getElementById('leftPane').scrollTop;
  right.scrollLeft = document.getElementById('leftPane').scrollLeft;
  requestAnimationFrame(() => isSyncing = false);
}
function onRightScroll() {
  if (isSyncing) return;
  isSyncing = true;
  const left = document.getElementById('leftPane');
  left.scrollTop  = document.getElementById('rightPane').scrollTop;
  left.scrollLeft = document.getElementById('rightPane').scrollLeft;
  requestAnimationFrame(() => isSyncing = false);
}

// ════════════════════════════════════════════
//  FILTERS
// ════════════════════════════════════════════
function filterLines() {
  currentSearch = document.getElementById('searchInput').value;
  renderDiff();
}

function toggleChangedOnly() {
  changedOnly = !changedOnly;
  document.getElementById('changedOnlyBtn').classList.toggle('active', changedOnly);
  renderDiff();
}

// ════════════════════════════════════════════
//  TABS
// ════════════════════════════════════════════
function setTab(tab) {
  document.querySelectorAll('.tab').forEach(t => t.classList.remove('active'));
  document.getElementById(tab === 'diff' ? 'tabDiff' : 'tabReport').classList.add('active');
  document.getElementById('diffArea').style.display   = tab === 'diff'   ? 'flex' : 'none';
  document.getElementById('reportArea').style.display = tab === 'report' ? 'flex' : 'none';
}

// ════════════════════════════════════════════
//  STATS
// ════════════════════════════════════════════
function renderStats(report) {
  if (!report || !report.stats) {
    // Reset to 0 (called with empty report on init)
    document.getElementById('totalCount').textContent = '0';
    document.getElementById('totalSub').textContent   = '0 unique values masked';
    document.getElementById('totalBar').style.width   = '0%';
    document.getElementById('linesModified').textContent = '0';
    document.getElementById('linesTotal').textContent    = '0';
    document.getElementById('linesBar').style.width      = '0%';
    document.getElementById('linesModifiedSub').innerHTML = 'of <span id="linesTotal">0</span> total';
    document.getElementById('entityList').innerHTML = '<div style="color:var(--text-dim);font-size:11px;">No report loaded yet.</div>';
    return;
  }
  const total = report.stats.TOTAL || 0;
  document.getElementById('totalCount').textContent = total;
  document.getElementById('totalSub').textContent   = `${Object.keys(report.alias_map||{}).length} unique values masked`;
  document.getElementById('totalBar').style.width   = Math.min(100, total) + '%';

  const metaLines = (report.meta?.lines || '').split('|');
  if (metaLines.length === 2) {
    const [tot, mod] = metaLines;
    const tNum = tot.replace(/\D/g,'');
    const mNum = mod.replace(/\D/g,'');
    const pct  = tNum ? Math.round(mNum / tNum * 100) : 0;
    document.getElementById('linesModified').textContent = mNum || '0';
    document.getElementById('linesTotal').textContent    = tNum || '0';
    document.getElementById('linesBar').style.width      = pct + '%';
    document.getElementById('linesModifiedSub').innerHTML =
      `of <span id="linesTotal">${tNum}</span> total (${pct}%)`;
  }

  const list = document.getElementById('entityList');
  const stats = report.stats || {};
  const entries = Object.entries(stats).filter(([k]) => k !== 'TOTAL').sort((a,b) => b[1]-a[1]);
  list.innerHTML = entries.length
    ? entries.map(([k,v]) => `<div class="entity-row"><span class="entity-name">${k}</span><span class="entity-count">${v}</span></div>`).join('')
    : '<div style="color:var(--text-dim);font-size:11px;">No detections yet.</div>';
}

// ════════════════════════════════════════════
//  COPY ALL
// ════════════════════════════════════════════
function copyPane(side) {
  const field = side === 'left' ? 'original' : 'anonymized';
  const text  = diffData.map(r => r[field]).join('\n');
  navigator.clipboard.writeText(text).then(() => {
    const btnId = side === 'left' ? 'copyOrigBtn' : 'copyAnonBtn';
    const btn   = document.getElementById(btnId);
    const prev  = btn.textContent;
    btn.textContent = '✓ Copied!';
    btn.classList.add('copied');
    setTimeout(() => { btn.textContent = prev; btn.classList.remove('copied'); }, 1800);
  }).catch(() => alert('Copy failed — check browser permissions.'));
}

// ════════════════════════════════════════════
//  EXPORT ANONYMIZED
// ════════════════════════════════════════════
function exportAnonymized() {
  const anonName = document.getElementById('anonFileName').textContent;
  if (!anonName) return;
  const link = document.createElement('a');
  link.href  = `/api/download?file=${encodeURIComponent(anonName)}`;
  link.download = anonName;
  link.click();
}

// ════════════════════════════════════════════
//  REPORT PAGE
// ════════════════════════════════════════════
function renderReport(report) {
  const area = document.getElementById('reportArea');
  if (!report || !report.alias_map || Object.keys(report.alias_map).length === 0) {
    area.innerHTML = `<div class="empty-state">
      <div class="empty-icon">📄</div>
      <div class="empty-title">No report yet</div>
      <div class="empty-sub">Run the anonymizer to generate an audit report.</div>
    </div>`;
    return;
  }

  const aliasHtml = Object.entries(report.alias_map)
    .sort((a,b) => a[0].localeCompare(b[0]))
    .map(([alias, real]) => `<tr>
      <td style="font-family:var(--mono);color:var(--accent);font-size:11px;padding:6px 12px;border-bottom:1px solid var(--border)">${alias}</td>
      <td style="font-family:var(--mono);color:var(--text);font-size:11px;padding:6px 12px;border-bottom:1px solid var(--border)">${escapeHtml(real)}</td>
    </tr>`).join('');

  area.innerHTML = `
    <div style="width:100%;display:flex;gap:20px;flex-wrap:wrap">
      <div style="flex:1;min-width:280px;background:var(--bg-card);border:1px solid var(--border);border-radius:12px;padding:22px">
        <div class="section-label" style="margin-bottom:14px">Metadata</div>
        ${Object.entries(report.meta||{}).map(([k,v]) =>
          `<div style="display:flex;gap:12px;font-size:12px;margin-bottom:8px">
            <span style="color:var(--text-dim);min-width:90px;text-transform:capitalize">${k}</span>
            <span style="color:var(--text-bright);font-family:var(--mono);font-size:11px">${v}</span>
          </div>`).join('')}
      </div>
      <div style="flex:1;min-width:180px;background:var(--bg-card);border:1px solid var(--border);border-radius:12px;padding:22px">
        <div class="section-label" style="margin-bottom:14px">Detections</div>
        ${Object.entries(report.stats||{}).map(([k,v]) =>
          `<div style="display:flex;justify-content:space-between;margin-bottom:8px">
            <span style="font-family:var(--mono);font-size:11px;color:var(--text-dim)">${k}</span>
            <span style="background:var(--accent-glow);color:var(--accent);padding:2px 10px;border-radius:4px;font-size:12px;font-weight:700">${v}</span>
          </div>`).join('')}
      </div>
    </div>
    <div style="width:100%;background:var(--bg-card);border:1px solid var(--border);border-radius:12px;padding:22px;margin-top:4px">
      <div class="section-label" style="margin-bottom:12px">Alias Map — ${Object.keys(report.alias_map).length} entries
        <span style="color:var(--red);margin-left:12px;text-transform:none;font-size:10px;letter-spacing:0">⚠ CONFIDENTIAL — DO NOT SHARE</span>
      </div>
      <div style="overflow:auto;max-height:420px">
        <table style="width:100%;border-collapse:collapse">
          <thead><tr>
            <th style="text-align:left;font-size:10px;letter-spacing:.1em;color:var(--text-dim);padding:8px 12px;border-bottom:1px solid var(--border)">ALIAS</th>
            <th style="text-align:left;font-size:10px;letter-spacing:.1em;color:var(--text-dim);padding:8px 12px;border-bottom:1px solid var(--border)">REAL VALUE</th>
          </tr></thead>
          <tbody>${aliasHtml}</tbody>
        </table>
      </div>
    </div>
  `;
}

init();
</script>
</body>
</html>
"""


# ──────────────────────────────────────────────
# HTTP REQUEST HANDLER
# ──────────────────────────────────────────────

class Handler(BaseHTTPRequestHandler):

    def log_message(self, fmt, *args):
        pass  # Silenciar logs HTTP

    def send_json(self, data: dict, status: int = 200):
        body = json.dumps(data, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Access-Control-Allow-Origin", "*")
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        parsed = urlparse(self.path)
        path   = parsed.path
        params = parse_qs(parsed.query)

        if path in ("/", "/index.html"):
            body = HTML_PAGE.encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        elif path == "/api/meta":
            report_path = get_latest_report()
            report      = parse_report(report_path) if report_path else {}
            self.send_json({
                "orig_files": get_files(DIR_INPUT),
                "anon_files": get_files(DIR_ANONYMIZED),
                "report":     report
            })

        elif path == "/api/diff":
            orig_name = (params.get("orig", [None])[0] or "").strip()
            anon_name = (params.get("anon", [None])[0] or "").strip()
            # Fail-safe: validate names to avoid path traversal
            if not orig_name or not anon_name or "/" in orig_name or "\\" in orig_name:
                self.send_json({"error": "Invalid params"}, 400)
                return
            orig_lines = read_file(DIR_INPUT,      orig_name)
            anon_lines = read_file(DIR_ANONYMIZED, anon_name)
            diff       = build_diff(orig_lines, anon_lines)
            changed    = sum(1 for d in diff if d["changed"])
            self.send_json({"lines": diff, "changed": changed})

        elif path == "/api/download":
            file_name = (params.get("file", [None])[0] or "").strip()
            # Security: no path traversal
            if not file_name or "/" in file_name or "\\" in file_name or not file_name.endswith(".conf"):
                self.send_response(400)
                self.end_headers()
                return
            file_path = DIR_ANONYMIZED / file_name
            if not file_path.exists():
                self.send_response(404)
                self.end_headers()
                return
            body = file_path.read_bytes()
            self.send_response(200)
            self.send_header("Content-Type", "text/plain; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Content-Disposition", f'attachment; filename="{file_name}"')
            self.send_header("Access-Control-Allow-Origin", "*")
            self.end_headers()
            self.wfile.write(body)

        else:
            self.send_response(404)
            self.end_headers()

    def do_POST(self):
        parsed = urlparse(self.path)
        path   = parsed.path

        if path == "/api/upload":
            self._handle_upload()
        elif path == "/api/anonymize":
            self._handle_anonymize()
        else:
            self.send_response(404)
            self.end_headers()

    def _handle_upload(self):
        """Recibe un archivo .conf y lo guarda en 1-Input/."""
        try:
            content_type = self.headers.get("Content-Type", "")
            if "multipart/form-data" not in content_type:
                self.send_json({"error": "Expected multipart/form-data"}, 400)
                return

            # Leer cuerpo completo
            length  = int(self.headers.get("Content-Length", 0))
            if length <= 0 or length > 50 * 1024 * 1024:  # max 50 MB
                self.send_json({"error": "Invalid content length"}, 400)
                return
            raw = self.rfile.read(length)

            # Extraer boundary
            boundary_match = re.search(rb"boundary=(.+)", content_type.encode())
            if not boundary_match:
                self.send_json({"error": "No boundary found"}, 400)
                return
            boundary = b"--" + boundary_match.group(1).strip()

            # Extraer nombre de archivo y contenido
            name_match    = re.search(rb'filename="([^"]+)"', raw)
            content_start = raw.find(b"\r\n\r\n")
            if not name_match or content_start == -1:
                self.send_json({"error": "Could not parse upload"}, 400)
                return

            filename = name_match.group(1).decode("utf-8", errors="replace")
            # Fail-safe: sólo .conf, sin rutas
            filename = Path(filename).name
            if not filename.endswith(".conf"):
                self.send_json({"error": "Only .conf files allowed"}, 400)
                return

            file_content = raw[content_start + 4:]
            # Strip trailing boundary
            end_idx = file_content.rfind(b"\r\n" + boundary)
            if end_idx != -1:
                file_content = file_content[:end_idx]

            DIR_INPUT.mkdir(parents=True, exist_ok=True)
            dest = DIR_INPUT / filename
            dest.write_bytes(file_content)

            self.send_json({"ok": True, "filename": filename})

        except Exception as e:
            self.send_json({"error": str(e)}, 500)

    def _handle_anonymize(self):
        """Lanza anonymize_backup.py como subproceso."""
        try:
            result = subprocess.run(
                [sys.executable, "anonymize_backup.py"],
                capture_output=True,
                text=True,
                timeout=300,
                cwd=str(Path(__file__).parent)
            )
            if result.returncode != 0:
                # Devolver últimas líneas de stderr para diagnóstico
                err_lines = (result.stderr or result.stdout or "Unknown error").strip().splitlines()
                self.send_json({"error": err_lines[-1] if err_lines else "Process failed"}, 500)
            else:
                self.send_json({"ok": True})
        except subprocess.TimeoutExpired:
            self.send_json({"error": "Anonymization timeout (>5 min)"}, 504)
        except Exception as e:
            self.send_json({"error": str(e)}, 500)


# ──────────────────────────────────────────────
# MAIN
# ──────────────────────────────────────────────

def main():
    # Crear carpetas si no existen (fail-safe)
    for d in [DIR_INPUT, DIR_ANONYMIZED, DIR_REPORTS]:
        d.mkdir(parents=True, exist_ok=True)

    server = HTTPServer(("localhost", PORT), Handler)
    url    = f"http://localhost:{PORT}"
    print(f"\n  [FGT-VIEWER] FortiGate Presidio Viewer")
    print(f"  ---------------------------------------")
    print(f"  URL   : {url}")
    print(f"  Press Ctrl+C to stop.\n")

    threading.Timer(0.6, lambda: webbrowser.open(url)).start()

    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\n  Server stopped.")


if __name__ == "__main__":
    main()
