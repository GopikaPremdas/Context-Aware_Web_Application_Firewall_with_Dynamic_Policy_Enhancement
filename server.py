from flask import Flask, request, jsonify, render_template_string
from flask_cors import CORS
from datetime import datetime
import json

app = Flask(__name__)
CORS(app)

request_log = []

HTML = r"""<!DOCTYPE html>
<html lang="en" data-theme="dark">
<head>
  <meta charset="UTF-8"/>
  <meta name="viewport" content="width=device-width, initial-scale=1.0"/>
  <title>Remote Server — Live Request Viewer</title>
  <link rel="preconnect" href="https://fonts.googleapis.com">
  <link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>
  <link href="https://fonts.googleapis.com/css2?family=JetBrains+Mono:wght@400;600&family=Inter:wght@400;500;600;700&display=swap" rel="stylesheet">
  <style>
    :root, [data-theme="dark"] {
      --bg:             #0d1117;
      --surface:        #161b22;
      --surface-2:      #1c2128;
      --surface-3:      #22272e;
      --border:         rgba(255,255,255,0.08);
      --border-bright:  rgba(255,255,255,0.14);
      --text:           #cdd9e5;
      --text-muted:     #768390;
      --text-faint:     #444c56;
      --accent:         #2f81f7;
      --accent-glow:    rgba(47,129,247,0.18);
      --accent-hover:   #58a6ff;
      --success:        #3fb950;
      --success-bg:     rgba(63,185,80,0.12);
      --warning:        #d29922;
      --warning-bg:     rgba(210,153,34,0.12);
      --danger:         #f85149;
      --danger-bg:      rgba(248,81,73,0.12);
      --purple:         #bc8cff;
      --purple-bg:      rgba(188,140,255,0.10);
      --radius-sm: 6px;
      --radius-md: 10px;
      --radius-lg: 16px;
      --radius-xl: 20px;
      --mono: 'JetBrains Mono', ui-monospace, monospace;
      --sans: 'Inter', ui-sans-serif, system-ui, sans-serif;
      --transition: 160ms cubic-bezier(0.16,1,0.3,1);
    }
    [data-theme="light"] {
      --bg:            #f6f8fa;
      --surface:       #ffffff;
      --surface-2:     #f6f8fa;
      --surface-3:     #eaeef2;
      --border:        rgba(0,0,0,0.08);
      --border-bright: rgba(0,0,0,0.15);
      --text:          #1f2328;
      --text-muted:    #636e7b;
      --text-faint:    #b0b8c1;
      --accent:        #0969da;
      --accent-glow:   rgba(9,105,218,0.12);
      --accent-hover:  #0550ae;
      --success:       #1a7f37;
      --success-bg:    rgba(26,127,55,0.10);
      --warning:       #9a6700;
      --warning-bg:    rgba(154,103,0,0.10);
      --danger:        #cf222e;
      --danger-bg:     rgba(207,34,46,0.10);
      --purple:        #8250df;
      --purple-bg:     rgba(130,80,223,0.08);
    }

    *, *::before, *::after { box-sizing: border-box; margin: 0; padding: 0; }
    html { -webkit-font-smoothing: antialiased; scroll-behavior: smooth; }
    body {
      font-family: var(--sans);
      font-size: 14px;
      background: var(--bg);
      color: var(--text);
      min-height: 100vh;
      display: flex;
      flex-direction: column;
    }

    /* ── TOPBAR ── */
    .topbar {
      position: sticky;
      top: 0;
      z-index: 100;
      background: var(--surface);
      border-bottom: 1px solid var(--border);
      padding: 0 24px;
      height: 56px;
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 16px;
      backdrop-filter: blur(12px);
    }
    .topbar-left { display: flex; align-items: center; gap: 16px; }
    .logo {
      display: flex; align-items: center; gap: 10px;
      font-weight: 700; font-size: 15px; letter-spacing: -0.01em;
      color: var(--text);
    }
    .logo svg { color: var(--accent); }

    .server-status {
      display: flex; align-items: center; gap: 6px;
      padding: 5px 11px;
      border-radius: var(--radius-sm);
      background: var(--success-bg);
      border: 1px solid rgba(63,185,80,0.22);
      font-size: 12px; font-weight: 600;
      color: var(--success);
    }
    .status-dot {
      width: 7px; height: 7px; border-radius: 50%;
      background: var(--success);
      animation: pulse-dot 2s ease-in-out infinite;
    }
    @keyframes pulse-dot {
      0%,100% { opacity: 1; transform: scale(1); }
      50%      { opacity: 0.5; transform: scale(0.8); }
    }

    .topbar-right { display: flex; align-items: center; gap: 10px; }
    .counter-badge {
      padding: 4px 10px;
      border-radius: var(--radius-sm);
      background: var(--accent-glow);
      border: 1px solid rgba(47,129,247,0.22);
      font-size: 12px; font-weight: 600;
      color: var(--accent);
      font-family: var(--mono);
    }
    .btn-icon {
      width: 36px; height: 36px; border-radius: var(--radius-sm);
      border: 1px solid var(--border-bright);
      background: var(--surface-2);
      color: var(--text-muted);
      cursor: pointer;
      display: flex; align-items: center; justify-content: center;
      transition: all var(--transition);
      flex-shrink: 0;
    }
    .btn-icon:hover { background: var(--surface-3); color: var(--text); border-color: var(--border-bright); }
    .btn-clear {
      padding: 7px 14px; border-radius: var(--radius-sm);
      border: 1px solid var(--border-bright);
      background: var(--surface-2);
      color: var(--text-muted);
      cursor: pointer;
      font-size: 13px; font-weight: 500;
      transition: all var(--transition);
    }
    .btn-clear:hover { background: var(--danger-bg); border-color: rgba(248,81,73,0.3); color: var(--danger); }

    /* ── MAIN LAYOUT ── */
    .layout {
      flex: 1;
      display: grid;
      grid-template-columns: 380px 1fr;
      min-height: 0;
    }

    /* ── REQUEST LIST PANEL ── */
    .panel-list {
      border-right: 1px solid var(--border);
      display: flex;
      flex-direction: column;
      min-height: 0;
      overflow: hidden;
    }
    .panel-header {
      padding: 14px 18px;
      border-bottom: 1px solid var(--border);
      display: flex; align-items: center; justify-content: space-between;
      background: var(--surface);
    }
    .panel-title { font-size: 12px; font-weight: 600; text-transform: uppercase; letter-spacing: 0.1em; color: var(--text-muted); }

    .request-list {
      flex: 1;
      overflow-y: auto;
      scrollbar-width: thin;
      scrollbar-color: var(--surface-3) transparent;
    }
    .request-list::-webkit-scrollbar { width: 4px; }
    .request-list::-webkit-scrollbar-track { background: transparent; }
    .request-list::-webkit-scrollbar-thumb { background: var(--surface-3); border-radius: 2px; }

    .empty-state {
      display: flex; flex-direction: column; align-items: center; justify-content: center;
      padding: 48px 24px;
      text-align: center;
      gap: 12px;
      height: 100%;
    }
    .empty-icon { color: var(--text-faint); margin-bottom: 4px; }
    .empty-state h3 { font-size: 14px; font-weight: 600; color: var(--text-muted); }
    .empty-state p { font-size: 12px; color: var(--text-faint); max-width: 200px; line-height: 1.55; }

    .request-item {
      padding: 13px 18px;
      border-bottom: 1px solid var(--border);
      cursor: pointer;
      transition: background var(--transition);
      display: flex; flex-direction: column; gap: 5px;
      position: relative;
    }
    .request-item:hover { background: var(--surface-2); }
    .request-item.active {
      background: var(--accent-glow);
      border-left: 2px solid var(--accent);
      padding-left: 16px;
    }
    .request-item-top {
      display: flex; align-items: center; justify-content: space-between; gap: 8px;
    }
    .method-pill {
      padding: 2px 7px;
      border-radius: 4px;
      font-size: 11px; font-weight: 700; font-family: var(--mono);
      background: var(--accent-glow);
      border: 1px solid rgba(47,129,247,0.22);
      color: var(--accent);
      flex-shrink: 0;
    }
    .request-path {
      font-family: var(--mono); font-size: 12px; color: var(--text);
      overflow: hidden; text-overflow: ellipsis; white-space: nowrap;
      flex: 1;
    }
    .request-time { font-size: 11px; color: var(--text-faint); font-family: var(--mono); flex-shrink: 0; }
    .request-payload-preview {
      font-family: var(--mono); font-size: 11px; color: var(--text-muted);
      overflow: hidden; text-overflow: ellipsis; white-space: nowrap;
    }
    .new-badge {
      position: absolute;
      right: 10px; top: 10px;
      width: 6px; height: 6px; border-radius: 50%;
      background: var(--accent);
      animation: fade-new 3s ease forwards;
    }
    @keyframes fade-new { 0%,70%{opacity:1} 100%{opacity:0} }

    /* ── DETAIL PANEL ── */
    .panel-detail {
      display: flex;
      flex-direction: column;
      overflow: hidden;
      background: var(--bg);
    }
    .detail-header {
      padding: 16px 24px;
      border-bottom: 1px solid var(--border);
      background: var(--surface);
      display: flex; align-items: center; justify-content: space-between; gap: 16px;
      flex-wrap: wrap;
    }
    .detail-title { font-size: 15px; font-weight: 600; }
    .detail-meta {
      display: flex; align-items: center; gap: 8px; flex-wrap: wrap;
    }
    .chip {
      padding: 4px 10px;
      border-radius: var(--radius-sm);
      font-size: 12px; font-weight: 500;
      border: 1px solid var(--border-bright);
      background: var(--surface-2);
      color: var(--text-muted);
      font-family: var(--mono);
    }
    .chip.post { background: var(--accent-glow); border-color: rgba(47,129,247,0.22); color: var(--accent); }
    .chip.ts { background: var(--purple-bg); border-color: rgba(188,140,255,0.22); color: var(--purple); }

    .detail-body {
      flex: 1;
      overflow-y: auto;
      padding: 20px 24px;
      display: flex;
      flex-direction: column;
      gap: 16px;
      scrollbar-width: thin;
      scrollbar-color: var(--surface-3) transparent;
    }
    .detail-body::-webkit-scrollbar { width: 4px; }
    .detail-body::-webkit-scrollbar-thumb { background: var(--surface-3); border-radius: 2px; }

    .section-block {
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: var(--radius-lg);
      overflow: hidden;
    }
    .section-block-header {
      padding: 12px 16px;
      border-bottom: 1px solid var(--border);
      display: flex; align-items: center; gap: 8px;
      background: var(--surface-2);
    }
    .section-block-icon { color: var(--text-faint); }
    .section-block-title { font-size: 12px; font-weight: 600; text-transform: uppercase; letter-spacing: 0.08em; color: var(--text-muted); }
    .section-block-body { padding: 14px 16px; }

    pre.code-view {
      font-family: var(--mono);
      font-size: 12.5px;
      line-height: 1.65;
      color: var(--text);
      white-space: pre-wrap;
      word-break: break-all;
      max-height: 300px;
      overflow-y: auto;
      scrollbar-width: thin;
      scrollbar-color: var(--surface-3) transparent;
    }
    pre.code-view::-webkit-scrollbar { width: 4px; }
    pre.code-view::-webkit-scrollbar-thumb { background: var(--surface-3); border-radius: 2px; }

    .kv-table { width: 100%; border-collapse: collapse; }
    .kv-table tr { border-bottom: 1px solid var(--border); }
    .kv-table tr:last-child { border-bottom: none; }
    .kv-table td { padding: 8px 6px; font-family: var(--mono); font-size: 12px; vertical-align: top; }
    .kv-table td:first-child { color: var(--text-muted); width: 38%; padding-right: 14px; }
    .kv-table td:last-child { color: var(--text); word-break: break-all; }

    .payload-highlight {
      background: var(--surface-2);
      border: 1px solid var(--border-bright);
      border-radius: var(--radius-md);
      padding: 14px;
      font-family: var(--mono);
      font-size: 13px;
      line-height: 1.6;
      color: var(--warning);
      word-break: break-all;
    }

    /* ── NO SELECTION STATE ── */
    .no-selection {
      flex: 1;
      display: flex; flex-direction: column; align-items: center; justify-content: center;
      gap: 14px; padding: 48px;
      text-align: center;
      color: var(--text-faint);
    }
    .no-selection svg { color: var(--text-faint); opacity: 0.4; }
    .no-selection h3 { font-size: 15px; font-weight: 600; color: var(--text-muted); }
    .no-selection p { font-size: 13px; color: var(--text-faint); max-width: 280px; line-height: 1.55; }

    /* ── ANIMATE IN ── */
    @keyframes slide-in {
      from { opacity: 0; transform: translateY(6px); }
      to   { opacity: 1; transform: translateY(0); }
    }
    .request-item { animation: slide-in 0.2s ease both; }

    /* ── NOTIFICATION TOAST ── */
    #toast-container {
      position: fixed; bottom: 20px; right: 20px; z-index: 999;
      display: flex; flex-direction: column; gap: 8px; pointer-events: none;
    }
    .toast {
      padding: 12px 18px;
      border-radius: var(--radius-md);
      background: var(--surface-2);
      border: 1px solid var(--border-bright);
      color: var(--text);
      font-size: 13px; font-weight: 500;
      box-shadow: 0 8px 24px rgba(0,0,0,0.4);
      animation: toast-in 0.25s ease both;
      pointer-events: all;
      display: flex; align-items: center; gap: 10px;
    }
    @keyframes toast-in { from{opacity:0;transform:translateY(8px)} to{opacity:1;transform:translateY(0)} }
    .toast-icon { flex-shrink: 0; }

    /* ── RESPONSIVE ── */
    @media (max-width: 900px) {
      .layout { grid-template-columns: 1fr; }
      .panel-list { max-height: 260px; border-right: none; border-bottom: 1px solid var(--border); }
    }
  </style>
</head>
<body>

<header class="topbar">
  <div class="topbar-left">
    <div class="logo">
      <svg width="22" height="22" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
        <path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/>
      </svg>
      Remote Server
    </div>
    <div class="server-status">
      <div class="status-dot"></div>
      Listening on :5000
    </div>
  </div>
  <div class="topbar-right">
    <span class="counter-badge" id="reqCount">0 requests</span>
    <button class="btn-clear" onclick="clearLog()" title="Clear all requests">Clear</button>
    <button class="btn-icon" onclick="toggleTheme()" title="Toggle theme" id="themeBtn" aria-label="Toggle theme">
      <svg id="themeIcon" width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
        <path d="M21 12.79A9 9 0 1 1 11.21 3 7 7 0 0 0 21 12.79z"/>
      </svg>
    </button>
  </div>
</header>

<div class="layout">
  <!-- LEFT: Request List -->
  <aside class="panel-list">
    <div class="panel-header">
      <span class="panel-title">Incoming Requests</span>
      <span class="panel-title" id="listCount">—</span>
    </div>
    <div class="request-list" id="requestList">
      <div class="empty-state" id="emptyState">
        <svg class="empty-icon" width="36" height="36" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
          <path d="M20 14.66V20a2 2 0 0 1-2 2H4a2 2 0 0 1-2-2V6a2 2 0 0 1 2-2h5.34"/>
          <polygon points="18 2 22 6 12 16 8 16 8 12 18 2"/>
        </svg>
        <h3>No requests yet</h3>
        <p>Send a POST request to <code style="font-family:var(--mono);color:var(--accent)">/api/test</code> to see it here</p>
      </div>
    </div>
  </aside>

  <!-- RIGHT: Detail View -->
  <main class="panel-detail" id="detailPanel">
    <div class="no-selection" id="noSelection">
      <svg width="44" height="44" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.4" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
        <rect x="2" y="3" width="20" height="14" rx="2"/>
        <path d="M8 21h8M12 17v4"/>
      </svg>
      <h3>Select a request</h3>
      <p>Click any request from the list to inspect its payload, headers, and metadata.</p>
    </div>
    <div id="detailContent" style="display:none; flex-direction:column; flex:1; overflow:hidden;"></div>
  </main>
</div>

<div id="toast-container"></div>

<script>
  let requests = [];
  let selectedId = null;
  let darkMode = true;

  // ── Theme Toggle ──────────────────────────────────────────────────────
  function toggleTheme() {
    darkMode = !darkMode;
    document.documentElement.setAttribute('data-theme', darkMode ? 'dark' : 'light');
    const icon = document.getElementById('themeIcon');
    icon.innerHTML = darkMode
      ? '<path d="M21 12.79A9 9 0 1 1 11.21 3 7 7 0 0 0 21 12.79z"/>'
      : '<circle cx="12" cy="12" r="5"/><path d="M12 1v2M12 21v2M4.22 4.22l1.42 1.42M18.36 18.36l1.42 1.42M1 12h2M21 12h2M4.22 19.78l1.42-1.42M18.36 5.64l1.42-1.42"/>';
  }

  // ── Toast ─────────────────────────────────────────────────────────────
  function showToast(msg, icon) {
    const c = document.getElementById('toast-container');
    const t = document.createElement('div');
    t.className = 'toast';
    t.innerHTML = `<span class="toast-icon">${icon}</span><span>${msg}</span>`;
    c.appendChild(t);
    setTimeout(() => t.remove(), 2800);
  }

  // ── Fetch & Poll ─────────────────────────────────────────────────────
  async function fetchRequests() {
    try {
      const res = await fetch('/api/logs');
      const data = await res.json();
      if (data.length !== requests.length) {
        const newCount = data.length - requests.length;
        requests = data;
        renderList();
        updateCounter();
        if (newCount > 0) {
          showToast(`${newCount} new request${newCount > 1 ? 's' : ''} received`, '📡');
        }
      }
    } catch(e) {}
  }

  setInterval(fetchRequests, 1200);
  fetchRequests();

  // ── Clear ─────────────────────────────────────────────────────────────
  async function clearLog() {
    await fetch('/api/logs/clear', { method: 'POST' });
    requests = [];
    selectedId = null;
    renderList();
    updateCounter();
    showNoSelection();
    showToast('Request log cleared', '🗑️');
  }

  // ── Counter ───────────────────────────────────────────────────────────
  function updateCounter() {
    const n = requests.length;
    document.getElementById('reqCount').textContent = `${n} request${n !== 1 ? 's' : ''}`;
    document.getElementById('listCount').textContent = n > 0 ? `${n} total` : '—';
  }

  // ── Render List ──────────────────────────────────────────────────────
  function renderList() {
    const list = document.getElementById('requestList');
    const empty = document.getElementById('emptyState');

    if (requests.length === 0) {
      list.innerHTML = '';
      list.appendChild(empty);
      empty.style.display = 'flex';
      return;
    }

    empty.style.display = 'none';
    const existing = list.querySelectorAll('.request-item');
    const existingIds = new Set([...existing].map(el => el.dataset.id));

    // Prepend new items
    const sorted = [...requests].reverse();
    sorted.forEach((req, i) => {
      if (existingIds.has(req.id)) {
        const el = list.querySelector(`[data-id="${req.id}"]`);
        if (el && selectedId === req.id) el.classList.add('active');
        return;
      }
      const div = document.createElement('div');
      div.className = 'request-item' + (selectedId === req.id ? ' active' : '');
      div.dataset.id = req.id;
      div.style.animationDelay = `${i * 0.04}s`;
      const payloadStr = req.body?.payload ? `"${escHtml(String(req.body.payload).slice(0,60))}${String(req.body.payload).length > 60 ? '…' : ''}"` : '—';
      div.innerHTML = `
        <div class="request-item-top">
          <span class="method-pill">${req.method}</span>
          <span class="request-path">${escHtml(req.path)}</span>
          <span class="request-time">${req.time}</span>
        </div>
        <div class="request-payload-preview">${payloadStr}</div>
        <div class="new-badge"></div>
      `;
      div.addEventListener('click', () => selectRequest(req.id));
      list.insertBefore(div, list.firstChild);
    });
  }

  // ── Select Request ───────────────────────────────────────────────────
  function selectRequest(id) {
    selectedId = id;
    document.querySelectorAll('.request-item').forEach(el => {
      el.classList.toggle('active', el.dataset.id === id);
    });
    const req = requests.find(r => r.id === id);
    if (!req) return;
    renderDetail(req);
  }

  function showNoSelection() {
    document.getElementById('noSelection').style.display = 'flex';
    document.getElementById('detailContent').style.display = 'none';
  }

  // ── Render Detail ────────────────────────────────────────────────────
  function renderDetail(req) {
    document.getElementById('noSelection').style.display = 'none';
    const content = document.getElementById('detailContent');
    content.style.display = 'flex';

    const payload = req.body?.payload ?? null;
    const headersHtml = Object.entries(req.headers || {}).map(([k,v]) =>
      `<tr><td>${escHtml(k)}</td><td>${escHtml(String(v))}</td></tr>`
    ).join('');

    content.innerHTML = `
      <div class="detail-header">
        <div class="detail-title">Request #${req.index}</div>
        <div class="detail-meta">
          <span class="chip post">${escHtml(req.method)}</span>
          <span class="chip">${escHtml(req.path)}</span>
          <span class="chip ts">${escHtml(req.timestamp)}</span>
        </div>
      </div>
      <div class="detail-body">

        ${payload !== null ? `
        <div class="section-block">
          <div class="section-block-header">
            <svg class="section-block-icon" width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/></svg>
            <span class="section-block-title">Payload</span>
          </div>
          <div class="section-block-body">
            <div class="payload-highlight">${escHtml(String(payload))}</div>
          </div>
        </div>
        ` : ''}

        <div class="section-block">
          <div class="section-block-header">
            <svg class="section-block-icon" width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><polyline points="16 18 22 12 16 6"/><polyline points="8 6 2 12 8 18"/></svg>
            <span class="section-block-title">Request Body (Raw)</span>
          </div>
          <div class="section-block-body">
            <pre class="code-view">${escHtml(JSON.stringify(req.body, null, 2))}</pre>
          </div>
        </div>

        <div class="section-block">
          <div class="section-block-header">
            <svg class="section-block-icon" width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M4 4h16c1.1 0 2 .9 2 2v12c0 1.1-.9 2-2 2H4c-1.1 0-2-.9-2-2V6c0-1.1.9-2 2-2z"/><polyline points="22,6 12,13 2,6"/></svg>
            <span class="section-block-title">Request Headers</span>
          </div>
          <div class="section-block-body">
            <table class="kv-table">
              <tbody>${headersHtml}</tbody>
            </table>
          </div>
        </div>

        <div class="section-block">
          <div class="section-block-header">
            <svg class="section-block-icon" width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="10"/><polyline points="12 6 12 12 16 14"/></svg>
            <span class="section-block-title">Metadata</span>
          </div>
          <div class="section-block-body">
            <table class="kv-table">
              <tbody>
                <tr><td>Remote IP</td><td>${escHtml(req.remote_addr)}</td></tr>
                <tr><td>Request Index</td><td>#${req.index}</td></tr>
                <tr><td>Timestamp</td><td>${escHtml(req.timestamp)}</td></tr>
                <tr><td>Content-Type</td><td>${escHtml(req.headers?.['Content-Type'] || req.headers?.['content-type'] || '—')}</td></tr>
              </tbody>
            </table>
          </div>
        </div>

      </div>
    `;
  }

  function escHtml(str) {
    return String(str)
      .replace(/&/g,'&amp;')
      .replace(/</g,'&lt;')
      .replace(/>/g,'&gt;')
      .replace(/"/g,'&quot;');
  }
</script>
</body>
</html>
"""

@app.route('/')
def index():
    return render_template_string(HTML)

@app.route('/api/test', methods=['POST'])
def test_endpoint():
    entry = {
        "id": str(len(request_log) + 1) + "_" + datetime.now().strftime("%H%M%S%f"),
        "index": len(request_log) + 1,
        "method": request.method,
        "path": request.path,
        "time": datetime.now().strftime("%H:%M:%S"),
        "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "remote_addr": request.remote_addr,
        "headers": dict(request.headers),
        "body": request.get_json(silent=True) or {},
    }
    request_log.append(entry)
    payload = entry["body"].get("payload", "")
    return jsonify({
        "status": "received",
        "payload": payload,
        "index": entry["index"],
        "message": f"WAF server received payload of {len(str(payload))} characters"
    })

@app.route('/api/logs')
def get_logs():
    return jsonify(request_log)

@app.route('/api/logs/clear', methods=['POST'])
def clear_logs():
    request_log.clear()
    return jsonify({"status": "cleared"})

if __name__ == '__main__':
    app.run(debug=False, port=5000)
