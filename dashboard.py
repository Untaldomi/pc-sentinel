"""PC Sentinel — Lightweight Offline Blue Team SOC Dashboard Generator.

Renders a zero-server, zero-port, offline-safe interactive HTML dashboard from
local_state/reports/audit_*.json so legacy hardware incurs 0% background CPU/RAM.
"""

from __future__ import annotations

import html
import json
import webbrowser
from pathlib import Path
from typing import Any

from red_team_intel import RED_TEAM_C2_PORTS, RED_TEAM_TARGET_PORTS

BASE_DIR = Path(__file__).resolve().parent
STATE_DIR = BASE_DIR / "local_state"
REPORTS_DIR = STATE_DIR / "reports"
DASHBOARD_FILE = STATE_DIR / "dashboard.html"


def esc(val: Any) -> str:
    return html.escape("" if val is None else str(val), quote=True)


def badge(sev: str) -> str:
    s = (sev or "INFO").upper()
    return f'<span class="badge sev-{esc(s.lower())}">{esc(s)}</span>'


def bool_pill(ok: bool, true_txt: str = "ACTIVO", false_txt: str = "PENDIENTE") -> str:
    cls = "pill-ok" if ok else "pill-warn"
    txt = true_txt if ok else false_txt
    return f'<span class="pill {cls}">{esc(txt)}</span>'


def load_recent_reports(limit: int = 10) -> list[dict[str, Any]]:
    if not REPORTS_DIR.exists():
        return []
    files = sorted(REPORTS_DIR.glob("audit_*.json"), reverse=True)[:limit]
    out: list[dict[str, Any]] = []
    for f in files:
        try:
            data = json.loads(f.read_text(encoding="utf-8"))
            data["_filename"] = f.name
            out.append(data)
        except Exception:
            continue
    return out


def compute_hardening_score(snapshot: dict[str, Any]) -> tuple[int, int, list[tuple[str, bool, str]]]:
    posture = snapshot.get("posture", {})
    defender = posture.get("defender", {})
    kernel = posture.get("kernel", {})
    os_ctrl = posture.get("os_controls", {})
    fw_list = posture.get("firewall", []) or []
    fw_all_ok = bool(fw_list) and all(
        isinstance(f, dict) and f.get("Enabled") and f.get("DefaultInboundAction") != 2
        for f in fw_list
    )

    checks: list[tuple[str, bool, str]] = [
        ("Defender Tiempo Real", defender.get("realtime_enabled") is True, "Protección antivirus activa"),
        ("Defender Tamper Protection", defender.get("tamper_protected") is True, "Bloquea manipulación de Defender"),
        ("Firewall Windows (3 perfiles)", fw_all_ok, "Bloqueo entrante por defecto"),
        ("LSA Protection (RunAsPPL)", kernel.get("lsa_run_as_ppl") == 1, "Protege credenciales en lsass.exe"),
        ("RDP Deshabilitado", os_ctrl.get("rdp_deny_connections") == 1, "Cierra vector #1 de ransomware"),
        ("SMBv1 Deshabilitado", os_ctrl.get("smb1_server") == 0, "Protocolo legado bloqueado"),
        ("LLMNR Deshabilitado", os_ctrl.get("llmnr_multicast") == 0, "Mitiga spoofing en Wi-Fi local"),
        ("UAC Activo", os_ctrl.get("uac_enable_lua") == 1, "Control de elevación activo"),
        ("Kernel Vulnerable Driver Blocklist", kernel.get("vulnerable_driver_blocklist") == 1, "Bloquea drivers vulnerables (BYOVD)"),
        ("Defender Network Protection", defender.get("network_protection") == 1, "Bloquea IPs/dominios C2 y phishing"),
        ("Controlled Folder Access", defender.get("controlled_folder_access") == 1, "Escudo anti-ransomware en carpetas"),
        ("PowerShell ScriptBlock Logging", os_ctrl.get("ps_scriptblock_logging") == 1, "Registra scripts ofuscados / IA"),
        ("WDigest Cleartext Desactivado", kernel.get("wdigest_use_logon_cred") == 0, "Evita contraseñas en texto plano"),
    ]
    passed = sum(1 for _, ok, _ in checks if ok)
    return passed, len(checks), checks


def generate_dashboard(report_payload: dict[str, Any] | None = None, open_browser: bool = False) -> Path:
    recent = load_recent_reports(limit=10)
    if report_payload is None:
        if not recent:
            raise FileNotFoundError("No audit reports found in local_state/reports/. Run sentinel_audit.py first.")
        report_payload = recent[0]

    snapshot = report_payload.get("snapshot", {})
    alerts = report_payload.get("alerts", []) or []
    diffs = report_payload.get("diffs", []) or []
    all_alerts = diffs + alerts
    status = str(report_payload.get("status", "UNKNOWN")).upper()
    timestamp = str(report_payload.get("timestamp", ""))
    elapsed = report_payload.get("elapsed_sec", 0)
    baseline_mode = str(report_payload.get("baseline_mode", "UNKNOWN"))

    passed, total_checks, checks = compute_hardening_score(snapshot)
    pct = int(round((passed / total_checks) * 100)) if total_checks else 0

    net = snapshot.get("network", {})
    listeners = net.get("listeners", []) or []
    established = net.get("established", []) or []
    non_sys = snapshot.get("non_system_processes", []) or []
    persistence = snapshot.get("persistence", {})
    tasks = persistence.get("scheduled_tasks", []) or []
    run_keys = persistence.get("run_keys", []) or []
    startup_files = persistence.get("startup_files", []) or []
    events = snapshot.get("identity_and_events", {}).get("recent_system_errors_24h", []) or []
    hosts = snapshot.get("hosts", {})
    secrets = snapshot.get("secret_files_inventory", []) or []

    # Build alerts HTML
    order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}
    sorted_alerts = sorted(all_alerts, key=lambda x: order.get(str(x.get("severity", "")).upper(), 9))
    alert_rows = []
    for a in sorted_alerts:
        sev = str(a.get("severity", "LOW")).upper()
        alert_rows.append(
            f'<tr data-sev="{esc(sev.lower())}">'
            f"<td>{badge(sev)}</td>"
            f'<td><code>{esc(a.get("category", ""))}</code></td>'
            f'<td>{esc(a.get("message", ""))}</td>'
            f"</tr>"
        )
    if not alert_rows:
        alert_rows.append('<tr><td colspan="3" class="empty">Sin alertas ni cambios respecto a la línea base.</td></tr>')

    # Build controls matrix HTML
    control_rows = []
    for label, ok, note in checks:
        control_rows.append(
            f"<tr>"
            f"<td><strong>{esc(label)}</strong></td>"
            f"<td>{bool_pill(ok)}</td>"
            f'<td class="muted">{esc(note)}</td>'
            f"</tr>"
        )

    # Build listeners HTML
    listener_rows = []
    for r in sorted(listeners, key=lambda x: int(x.get("local_port", 0))):
        addr = str(r.get("local_addr", ""))
        port = int(r.get("local_port", 0))
        proc = str(r.get("process", "unknown"))
        is_local = addr in ("127.0.0.1", "::1") or addr.startswith("127.")
        scope_tag = '<span class="pill pill-local">LOCAL</span>' if is_local else '<span class="pill pill-net">RED/LAN</span>'
        risk = ""
        if port in RED_TEAM_C2_PORTS:
            risk = badge("CRITICAL") + f" {esc(RED_TEAM_C2_PORTS[port])}"
        elif not is_local and port in RED_TEAM_TARGET_PORTS:
            svc, _ = RED_TEAM_TARGET_PORTS[port]
            risk = f'<span class="pill pill-warn">Objetivo Red Team ({esc(svc)})</span>'
        else:
            risk = '<span class="muted">Normal</span>'
        listener_rows.append(
            f"<tr>"
            f"<td>{scope_tag}</td>"
            f"<td><code>{esc(addr)}:{port}</code></td>"
            f"<td><strong>{esc(proc)}</strong> <span class='muted'>(PID {esc(r.get('pid'))})</span></td>"
            f"<td>{risk}</td>"
            f"</tr>"
        )

    # Build established connections HTML
    est_rows = []
    for r in established:
        raddr = str(r.get("remote_addr", ""))
        rport = int(r.get("remote_port", 0))
        if raddr in ("127.0.0.1", "::1") or raddr.startswith("127."):
            continue
        proc = str(r.get("process", "unknown"))
        est_rows.append(
            f"<tr>"
            f"<td><strong>{esc(proc)}</strong></td>"
            f"<td><code>{esc(raddr)}:{rport}</code></td>"
            f'<td class="muted small">{esc(r.get("path") or "Sistema")}</td>'
            f"</tr>"
        )
    if not est_rows:
        est_rows.append('<tr><td colspan="3" class="empty">Sin conexiones externas activas.</td></tr>')

    # Build scheduled tasks + autorun HTML
    task_rows = []
    for t in tasks:
        name = str(t.get("name", ""))
        task_rows.append(
            f"<tr>"
            f"<td><strong>{esc(name)}</strong></td>"
            f'<td><code>{esc(t.get("state", ""))}</code></td>'
            f'<td class="small"><code>{esc(t.get("command", ""))}</code></td>'
            f"</tr>"
        )
    for rk in run_keys:
        task_rows.append(
            f"<tr>"
            f'<td><span class="pill pill-local">{esc(rk.get("scope"))}</span> <strong>{esc(rk.get("name"))}</strong></td>'
            f"<td><code>Autorun</code></td>"
            f'<td class="small"><code>{esc(rk.get("command"))}</code></td>'
            f"</tr>"
        )
    for sf in startup_files:
        task_rows.append(
            f"<tr>"
            f'<td><span class="pill pill-local">Startup</span> <strong>{esc(Path(sf).name)}</strong></td>'
            f"<td><code>Carpeta Inicio</code></td>"
            f'<td class="small"><code>{esc(sf)}</code></td>'
            f"</tr>"
        )

    # Build events + non-system processes HTML
    event_rows = []
    for ev in events:
        event_rows.append(
            f"<tr>"
            f"<td><strong>{esc(ev.get('provider'))}</strong> (ID {esc(ev.get('id'))})</td>"
            f"<td><code>{esc(ev.get('count'))}x</code></td>"
            f'<td class="muted">{esc(ev.get("latest"))}</td>'
            f'<td class="small">{esc(ev.get("sample_msg", "")[:140])}</td>'
            f"</tr>"
        )
    if not event_rows:
        event_rows.append('<tr><td colspan="4" class="empty">Sin errores críticos de sistema en las últimas 24h.</td></tr>')

    # Build history rows
    hist_rows = []
    for rep in recent:
        st = str(rep.get("status", "UNKNOWN")).upper()
        n_alerts = len(rep.get("alerts", []) or []) + len(rep.get("diffs", []) or [])
        hist_rows.append(
            f"<tr>"
            f"<td><code>{esc(rep.get('timestamp'))}</code></td>"
            f"<td>{badge(st)}</td>"
            f"<td>{esc(rep.get('baseline_mode'))}</td>"
            f"<td>{n_alerts}</td>"
            f'<td class="muted">{esc(rep.get("elapsed_sec", "-"))}s</td>'
            f"</tr>"
        )

    html_doc = f"""<!DOCTYPE html>
<html lang="es">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>PC Sentinel — Blue Team SOC Dashboard</title>
<style>
  :root {{
    --bg: #0b1020;
    --panel: #131a2e;
    --panel-alt: #19223b;
    --border: #263252;
    --text: #e6edf7;
    --muted: #93a4c3;
    --ok: #22c55e;
    --low: #38bdf8;
    --med: #f59e0b;
    --high: #f97316;
    --crit: #ef4444;
    --accent: #6366f1;
  }}
  * {{ box-sizing: border-box; }}
  body {{
    margin: 0; padding: 24px;
    background: var(--bg); color: var(--text);
    font-family: 'Segoe UI', system-ui, -apple-system, sans-serif;
    line-height: 1.45;
  }}
  .wrap {{ max-width: 1320px; margin: 0 auto; }}
  header {{
    display: flex; flex-wrap: wrap; justify-content: space-between; align-items: center;
    gap: 16px; padding: 20px 24px; background: var(--panel);
    border: 1px solid var(--border); border-radius: 14px; margin-bottom: 20px;
  }}
  h1 {{ margin: 0; font-size: 1.4rem; letter-spacing: 0.3px; }}
  .sub {{ color: var(--muted); font-size: 0.88rem; margin-top: 4px; }}
  .grid-kpi {{
    display: grid; grid-template-columns: repeat(auto-fit, minmax(185px, 1fr));
    gap: 14px; margin-bottom: 20px;
  }}
  .kpi {{
    background: var(--panel); border: 1px solid var(--border);
    border-radius: 12px; padding: 16px;
  }}
  .kpi .label {{ color: var(--muted); font-size: 0.8rem; text-transform: uppercase; letter-spacing: 0.6px; }}
  .kpi .val {{ font-size: 1.65rem; font-weight: 700; margin-top: 6px; }}
  .progress {{
    height: 8px; background: #1e2945; border-radius: 999px; overflow: hidden; margin-top: 10px;
  }}
  .progress > div {{
    height: 100%; background: linear-gradient(90deg, var(--accent), var(--ok));
    width: {pct}%;
  }}
  .grid-2 {{
    display: grid; grid-template-columns: repeat(auto-fit, minmax(460px, 1fr));
    gap: 18px; margin-bottom: 20px;
  }}
  section.card {{
    background: var(--panel); border: 1px solid var(--border);
    border-radius: 14px; padding: 18px 20px; margin-bottom: 20px;
  }}
  section.card h2 {{
    margin: 0 0 12px 0; font-size: 1.05rem; display: flex;
    justify-content: space-between; align-items: center; gap: 10px;
  }}
  .toolbar {{ display: flex; flex-wrap: wrap; gap: 8px; margin-bottom: 12px; align-items: center; }}
  button.fbtn {{
    background: var(--panel-alt); color: var(--text); border: 1px solid var(--border);
    border-radius: 8px; padding: 5px 11px; cursor: pointer; font-size: 0.82rem;
  }}
  button.fbtn.active, button.fbtn:hover {{ border-color: var(--accent); background: #232f55; }}
  input.search {{
    background: var(--bg); color: var(--text); border: 1px solid var(--border);
    border-radius: 8px; padding: 6px 10px; font-size: 0.85rem; min-width: 220px;
  }}
  .table-wrap {{ overflow-x: auto; max-height: 390px; overflow-y: auto; }}
  table {{ width: 100%; border-collapse: collapse; font-size: 0.87rem; }}
  th, td {{ text-align: left; padding: 9px 10px; border-bottom: 1px solid var(--border); vertical-align: top; }}
  th {{ position: sticky; top: 0; background: var(--panel-alt); color: var(--muted); font-size: 0.78rem; text-transform: uppercase; }}
  code {{ font-family: Consolas, 'Cascadia Code', monospace; font-size: 0.82rem; color: #c7d2fe; word-break: break-all; }}
  .small {{ font-size: 0.8rem; }}
  .muted {{ color: var(--muted); }}
  .empty {{ text-align: center; color: var(--muted); padding: 18px; }}
  .badge {{
    display: inline-block; padding: 2px 8px; border-radius: 6px;
    font-size: 0.75rem; font-weight: 700; letter-spacing: 0.4px;
  }}
  .sev-clean {{ background: rgba(34,197,94,0.18); color: var(--ok); border: 1px solid rgba(34,197,94,0.4); }}
  .sev-low {{ background: rgba(56,189,248,0.15); color: var(--low); border: 1px solid rgba(56,189,248,0.4); }}
  .sev-medium {{ background: rgba(245,158,11,0.15); color: var(--med); border: 1px solid rgba(245,158,11,0.4); }}
  .sev-high {{ background: rgba(249,115,22,0.18); color: var(--high); border: 1px solid rgba(249,115,22,0.45); }}
  .sev-critical {{ background: rgba(239,68,68,0.2); color: var(--crit); border: 1px solid rgba(239,68,68,0.5); }}
  .pill {{
    display: inline-block; padding: 2px 8px; border-radius: 999px;
    font-size: 0.74rem; font-weight: 600;
  }}
  .pill-ok {{ background: rgba(34,197,94,0.15); color: var(--ok); }}
  .pill-warn {{ background: rgba(245,158,11,0.16); color: var(--med); }}
  .pill-local {{ background: rgba(99,102,241,0.18); color: #a5b4fc; }}
  .pill-net {{ background: rgba(249,115,22,0.16); color: #fdba74; }}
  .cmd-box {{
    background: #080c18; border: 1px solid var(--border); border-radius: 10px;
    padding: 12px 14px; font-family: Consolas, monospace; font-size: 0.83rem; color: #93c5fd;
    overflow-x: auto;
  }}
  footer {{ text-align: center; color: var(--muted); font-size: 0.8rem; margin-top: 10px; }}
</style>
</head>
<body>
<div class="wrap">
  <header>
    <div>
      <h1>🛡️ PC Sentinel — Blue Team SOC Dashboard</h1>
      <div class="sub">Último escaneo: <strong>{esc(timestamp)}</strong> ({esc(elapsed)}s) · Modo: <code>{esc(baseline_mode)}</code> · 0% consumo en segundo plano (sin servidor abierto)</div>
    </div>
    <div>{badge(status)}</div>
  </header>

  <div class="grid-kpi">
    <div class="kpi">
      <div class="label">Blindaje Blue Team</div>
      <div class="val">{passed}/{total_checks} ({pct}%)</div>
      <div class="progress"><div></div></div>
    </div>
    <div class="kpi">
      <div class="label">Alertas / Cambios</div>
      <div class="val">{len(all_alerts)}</div>
      <div class="sub">Drift vs Baseline: {len(diffs)}</div>
    </div>
    <div class="kpi">
      <div class="label">Puertos / Conexiones</div>
      <div class="val">{len(listeners)} / {len(established)}</div>
      <div class="sub">LISTEN / ESTABLISHED</div>
    </div>
    <div class="kpi">
      <div class="label">Persistencia Activa</div>
      <div class="val">{len(tasks)} / {len(run_keys)}</div>
      <div class="sub">Tareas / Claves Run</div>
    </div>
    <div class="kpi">
      <div class="label">Integridad hosts</div>
      <div class="val">{esc(hosts.get('active_entries', 0))}</div>
      <div class="sub">SHA256: <code>{esc(str(hosts.get('sha256', ''))[:10])}</code></div>
    </div>
    <div class="kpi">
      <div class="label">Secretos Vigilados</div>
      <div class="val">{len(secrets)}</div>
      <div class="sub">Solo metadatos (OPSEC)</div>
    </div>
  </div>

  <section class="card">
    <h2>🚨 Alertas y Cambios vs Línea Base</h2>
    <div class="toolbar">
      <button class="fbtn active" onclick="filterAlerts('all', this)">Todas ({len(sorted_alerts)})</button>
      <button class="fbtn" onclick="filterAlerts('critical', this)">CRITICAL</button>
      <button class="fbtn" onclick="filterAlerts('high', this)">HIGH</button>
      <button class="fbtn" onclick="filterAlerts('medium', this)">MEDIUM</button>
      <button class="fbtn" onclick="filterAlerts('low', this)">LOW</button>
    </div>
    <div class="table-wrap">
      <table id="alerts-table">
        <thead><tr><th>Severidad</th><th>Categoría</th><th>Detalle</th></tr></thead>
        <tbody>{''.join(alert_rows)}</tbody>
      </table>
    </div>
  </section>

  <div class="grid-2">
    <section class="card">
      <h2>🔒 Matriz de Controles Blue Team (Kernel, Defender & Red)</h2>
      <div class="table-wrap">
        <table>
          <thead><tr><th>Control</th><th>Estado</th><th>Objetivo</th></tr></thead>
          <tbody>{''.join(control_rows)}</tbody>
        </table>
      </div>
    </section>

    <section class="card">
      <h2>⚠️ Eventos de Kernel y Sistema (Últimas 24h)</h2>
      <div class="table-wrap">
        <table>
          <thead><tr><th>Origen</th><th>Veces</th><th>Último</th><th>Resumen</th></tr></thead>
          <tbody>{''.join(event_rows)}</tbody>
        </table>
      </div>
      <h2 style="margin-top:18px;">📈 Historial de Escaneos</h2>
      <div class="table-wrap" style="max-height:170px;">
        <table>
          <thead><tr><th>Fecha</th><th>Estado</th><th>Modo</th><th>Alertas</th><th>Duración</th></tr></thead>
          <tbody>{''.join(hist_rows)}</tbody>
        </table>
      </div>
    </section>
  </div>

  <div class="grid-2">
    <section class="card">
      <h2>🌐 Radar de Puertos en Escucha (LISTEN)</h2>
      <div class="toolbar">
        <input class="search" type="text" placeholder="Filtrar puerto o proceso..." oninput="filterTable('listeners-table', this.value)">
      </div>
      <div class="table-wrap">
        <table id="listeners-table">
          <thead><tr><th>Ámbito</th><th>Dirección:Puerto</th><th>Proceso</th><th>Evaluación Red Team</th></tr></thead>
          <tbody>{''.join(listener_rows)}</tbody>
        </table>
      </div>
    </section>

    <section class="card">
      <h2>📡 Conexiones Externas Activas (ESTABLISHED)</h2>
      <div class="toolbar">
        <input class="search" type="text" placeholder="Filtrar proceso o IP..." oninput="filterTable('est-table', this.value)">
      </div>
      <div class="table-wrap">
        <table id="est-table">
          <thead><tr><th>Proceso</th><th>Destino Remoto</th><th>Ruta del Binario</th></tr></thead>
          <tbody>{''.join(est_rows)}</tbody>
        </table>
      </div>
    </section>
  </div>

  <section class="card">
    <h2>⚙️ Persistencia (Tareas Programadas & Autorun)</h2>
    <div class="toolbar">
      <input class="search" type="text" placeholder="Filtrar tarea o comando..." oninput="filterTable('tasks-table', this.value)">
    </div>
    <div class="table-wrap">
      <table id="tasks-table">
        <thead><tr><th>Nombre / Ámbito</th><th>Estado</th><th>Comando Exacto</th></tr></thead>
        <tbody>{''.join(task_rows)}</tbody>
      </table>
    </div>
  </section>

  <section class="card">
    <h2>⌨️ Comandos Rápidos (CMD / PowerShell)</h2>
    <div class="cmd-box">
      # 1. Escanear y abrir este dashboard automáticamente:<br>
      python sentinel_audit.py --open<br><br>
      # 2. Aplicar blindaje Blue Team (PowerShell como Administrador):<br>
      powershell -ExecutionPolicy Bypass -File .\\harden_windows_blueteam.ps1 -Apply -EnableRansomwareProtection -DisableVBoxBridged<br><br>
      # 3. Actualizar línea base confiable después de aplicar el blindaje:<br>
      python sentinel_audit.py --init-baseline --open
    </div>
  </section>

  <footer>PC Sentinel · Generado localmente en <code>local_state/dashboard.html</code> (excluido en .gitignore)</footer>
</div>

<script>
function filterAlerts(sev, btn) {{
  document.querySelectorAll('.fbtn').forEach(b => b.classList.remove('active'));
  btn.classList.add('active');
  document.querySelectorAll('#alerts-table tbody tr').forEach(tr => {{
    const s = tr.getAttribute('data-sev');
    tr.style.display = (sev === 'all' || s === sev) ? '' : 'none';
  }});
}}
function filterTable(tableId, query) {{
  const q = query.toLowerCase();
  document.querySelectorAll('#' + tableId + ' tbody tr').forEach(tr => {{
    tr.style.display = tr.innerText.toLowerCase().includes(q) ? '' : 'none';
  }});
}}
</script>
</body>
</html>
"""
    STATE_DIR.mkdir(parents=True, exist_ok=True)
    DASHBOARD_FILE.write_text(html_doc, encoding="utf-8")
    if open_browser:
        webbrowser.open(DASHBOARD_FILE.as_uri())
    return DASHBOARD_FILE


if __name__ == "__main__":
    path = generate_dashboard(open_browser=False)
    print(f"Dashboard generated: {path}")
