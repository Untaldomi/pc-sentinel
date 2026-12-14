"""PC Sentinel — Lightweight Windows 10 Blue Team Endpoint Auditor.

Zero external dependencies (Python 3 standard library + native Windows APIs).
Uses winreg for instant registry checks and a single lightweight PowerShell
query for Defender, Firewall, Network, Processes, Scheduled Tasks, and Events
so legacy hardware stays cool and fast.
"""

from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import os
import subprocess
import sys
import time
import winreg
from pathlib import Path
from typing import Any

from red_team_intel import (
    EXPECTED_WINDOWS_SYSTEM_LISTENERS,
    KNOWN_BENIGN_LOCAL_PROCESSES,
    LOLBIN_PROCESSES,
    RED_TEAM_C2_PORTS,
    RED_TEAM_TARGET_PORTS,
    SENSITIVE_FILE_PATTERNS,
    SUSPICIOUS_EXEC_PATH_FRAGMENTS,
)

BASE_DIR = Path(__file__).resolve().parent
STATE_DIR = BASE_DIR / "local_state"
BASELINE_FILE = STATE_DIR / "baseline.json"
REPORTS_DIR = STATE_DIR / "reports"

POWERSHELL_EXE = os.path.join(
    os.environ.get("SystemRoot", r"C:\Windows"),
    "System32",
    "WindowsPowerShell",
    "v1.0",
    "powershell.exe",
)


def read_reg_value(hive: int, subkey: str, name: str) -> Any:
    try:
        with winreg.OpenKey(hive, subkey, 0, winreg.KEY_READ) as key:
            val, _ = winreg.QueryValueEx(key, name)
            return val
    except OSError:
        return None


def read_reg_all_values(hive: int, subkey: str) -> list[tuple[str, str]]:
    out: list[tuple[str, str]] = []
    try:
        with winreg.OpenKey(hive, subkey, 0, winreg.KEY_READ) as key:
            idx = 0
            while True:
                try:
                    name, val, _ = winreg.EnumValue(key, idx)
                    out.append((str(name), str(val)))
                    idx += 1
                except OSError:
                    break
    except OSError:
        pass
    return out


def ensure_list(val: Any) -> list[Any]:
    if val is None:
        return []
    if isinstance(val, list):
        return val
    return [val]


def collect_registry_controls() -> dict[str, Any]:
    """Instant registry checks via winreg (0 ms PowerShell overhead)."""
    return {
        "kernel": {
            "vulnerable_driver_blocklist": read_reg_value(
                winreg.HKEY_LOCAL_MACHINE,
                r"SYSTEM\CurrentControlSet\Control\CI\Config",
                "VulnerableDriverBlocklistEnable",
            ),
            "lsa_run_as_ppl": read_reg_value(
                winreg.HKEY_LOCAL_MACHINE,
                r"SYSTEM\CurrentControlSet\Control\Lsa",
                "RunAsPPL",
            ),
            "wdigest_use_logon_cred": read_reg_value(
                winreg.HKEY_LOCAL_MACHINE,
                r"SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest",
                "UseLogonCredential",
            ),
        },
        "os_controls": {
            "uac_enable_lua": read_reg_value(
                winreg.HKEY_LOCAL_MACHINE,
                r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System",
                "EnableLUA",
            ),
            "uac_consent_admin": read_reg_value(
                winreg.HKEY_LOCAL_MACHINE,
                r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System",
                "ConsentPromptBehaviorAdmin",
            ),
            "rdp_deny_connections": read_reg_value(
                winreg.HKEY_LOCAL_MACHINE,
                r"SYSTEM\CurrentControlSet\Control\Terminal Server",
                "fDenyTSConnections",
            ),
            "smb1_server": read_reg_value(
                winreg.HKEY_LOCAL_MACHINE,
                r"SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters",
                "SMB1",
            ),
            "llmnr_multicast": read_reg_value(
                winreg.HKEY_LOCAL_MACHINE,
                r"SOFTWARE\Policies\Microsoft\Windows NT\DNSClient",
                "EnableMulticast",
            ),
            "autorun_policy": read_reg_value(
                winreg.HKEY_LOCAL_MACHINE,
                r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer",
                "NoDriveTypeAutoRun",
            ),
            "ps_scriptblock_logging": read_reg_value(
                winreg.HKEY_LOCAL_MACHINE,
                r"SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging",
                "EnableScriptBlockLogging",
            ),
        },
    }


def collect_local_persistence_files() -> dict[str, Any]:
    """Instant Autorun registry keys + Startup folder scan via Python."""
    run_scopes = [
        ("HKCU_Run", winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\Run"),
        ("HKCU_RunOnce", winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\RunOnce"),
        ("HKLM_Run", winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run"),
        ("HKLM_RunOnce", winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce"),
    ]
    run_keys: list[dict[str, str]] = []
    for scope, hive, path in run_scopes:
        for name, cmd in read_reg_all_values(hive, path):
            run_keys.append({"scope": scope, "name": name, "command": cmd})

    startup_dirs = [
        Path(os.environ.get("APPDATA", "")) / r"Microsoft\Windows\Start Menu\Programs\Startup",
        Path(os.environ.get("ProgramData", r"C:\ProgramData")) / r"Microsoft\Windows\Start Menu\Programs\Startup",
    ]
    startup_files: list[str] = []
    for d in startup_dirs:
        if d.exists():
            for item in d.iterdir():
                if item.is_file():
                    startup_files.append(str(item))
    return {"run_keys": run_keys, "startup_files": sorted(startup_files)}


def collect_windows_telemetry_single_ps(deep_signatures: bool = False) -> dict[str, Any]:
    """Collect all Windows Defender, Firewall, Network, Process, Task, and Event
    telemetry in ONE single PowerShell call to keep CPU/RAM impact minimal."""
    sig_flag = "$true" if deep_signatures else "$false"
    ps = rf"""
$ProgressPreference = 'SilentlyContinue'
$ErrorActionPreference = 'SilentlyContinue'
$deepSig = {sig_flag}

$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)

# 1. Defender, Firewall, DeviceGuard, Network Profile
$mp = Get-MpComputerStatus
$pref = Get-MpPreference
$fw = @(Get-NetFirewallProfile | Select-Object Name, Enabled, DefaultInboundAction, DefaultOutboundAction)
$dg = Get-CimInstance -ClassName Win32_DeviceGuard -Namespace root\Microsoft\Windows\DeviceGuard
$netProf = @(Get-NetConnectionProfile | Select-Object Name, InterfaceAlias, NetworkCategory)
$threats = @(Get-MpThreatDetection | Select-Object -First 10 ThreatID, InitialDetectionTime, ActionSuccess)

# 2. Processes + Non-system binary inventory (fast metadata; Authenticode only on suspicious paths or --deep-signatures)
$procMap = @{{}}
$seenPaths = @{{}}
$nonSysProcs = @()
$suspFrags = @('\users\public\', '\appdata\local\temp\', '\windows\temp\', '\downloads\', '\$recycle.bin\', '\programdata\temp\')

Get-Process | ForEach-Object {{
    $pPath = $_.Path
    $procMap[[int]$_.Id] = @{{ name = $_.ProcessName; path = $pPath }}
    if ($pPath) {{
        $pl = $pPath.ToLower()
        $isStd = $pl.StartsWith('c:\windows\') -or $pl.StartsWith('c:\program files\') -or $pl.StartsWith('c:\program files (x86)\')
        if (-not $isStd -and -not $seenPaths.ContainsKey($pl)) {{
            $seenPaths[$pl] = $true
            $isSuspPath = $false
            foreach ($f in $suspFrags) {{ if ($pl.Contains($f)) {{ $isSuspPath = $true; break }} }}
            $sigStatus = 'SkippedFastMode'
            $signer = $null
            if ($deepSig -or $isSuspPath) {{
                $sig = Get-AuthenticodeSignature -FilePath $pPath
                $sigStatus = if ($sig) {{ $sig.Status.ToString() }} else {{ 'Unknown' }}
                $signer = if ($sig -and $sig.SignerCertificate) {{ $sig.SignerCertificate.Subject }} else {{ $null }}
            }}
            $nonSysProcs += [PSCustomObject]@{{
                process = $_.ProcessName
                path = $pPath
                company = $_.Company
                product = $_.Product
                sig_status = $sigStatus
                signer = $signer
            }}
        }}
    }}
}}

# 3. Network Listeners & Established Connections (cast UInt32 OwningProcess -> Int32!)
$listeners = @()
$established = @()
Get-NetTCPConnection -State Listen,Established | ForEach-Object {{
    $ownerPid = [int]$_.OwningProcess
    $info = $procMap[$ownerPid]
    $obj = [PSCustomObject]@{{
        local_addr = $_.LocalAddress
        local_port = $_.LocalPort
        remote_addr = $_.RemoteAddress
        remote_port = $_.RemotePort
        pid = $ownerPid
        process = if ($info) {{ $info.name }} else {{ 'unknown' }}
        path = if ($info) {{ $info.path }} else {{ $null }}
    }}
    if ($_.State -eq 'Listen') {{ $listeners += $obj }} else {{ $established += $obj }}
}}

# 4. Non-Microsoft Enabled Scheduled Tasks
$tasks = @()
Get-ScheduledTask | Where-Object {{ $_.State -ne 'Disabled' -and $_.TaskPath -notlike '\Microsoft\*' }} | ForEach-Object {{
    $act = ($_.Actions | ForEach-Object {{ "$($_.Execute) $($_.Arguments)".Trim() }}) -join ' ; '
    $tasks += [PSCustomObject]@{{
        name = $_.TaskName
        path = $_.TaskPath
        state = $_.State.ToString()
        command = $act
    }}
}}

# 5. Local Users, Administrators, & Recent System Critical/Errors (24h)
$users = @(Get-LocalUser | Select-Object Name, Enabled, PasswordRequired)
$admins = @(Get-LocalGroupMember -Group 'Administrators' | Select-Object Name, PrincipalSource)
$events = @(Get-WinEvent -FilterHashtable @{{LogName='System'; Level=1,2; StartTime=(Get-Date).AddHours(-24)}} -MaxEvents 40 |
    Group-Object ProviderName, Id | ForEach-Object {{
        [PSCustomObject]@{{
            provider = $_.Group[0].ProviderName
            id = $_.Group[0].Id
            count = $_.Count
            latest = $_.Group[0].TimeCreated.ToString('yyyy-MM-dd HH:mm')
            sample_msg = (($_.Group[0].Message -split "`n")[0]).Trim()
        }}
    }})

[PSCustomObject]@{{
    is_admin = $isAdmin
    defender = @{{
        antivirus_enabled = $mp.AntivirusEnabled
        realtime_enabled = $mp.RealTimeProtectionEnabled
        behavior_monitor = $mp.BehaviorMonitorEnabled
        tamper_protected = $mp.IsTamperProtected
        nis_enabled = $mp.NISEnabled
        sig_updated = if ($mp.AntivirusSignatureLastUpdated) {{ $mp.AntivirusSignatureLastUpdated.ToString('yyyy-MM-dd HH:mm') }} else {{ $null }}
        quick_scan_age_days = $mp.QuickScanAge
        full_scan_age_days = $mp.FullScanAge
        controlled_folder_access = $pref.EnableControlledFolderAccess
        network_protection = $pref.EnableNetworkProtection
        pua_protection = $pref.PUAProtection
        threat_detections_count = $threats.Count
    }}
    vbs_status = if ($dg) {{ $dg.VirtualizationBasedSecurityStatus }} else {{ $null }}
    available_security_props = if ($dg) {{ @($dg.AvailableSecurityProperties) }} else {{ @() }}
    latest_hotfix = $null
    firewall = $fw
    network_profiles = $netProf
    listeners = $listeners
    established = $established
    non_system_processes = $nonSysProcs
    scheduled_tasks = $tasks
    local_users = $users
    administrators = $admins
    recent_system_errors_24h = $events
}} | ConvertTo-Json -Depth 5 -Compress
"""
    timeout = 90 if deep_signatures else 45
    proc = subprocess.run(
        [POWERSHELL_EXE, "-NoProfile", "-NonInteractive", "-Command", ps],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=timeout,
        shell=False,
    )
    raw = proc.stdout.strip()
    if not raw:
        raise RuntimeError(f"PowerShell telemetry returned empty output. stderr={proc.stderr[:400]}")
    return json.loads(raw)


def audit_hosts_file() -> dict[str, Any]:
    hosts_path = Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32" / "drivers" / "etc" / "hosts"
    if not hosts_path.exists():
        return {"exists": False}
    raw = hosts_path.read_bytes()
    sha256 = hashlib.sha256(raw).hexdigest()
    active_entries = 0
    suspicious_redirects: list[str] = []
    for line in raw.decode("utf-8", errors="ignore").splitlines():
        stripped = line.split("#", 1)[0].strip()
        if not stripped:
            continue
        parts = stripped.split()
        if len(parts) >= 2:
            active_entries += 1
            ip = parts[0]
            if ip not in {"0.0.0.0", "127.0.0.1", "::1"}:
                suspicious_redirects.append(stripped)
    return {
        "exists": True,
        "sha256": sha256,
        "active_entries": active_entries,
        "non_sinkhole_redirects": suspicious_redirects[:25],
    }


def audit_secret_hygiene() -> list[dict[str, Any]]:
    """Locate sensitive token/env files in configured directories (metadata ONLY, never reads contents).

    Set SENTINEL_WATCH_DIRS (semicolon-separated paths) to scan specific project roots.
    """
    raw_dirs = os.environ.get("SENTINEL_WATCH_DIRS", "").strip()
    candidate_roots = [Path(p.strip()) for p in raw_dirs.split(";") if p.strip()]
    findings: list[dict[str, Any]] = []
    for root in candidate_roots:
        if not root.exists():
            continue
        for pattern in SENSITIVE_FILE_PATTERNS:
            for match in root.rglob(pattern):
                if ".git" in match.parts or "node_modules" in match.parts or "__pycache__" in match.parts:
                    continue
                if match.is_file():
                    findings.append(
                        {
                            "project": root.name,
                            "relative_path": str(match.relative_to(root)),
                            "size_bytes": match.stat().st_size,
                        }
                    )
    return findings


def is_loopback(addr: str) -> bool:
    return addr in {"127.0.0.1", "::1"} or addr.startswith("127.")


def analyze_snapshot(snapshot: dict[str, Any]) -> list[dict[str, str]]:
    """Run Blue Team heuristic detection rules across collected telemetry."""
    alerts: list[dict[str, str]] = []

    def add(severity: str, category: str, message: str) -> None:
        alerts.append({"severity": severity, "category": category, "message": message})

    posture = snapshot.get("posture", {})
    defender = posture.get("defender", {})
    kernel = posture.get("kernel", {})
    os_ctrl = posture.get("os_controls", {})

    # 1. Kernel & Defender posture checks
    if defender.get("realtime_enabled") is not True:
        add("CRITICAL", "DEFENDER", "Windows Defender Real-Time Protection is OFF.")
    if defender.get("tamper_protected") is not True:
        add("HIGH", "DEFENDER", "Defender Tamper Protection is OFF.")
    if defender.get("threat_detections_count", 0) > 0:
        add("HIGH", "DEFENDER", f"Defender has {defender['threat_detections_count']} threat detection record(s).")
    if defender.get("network_protection") in (None, 0):
        add("MEDIUM", "DEFENDER", "Defender Network Protection is OFF (recommended: Enabled to block C2/phishing domains).")
    if defender.get("controlled_folder_access") in (None, 0):
        add("MEDIUM", "RANSOMWARE", "Controlled Folder Access (Ransomware Protection) is OFF.")

    if kernel.get("vulnerable_driver_blocklist") != 1:
        add("MEDIUM", "KERNEL", "Microsoft Vulnerable Driver Blocklist (BYOVD kernel protection) is not explicitly enabled (=1).")
    if kernel.get("lsa_run_as_ppl") != 1:
        add("MEDIUM", "KERNEL", "LSA Protection (RunAsPPL) is not enabled.")
    if kernel.get("wdigest_use_logon_cred") != 0:
        add("LOW", "CREDENTIAL", "WDigest UseLogonCredential is not explicitly set to 0.")
    if kernel.get("vbs_status") == 0:
        add("LOW", "KERNEL", "VBS/Memory Integrity (HVCI) is OFF (test via Windows Security UI so driver compatibility is verified first).")

    if os_ctrl.get("rdp_deny_connections") != 1:
        add("HIGH", "HARDENING", "Remote Desktop (RDP) appears ENABLED (high-risk ransomware entry vector).")
    if os_ctrl.get("uac_enable_lua") != 1:
        add("HIGH", "HARDENING", "UAC (EnableLUA) is disabled.")
    if os_ctrl.get("llmnr_multicast") != 0:
        add("LOW", "NETWORK", "LLMNR multicast name resolution is not disabled.")
    if os_ctrl.get("ps_scriptblock_logging") != 1:
        add("LOW", "FORENSICS", "PowerShell ScriptBlock Logging is not enabled (recommended to catch obfuscated AI/Red Team scripts).")

    for fw in ensure_list(posture.get("firewall")):
        if isinstance(fw, dict) and (not fw.get("Enabled") or fw.get("DefaultInboundAction") == 2):
            add("CRITICAL", "FIREWALL", f"Firewall profile {fw.get('Name')} is weak or disabled.")

    # 2. Network & Red Team Port checks
    net = snapshot.get("network", {})
    for row in ensure_list(net.get("listeners")):
        port = int(row.get("local_port", 0))
        addr = str(row.get("local_addr", ""))
        proc = str(row.get("process", "unknown")).lower()
        if port in RED_TEAM_C2_PORTS:
            add("CRITICAL", "RED_TEAM_PORT", f"Listener on known C2/backdoor port {port} ({RED_TEAM_C2_PORTS[port]}) by {proc} ({addr}).")
        elif not is_loopback(addr) and port in RED_TEAM_TARGET_PORTS:
            if (proc, port) not in EXPECTED_WINDOWS_SYSTEM_LISTENERS:
                svc, desc = RED_TEAM_TARGET_PORTS[port]
                add("HIGH", "EXPOSED_PORT", f"Non-standard exposed listener on {addr}:{port} ({svc}) by {proc} — {desc}.")
        elif not is_loopback(addr) and port < 49152 and (proc, port) not in EXPECTED_WINDOWS_SYSTEM_LISTENERS:
            add("MEDIUM", "EXPOSED_PORT", f"External/LAN listener on {addr}:{port} owned by {proc}.")

    for row in ensure_list(net.get("established")):
        rport = int(row.get("remote_port", 0))
        raddr = str(row.get("remote_addr", ""))
        proc = str(row.get("process", "unknown")).lower()
        path = str(row.get("path") or "").lower()
        if is_loopback(raddr):
            continue
        if rport in RED_TEAM_C2_PORTS:
            add("CRITICAL", "C2_CONNECTION", f"Outbound connection to C2/proxy port {raddr}:{rport} ({RED_TEAM_C2_PORTS[rport]}) from {proc}.")
        if proc in LOLBIN_PROCESSES:
            add("HIGH", "LOLBIN_NETWORK", f"LOLBin '{proc}' has active outbound connection to {raddr}:{rport}.")
        if any(frag in path for frag in SUSPICIOUS_EXEC_PATH_FRAGMENTS):
            add("CRITICAL", "SUSPICIOUS_NET_PROC", f"Process in high-risk folder ({path}) connected to {raddr}:{rport}.")

    # 3. Non-system processes checks
    for proc in ensure_list(snapshot.get("non_system_processes")):
        path = str(proc.get("path", ""))
        pl = path.lower()
        name = str(proc.get("process", "")).lower()
        sig = str(proc.get("sig_status", "Unknown"))
        signer = str(proc.get("signer") or "")
        if any(frag in pl for frag in SUSPICIOUS_EXEC_PATH_FRAGMENTS):
            if sig == "Valid":
                add("LOW", "SIGNED_TEMP_BINARY", f"Signed binary running in Temp/Downloads: {path} (Signer: {signer[:70]}).")
            else:
                add("HIGH", "SUSPICIOUS_PROCESS", f"Unsigned/unverified binary running from high-risk path: {path} (Signature: {sig}).")
        elif sig not in ("Valid", "SkippedFastMode") and name not in KNOWN_BENIGN_LOCAL_PROCESSES:
            add("MEDIUM", "UNSIGNED_PROCESS", f"Non-valid signature binary outside Windows/Program Files: {path} (Status: {sig}).")

    # 4. hosts file checks
    hosts = snapshot.get("hosts", {})
    if hosts.get("non_sinkhole_redirects"):
        add("HIGH", "HOSTS_HIJACK", f"hosts file contains non-0.0.0.0/127.0.0.1 redirect(s): {hosts['non_sinkhole_redirects'][:3]}")
    elif hosts.get("active_entries", 0) > 50:
        add("LOW", "HOSTS_HYGIENE", f"hosts file has {hosts['active_entries']} sinkhole entries (monitored via SHA-256 hash for tampering).")

    # 5. Kernel / Driver Errors (24h)
    for ev in ensure_list(snapshot.get("identity_and_events", {}).get("recent_system_errors_24h")):
        prov = str(ev.get("provider", ""))
        eid = ev.get("id")
        cnt = ev.get("count", 0)
        if prov == "VBoxNetLwf" and cnt >= 3:
            add("LOW", "KERNEL_DRIVER", f"Driver VBoxNetLwf logged {cnt} internal errors in last 24h (use -DisableVBoxBridged if unused).")
        elif eid in (41, 1001, 7045):
            add("MEDIUM", "SYSTEM_EVENT", f"System Event {prov} ID {eid} occurred {cnt}x in last 24h: {ev.get('sample_msg', '')[:120]}")

    return alerts


def compute_baseline_diff(baseline: dict[str, Any], current: dict[str, Any]) -> list[dict[str, str]]:
    """Compare current snapshot against trusted baseline to spot drift/intrusion."""
    diffs: list[dict[str, str]] = []

    def diff_add(severity: str, category: str, message: str) -> None:
        diffs.append({"severity": severity, "category": f"DRIFT:{category}", "message": message})

    def norm_listeners(snap: dict[str, Any]) -> set[tuple[str, int, str]]:
        out: set[tuple[str, int, str]] = set()
        for r in ensure_list(snap.get("network", {}).get("listeners")):
            addr = str(r.get("local_addr", ""))
            port = int(r.get("local_port", 0))
            proc = str(r.get("process", "")).lower()
            if is_loopback(addr) and port >= 49152 and proc in KNOWN_BENIGN_LOCAL_PROCESSES:
                continue
            out.add((addr, port, proc))
        return out

    for addr, port, proc in sorted(norm_listeners(current) - norm_listeners(baseline)):
        sev = "HIGH" if not is_loopback(addr) else "MEDIUM"
        diff_add(sev, "LISTENER", f"New listening port since baseline: {addr}:{port} ({proc})")

    def norm_tasks(snap: dict[str, Any]) -> dict[str, str]:
        return {
            f"{t.get('path','')}{t.get('name','')}": str(t.get("command", ""))
            for t in ensure_list(snap.get("persistence", {}).get("scheduled_tasks"))
        }

    b_tasks, c_tasks = norm_tasks(baseline), norm_tasks(current)
    for name, cmd in c_tasks.items():
        if name not in b_tasks:
            diff_add("HIGH", "SCHEDULED_TASK", f"New scheduled task added: {name} -> {cmd}")
        elif b_tasks[name] != cmd:
            diff_add("CRITICAL", "SCHEDULED_TASK", f"Scheduled task command MODIFIED: {name} -> {cmd}")

    def norm_run(snap: dict[str, Any]) -> dict[str, str]:
        return {
            f"{r.get('scope')}:{r.get('name')}": str(r.get("command", ""))
            for r in ensure_list(snap.get("persistence", {}).get("run_keys"))
        }

    b_run, c_run = norm_run(baseline), norm_run(current)
    for k, v in c_run.items():
        if k not in b_run:
            diff_add("HIGH", "RUN_KEY", f"New autorun entry: {k} = {v}")
        elif b_run[k] != v:
            diff_add("CRITICAL", "RUN_KEY", f"Autorun entry MODIFIED: {k} = {v}")

    b_st = set(ensure_list(baseline.get("persistence", {}).get("startup_files")))
    c_st = set(ensure_list(current.get("persistence", {}).get("startup_files")))
    for f in sorted(c_st - b_st):
        diff_add("HIGH", "STARTUP_FILE", f"New Startup folder item: {f}")

    b_adm = {a.get("Name") for a in ensure_list(baseline.get("identity_and_events", {}).get("administrators"))}
    c_adm = {a.get("Name") for a in ensure_list(current.get("identity_and_events", {}).get("administrators"))}
    for a in sorted(c_adm - b_adm):
        diff_add("CRITICAL", "ADMIN_GROUP", f"NEW member added to local Administrators group: {a}")

    b_usr = {u.get("Name") for u in ensure_list(baseline.get("identity_and_events", {}).get("local_users"))}
    c_usr = {u.get("Name") for u in ensure_list(current.get("identity_and_events", {}).get("local_users"))}
    for u in sorted(c_usr - b_usr):
        diff_add("HIGH", "LOCAL_USER", f"New local user account created: {u}")

    b_hash = baseline.get("hosts", {}).get("sha256")
    c_hash = current.get("hosts", {}).get("sha256")
    if b_hash and c_hash and b_hash != c_hash:
        diff_add("HIGH", "HOSTS_FILE", f"hosts SHA-256 CHANGED ({b_hash[:12]} -> {c_hash[:12]}).")

    return diffs


def overall_status(alerts: list[dict[str, str]]) -> str:
    sevs = {a["severity"] for a in alerts}
    for level in ("CRITICAL", "HIGH", "MEDIUM", "LOW"):
        if level in sevs:
            return level
    return "CLEAN"


def print_report(
    snapshot: dict[str, Any],
    alerts: list[dict[str, str]],
    diffs: list[dict[str, str]],
    baseline_mode: str,
    elapsed_sec: float,
) -> None:
    posture = snapshot.get("posture", {})
    defender = posture.get("defender", {})
    kernel = posture.get("kernel", {})
    os_ctrl = posture.get("os_controls", {})
    hosts = snapshot.get("hosts", {})
    all_alerts = diffs + alerts
    status = overall_status(all_alerts)

    print("=" * 74)
    print(f" PC SENTINEL — BLUE TEAM AUDIT | {snapshot['timestamp']} ({elapsed_sec:.1f}s)")
    print(f" Status: {status} | Baseline: {baseline_mode} | Admin Shell: {posture.get('is_admin')}")
    print("=" * 74)

    print(
        f"[POSTURE] Defender RT={defender.get('realtime_enabled')} | Tamper={defender.get('tamper_protected')} | "
        f"NetProt={defender.get('network_protection')} | CFA={defender.get('controlled_folder_access')} | "
        f"Threats={defender.get('threat_detections_count')}"
    )
    print(
        f"[KERNEL ] VBS/HVCI={kernel.get('vbs_status')} | VulnDriverBlock={kernel.get('vulnerable_driver_blocklist')} | "
        f"LSA_PPL={kernel.get('lsa_run_as_ppl')} | RDP_Deny={os_ctrl.get('rdp_deny_connections')} | "
        f"LLMNR={os_ctrl.get('llmnr_multicast')} | PSScriptLog={os_ctrl.get('ps_scriptblock_logging')}"
    )
    print(
        f"[SURFACE] Listeners={len(ensure_list(snapshot['network']['listeners']))} | "
        f"Established={len(ensure_list(snapshot['network']['established']))} | "
        f"NonSysProcs={len(ensure_list(snapshot['non_system_processes']))} | "
        f"Tasks={len(ensure_list(snapshot['persistence']['scheduled_tasks']))} | "
        f"HostsEntries={hosts.get('active_entries')} (SHA256:{str(hosts.get('sha256',''))[:12]})"
    )
    print(f"[OPSEC  ] Sensitive token/env files tracked (metadata only): {len(snapshot['secret_files_inventory'])}")
    print("-" * 74)

    if not all_alerts:
        print(" [OK] No alerts or baseline drift detected.")
    else:
        order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}
        for a in sorted(all_alerts, key=lambda x: order.get(x["severity"], 9)):
            print(f" [{a['severity']:8}] ({a['category']}) {a['message']}")
    print("=" * 74)


def main() -> int:
    parser = argparse.ArgumentParser(description="PC Sentinel — Lightweight Windows Blue Team Auditor")
    parser.add_argument("--init-baseline", action="store_true", help="Save current snapshot as trusted baseline.")
    parser.add_argument("--deep-signatures", action="store_true", help="Run Authenticode signature checks on all non-system processes (slower).")
    parser.add_argument("--no-save-report", action="store_true", help="Do not write a timestamped JSON report.")
    parser.add_argument("--open", action="store_true", help="Automatically open the generated SOC HTML dashboard in the browser.")
    args = parser.parse_args()

    t0 = time.perf_counter()
    STATE_DIR.mkdir(parents=True, exist_ok=True)
    REPORTS_DIR.mkdir(parents=True, exist_ok=True)

    reg_ctrl = collect_registry_controls()
    local_pers = collect_local_persistence_files()
    ps_data = collect_windows_telemetry_single_ps(deep_signatures=args.deep_signatures)

    reg_ctrl["kernel"]["vbs_status"] = ps_data.get("vbs_status")
    reg_ctrl["kernel"]["available_security_props"] = ps_data.get("available_security_props")
    reg_ctrl["os_controls"]["latest_hotfix"] = ps_data.get("latest_hotfix")

    snapshot: dict[str, Any] = {
        "timestamp": dt.datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "posture": {
            "is_admin": ps_data.get("is_admin"),
            "defender": ps_data.get("defender", {}),
            "kernel": reg_ctrl["kernel"],
            "os_controls": reg_ctrl["os_controls"],
            "firewall": ensure_list(ps_data.get("firewall")),
            "network_profiles": ensure_list(ps_data.get("network_profiles")),
        },
        "network": {
            "listeners": ensure_list(ps_data.get("listeners")),
            "established": ensure_list(ps_data.get("established")),
        },
        "non_system_processes": ensure_list(ps_data.get("non_system_processes")),
        "persistence": {
            "run_keys": local_pers["run_keys"],
            "startup_files": local_pers["startup_files"],
            "scheduled_tasks": ensure_list(ps_data.get("scheduled_tasks")),
        },
        "identity_and_events": {
            "local_users": ensure_list(ps_data.get("local_users")),
            "administrators": ensure_list(ps_data.get("administrators")),
            "recent_system_errors_24h": ensure_list(ps_data.get("recent_system_errors_24h")),
        },
        "hosts": audit_hosts_file(),
        "secret_files_inventory": audit_secret_hygiene(),
    }

    alerts = analyze_snapshot(snapshot)
    diffs: list[dict[str, str]] = []

    if args.init_baseline or not BASELINE_FILE.exists():
        BASELINE_FILE.write_text(json.dumps(snapshot, indent=2), encoding="utf-8")
        baseline_mode = "INITIALIZED"
    else:
        baseline = json.loads(BASELINE_FILE.read_text(encoding="utf-8"))
        diffs = compute_baseline_diff(baseline, snapshot)
        baseline_mode = "COMPARED"

    elapsed = time.perf_counter() - t0
    print_report(snapshot, alerts, diffs, baseline_mode, elapsed)

    report_payload = {
        "timestamp": snapshot["timestamp"],
        "elapsed_sec": round(elapsed, 2),
        "status": overall_status(diffs + alerts),
        "baseline_mode": baseline_mode,
        "diffs": diffs,
        "alerts": alerts,
        "snapshot": snapshot,
    }

    if not args.no_save_report:
        ts_slug = dt.datetime.now().strftime("%Y%m%d_%H%M%S")
        report_path = REPORTS_DIR / f"audit_{ts_slug}.json"
        report_path.write_text(json.dumps(report_payload, indent=2), encoding="utf-8")
        print(f"Report saved: {report_path}")

    from dashboard import generate_dashboard

    dash_path = generate_dashboard(report_payload=report_payload, open_browser=args.open)
    print(f"Dashboard updated: {dash_path}")

    return 2 if any(a["severity"] in ("CRITICAL", "HIGH") for a in diffs + alerts) else 0


if __name__ == "__main__":
    sys.exit(main())
