# PC Sentinel — Lightweight Windows 10 Blue Team Toolkit

A zero-dependency, low-overhead **Blue Team defensive auditing and hardening toolkit** for Windows 10 workstations. Built to provide continuous visibility into kernel/OS security posture, Red Team attack-surface ports, Living-Off-The-Land Binary (LOLBin) network activity, persistence drift, and secret-file hygiene—without slowing down legacy hardware or interrupting IDE and automated publishing workflows.

## Architecture & Components

| File | Purpose | Privileges Required |
| :--- | :--- | :--- |
| `sentinel_audit.py` | On-demand Blue Team scanner + baseline drift detector (`local_state/baseline.json`). | Standard User (read-only) |
| `dashboard.py` | Generates an offline-safe, zero-server SOC HTML dashboard (`local_state/dashboard.html`). | Standard User |
| `red_team_intel.py` | Reference intel: Red Team target ports, C2/backdoor ports, LOLBins, and suspicious paths. | N/A (module) |
| `harden_windows_blueteam.ps1` | Safe Blue Team policy enforcer (`-AuditOnly` dry-run, `-Apply`, `-RollbackFirewall`). | Standard User (`-AuditOnly`) / **Administrator** (`-Apply`) |
| `run_sentinel.bat` | One-click CMD launcher for console-only security scans. | Standard User |
| `run_sentinel_dashboard.bat` | One-click launcher that runs a scan and opens the SOC dashboard in your browser. | Standard User |

## What `sentinel_audit.py` Monitors

1. **Kernel & OS Posture:** VBS/HVCI state, Microsoft Vulnerable Driver Blocklist (BYOVD), LSA Protection (`RunAsPPL`), WDigest cache, Windows Defender (Real-Time, Tamper Protection, Network Protection, Controlled Folder Access, PUA), Firewall profiles, UAC, RDP, SMBv1, LLMNR, and latest HotFix.
2. **Red Team Port & C2 Radar:**
   - Flags externally exposed listeners (`0.0.0.0` / `::` / LAN) on high-risk Windows ports (`21`, `22`, `23`, `135`, `137–139`, `445`, `1433`, `3306`, `3389`, `5432`, `5900`, `5985–5986`, `6379`, `27017`).
   - Flags any listener or outbound connection hitting common C2 / reverse-shell / proxy ports (`1080`, `1337`, `4444`, `5555`, `6667`, `9001`, `9050`, `31337`, `50050`).
   - Flags **LOLBins** (`powershell`, `cmd`, `mshta`, `rundll32`, `regsvr32`, `certutil`, `wscript`, `cscript`, `bitsadmin`, etc.) making active outbound network connections.
3. **Process & Signature Verification:** Inspects binaries running outside `C:\Windows` and `Program Files`, checks Authenticode digital signatures, and alerts on execution from `Temp`, `Downloads`, or `Users\Public`.
4. **Persistence Drift Detection:** Tracks `HKCU`/`HKLM` `Run` & `RunOnce` keys, `Startup` folders, and non-Microsoft Scheduled Tasks (including exact command lines so tampering with legitimate scheduled scripts triggers a `CRITICAL` alert).
5. **Identity & `hosts` File Integrity:** Detects new local users, new members in `Administrators`, and `SHA-256` drift or DNS hijacking in `C:\Windows\System32\drivers\etc\hosts`.
6. **Secret / Token Hygiene (Anti-Infostealer OPSEC):** Inventories `.env` and OAuth token files by metadata only (never reads secret contents).

## Quick Start

```powershell
# 1. Run audit (initializes local_state/baseline.json on first run, compares drift thereafter)
python sentinel_audit.py

# 2. Preview Blue Team hardening changes without modifying anything (Dry-Run)
powershell -ExecutionPolicy Bypass -File .\harden_windows_blueteam.ps1 -AuditOnly

# 3. Enforce Blue Team hardening (from Administrator PowerShell)
powershell -ExecutionPolicy Bypass -File .\harden_windows_blueteam.ps1 -Apply

# Optional: Also enable Controlled Folder Access (auto-whitelists Python, FFmpeg, Git, IDE)
# and disable faulty VirtualBox bridged driver bindings:
powershell -ExecutionPolicy Bypass -File .\harden_windows_blueteam.ps1 -Apply -EnableRansomwareProtection -DisableVBoxBridged

# 4. After hardening + reboot, refresh your trusted baseline:
python sentinel_audit.py --init-baseline
```

## Operational Safety & OPSEC
- **Workflow Preservation:** Outbound HTTPS (`443`) and local loopback (`127.0.0.1` / `::1`) are never blocked, keeping IDE tooling and scheduled social publishing pipelines operational.
- **Zero Data Leakage:** `local_state/` (baselines and timestamped JSON reports) is excluded in `.gitignore`.

## Future Roadmap Note (Mobile Migration)
- **Note only (not implemented yet):** Because `sentinel_audit.py` outputs clean JSON reports and relies on decoupled checks, future automation workflows can migrate to mobile/cloud triggers (e.g., Android/Termux or cloud-hosted webhooks receiving summary alerts) while keeping local Windows telemetry optional.

---

## 💬 Learning in Public & Blue Team Feedback Welcome
This toolkit is part of my hands-on journey into Windows Blue Team defense and workstation hardening. Before deploying it on your own machine, **review the rules and customize the whitelist/baseline for your own toolset** (start with `-AuditOnly`).

If you are an experienced Blue Team / SecOps practitioner and notice ways to improve detection logic, tighten hardening policies without breaking dev/publishing workflows, or reduce false positives (such as temporary signed/unsigned app updaters), please open an Issue — practical best-practice feedback is genuinely appreciated.

---

## 📺 Built to Protect *Mundo Triste y Loco*
`pc-sentinel` runs daily to guard the workstation powering the automated multimedia pipeline behind [**Mundo Triste y Loco**](https://github.com/untaldomi/mundo-triste-y-loco-showcase) *(Spanish-language visual essays & micro-documentaries)*. See the live published results across all four channels:

* **YouTube:** [@MundoTristeyLoco](https://www.youtube.com/@MundoTristeyLoco)
* **TikTok:** [@mundotristeyloco](https://www.tiktok.com/@mundotristeyloco)
* **Instagram:** [@mundotristeyloco](https://www.instagram.com/mundotristeyloco)
* **Facebook:** [Mundo Triste y Loco](https://www.facebook.com/1148021338400401)
