<#
.SYNOPSIS
    Blue Team Windows 10 Home Hardening Script (Lightweight & Workflow-Safe).
.DESCRIPTION
    Applies defensive kernel, credential, Defender, PowerShell logging, and inbound
    Red Team port lockdown controls without interrupting IDE workflows or outbound
    HTTPS (443) publishing pipelines.

    By default runs in -AuditOnly mode (read-only, makes ZERO changes).
    Use -Apply from an Administrator PowerShell to enforce policies.
.EXAMPLE
    .\harden_windows_blueteam.ps1 -AuditOnly
.EXAMPLE
    .\harden_windows_blueteam.ps1 -Apply
.EXAMPLE
    .\harden_windows_blueteam.ps1 -Apply -EnableRansomwareProtection -DisableVBoxBridged
.EXAMPLE
    .\harden_windows_blueteam.ps1 -RollbackFirewall
#>
[CmdletBinding()]
param(
    [switch]$AuditOnly,
    [switch]$Apply,
    [switch]$EnableRansomwareProtection,
    [switch]$DisableVBoxBridged,
    [switch]$RollbackFirewall
)

$ErrorActionPreference = 'Stop'

if (-not $Apply -and -not $RollbackFirewall) {
    $AuditOnly = $true
}

$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)

Write-Host "================================================================" -ForegroundColor Cyan
Write-Host " PC SENTINEL — WINDOWS 10 BLUE TEAM HARDENING" -ForegroundColor Cyan
Write-Host " Mode: $(if ($RollbackFirewall) { 'ROLLBACK FIREWALL' } elseif ($Apply) { 'APPLY (ENFORCE)' } else { 'AUDIT ONLY (DRY-RUN)' }) | Admin: $isAdmin" -ForegroundColor Cyan
Write-Host "================================================================" -ForegroundColor Cyan

if (($Apply -or $RollbackFirewall) -and -not $isAdmin) {
    Write-Host "[BLOCKED] This action requires PowerShell running as Administrator." -ForegroundColor Red
    Write-Host "          Right-click PowerShell -> 'Run as administrator' and re-run." -ForegroundColor Yellow
    exit 1
}

function Set-RegDword {
    param([string]$Path, [string]$Name, [int]$Value, [string]$Label)
    $current = $null
    if (Test-Path $Path) {
        $prop = Get-ItemProperty -Path $Path -Name $Name -ErrorAction SilentlyContinue
        if ($prop) { $current = $prop.$Name }
    }
    if ($current -eq $Value) {
        Write-Host " [OK]     $Label ($Name = $Value)" -ForegroundColor Green
        return
    }
    if ($AuditOnly) {
        Write-Host " [CHANGE] $Label : current='$current' -> target='$Value'" -ForegroundColor Yellow
    } else {
        if (-not (Test-Path $Path)) { New-Item -Path $Path -Force | Out-Null }
        New-ItemProperty -Path $Path -Name $Name -Value $Value -PropertyType DWord -Force | Out-Null
        Write-Host " [APPLIED] $Label ($Name = $Value)" -ForegroundColor Green
    }
}

# --- Rollback Firewall Option ---
if ($RollbackFirewall) {
    $rules = Get-NetFirewallRule -DisplayName "BlueTeam-Block-Inbound-*" -ErrorAction SilentlyContinue
    if ($rules) {
        $rules | Remove-NetFirewallRule
        Write-Host "[OK] Removed $($rules.Count) BlueTeam inbound firewall rule(s)." -ForegroundColor Green
    } else {
        Write-Host "[INFO] No BlueTeam-Block-Inbound-* rules found." -ForegroundColor Yellow
    }
    exit 0
}

Write-Host "`n--- 1. Kernel & Credential Protection (Zero-CPU-Overhead) ---" -ForegroundColor Cyan
# Block known vulnerable signed drivers abused in BYOVD kernel attacks
Set-RegDword -Path "HKLM:\SYSTEM\CurrentControlSet\Control\CI\Config" -Name "VulnerableDriverBlocklistEnable" -Value 1 -Label "Kernel Vulnerable Driver Blocklist (BYOVD)"
# Protect lsass.exe as Protected Process Light against credential dumpers (Mimikatz/infostealers)
Set-RegDword -Path "HKLM:\SYSTEM\CurrentControlSet\Control\Lsa" -Name "RunAsPPL" -Value 1 -Label "LSA Protection (RunAsPPL)"
# Prevent WDigest cleartext credential caching in memory
Set-RegDword -Path "HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest" -Name "UseLogonCredential" -Value 0 -Label "Disable WDigest Cleartext Cache"
# Disable AutoRun on all drives
Set-RegDword -Path "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer" -Name "NoDriveTypeAutoRun" -Value 255 -Label "Disable AutoRun (All Drives)"
# Disable LLMNR multicast poisoning vector on LAN/Wi-Fi
Set-RegDword -Path "HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient" -Name "EnableMulticast" -Value 0 -Label "Disable LLMNR (Anti-Responder/Poisoning)"
# Keep RDP explicitly disabled
Set-RegDword -Path "HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server" -Name "fDenyTSConnections" -Value 1 -Label "Disable Remote Desktop (RDP)"
# Keep SMBv1 server disabled
Set-RegDword -Path "HKLM:\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters" -Name "SMB1" -Value 0 -Label "Disable Legacy SMBv1"

Write-Host " [NOTE]   HVCI (Memory Integrity) is NOT forced via registry on older CPUs to prevent BSOD." -ForegroundColor Gray
Write-Host "          Check Windows Security -> Device Security -> Core Isolation UI to verify driver compatibility." -ForegroundColor Gray

Write-Host "`n--- 2. PowerShell Blue Team Forensic Logging ---" -ForegroundColor Cyan
# Logs decoded/de-obfuscated PowerShell script blocks (catches AI/Red Team fileless payloads)
Set-RegDword -Path "HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging" -Name "EnableScriptBlockLogging" -Value 1 -Label "PowerShell ScriptBlock Logging"

Write-Host "`n--- 3. Windows Defender Hardening ---" -ForegroundColor Cyan
$pref = Get-MpPreference -ErrorAction SilentlyContinue
if ($AuditOnly) {
    Write-Host " [INFO]   PUAProtection = $($pref.PUAProtection) (target: 1)" -ForegroundColor Yellow
    Write-Host " [INFO]   EnableNetworkProtection = $($pref.EnableNetworkProtection) (target: 1 / Enabled)" -ForegroundColor Yellow
    Write-Host " [INFO]   ControlledFolderAccess = $($pref.EnableControlledFolderAccess) (optional via -EnableRansomwareProtection)" -ForegroundColor Yellow
} else {
    Set-MpPreference -PUAProtection Enabled
    Write-Host " [APPLIED] Defender PUA Protection = Enabled" -ForegroundColor Green
    Set-MpPreference -EnableNetworkProtection Enabled
    Write-Host " [APPLIED] Defender Network Protection = Enabled (blocks C2/phishing IPs & domains)" -ForegroundColor Green

    if ($EnableRansomwareProtection) {
        # Pre-whitelist legitimate automation & IDE executables so local workflows never break
        $candidates = @(
            "C:\Program Files\Python312\python.exe",
            "C:\Program Files\Python312\pythonw.exe",
            "C:\Program Files\Python314\python.exe",
            "C:\Program Files\Python314\pythonw.exe",
            "C:\ProgramData\chocolatey\bin\ffmpeg.exe",
            "$env:LOCALAPPDATA\Microsoft\WinGet\Links\ffmpeg.exe",
            "C:\Program Files\Git\cmd\git.exe",
            "$env:LOCALAPPDATA\Programs\antigravity\Antigravity.exe",
            "$env:LOCALAPPDATA\Programs\antigravity\resources\bin\language_server.exe",
            "$env:LOCALAPPDATA\Programs\Antigravity IDE\Antigravity IDE.exe"
        )
        foreach ($exe in $candidates) {
            if (Test-Path $exe) {
                Add-MpPreference -ControlledFolderAccessAllowedApplications $exe -ErrorAction SilentlyContinue
                Write-Host " [ALLOW]  CFA Whitelisted: $exe" -ForegroundColor DarkGreen
            }
        }
        Set-MpPreference -EnableControlledFolderAccess Enabled
        Write-Host " [APPLIED] Controlled Folder Access (Ransomware Protection) = Enabled" -ForegroundColor Green
    } else {
        Write-Host " [SKIP]   Controlled Folder Access unchanged (re-run with -EnableRansomwareProtection to activate with IDE/Python whitelist)." -ForegroundColor Gray
    }
}

Write-Host "`n--- 4. Red Team Inbound Port Lockdown (Outbound 443 & Loopback Untouched) ---" -ForegroundColor Cyan
$blockPorts = @(
    @{ Name = "BlueTeam-Block-Inbound-SMB-445";     Port = 445;       Proto = "TCP"; Desc = "Block inbound SMB lateral movement" },
    @{ Name = "BlueTeam-Block-Inbound-NetBIOS";     Port = "137-139"; Proto = "TCP"; Desc = "Block inbound NetBIOS" },
    @{ Name = "BlueTeam-Block-Inbound-RPC-135";     Port = 135;       Proto = "TCP"; Desc = "Block inbound MS-RPC" },
    @{ Name = "BlueTeam-Block-Inbound-RDP-3389";    Port = 3389;      Proto = "TCP"; Desc = "Block inbound RDP brute-force" },
    @{ Name = "BlueTeam-Block-Inbound-WinRM";       Port = "5985-5986"; Proto = "TCP"; Desc = "Block inbound WinRM" },
    @{ Name = "BlueTeam-Block-Inbound-Telnet-FTP";  Port = "21,23";   Proto = "TCP"; Desc = "Block inbound legacy Telnet/FTP" },
    @{ Name = "BlueTeam-Block-Inbound-VNC-5900";    Port = 5900;      Proto = "TCP"; Desc = "Block inbound VNC" }
)

foreach ($rule in $blockPorts) {
    $exists = Get-NetFirewallRule -DisplayName $rule.Name -ErrorAction SilentlyContinue
    if ($exists) {
        Write-Host " [OK]     Firewall rule present: $($rule.Name) (Port $($rule.Port))" -ForegroundColor Green
    } elseif ($AuditOnly) {
        Write-Host " [CHANGE] Would create inbound BLOCK rule: $($rule.Name) (TCP $($rule.Port))" -ForegroundColor Yellow
    } else {
        New-NetFirewallRule -DisplayName $rule.Name `
            -Direction Inbound `
            -Action Block `
            -Protocol $rule.Proto `
            -LocalPort ($rule.Port -split ',') `
            -Profile Any `
            -Description $rule.Desc | Out-Null
        Write-Host " [APPLIED] Created inbound BLOCK rule: $($rule.Name) (TCP $($rule.Port))" -ForegroundColor Green
    }
}

if ($DisableVBoxBridged) {
    Write-Host "`n--- 5. Optional: Disable Faulty VBoxNetLwf Binding ---" -ForegroundColor Cyan
    $bindings = Get-NetAdapterBinding -ComponentID "oracle_vboxnetlwf" -ErrorAction SilentlyContinue | Where-Object { $_.Enabled }
    if (-not $bindings) {
        Write-Host " [OK]     No active oracle_vboxnetlwf adapter bindings found." -ForegroundColor Green
    } elseif ($AuditOnly) {
        foreach ($b in $bindings) {
            Write-Host " [CHANGE] Would disable oracle_vboxnetlwf on adapter: $($b.Name)" -ForegroundColor Yellow
        }
    } else {
        foreach ($b in $bindings) {
            Disable-NetAdapterBinding -Name $b.Name -ComponentID "oracle_vboxnetlwf"
            Write-Host " [APPLIED] Disabled oracle_vboxnetlwf on adapter: $($b.Name)" -ForegroundColor Green
        }
    }
}

Write-Host "`n================================================================" -ForegroundColor Cyan
if ($AuditOnly) {
    Write-Host " DRY-RUN COMPLETE. No system settings were modified." -ForegroundColor Cyan
    Write-Host " To enforce, open PowerShell as Administrator and run:" -ForegroundColor White
    Write-Host "   .\harden_windows_blueteam.ps1 -Apply" -ForegroundColor Green
    Write-Host " Optional flags: -EnableRansomwareProtection -DisableVBoxBridged" -ForegroundColor Gray
} else {
    Write-Host " HARDENING APPLIED. Reboot recommended for Kernel Blocklist & LSA RunAsPPL to take full effect." -ForegroundColor Green
    Write-Host " After reboot, re-run: python sentinel_audit.py --init-baseline" -ForegroundColor White
}
Write-Host "================================================================" -ForegroundColor Cyan
