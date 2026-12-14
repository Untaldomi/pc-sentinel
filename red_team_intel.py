"""Blue Team threat intelligence constants for Windows endpoint monitoring.

Covers high-risk inbound attack surface ports, common Red Team C2/reverse-shell
ports, Living-Off-The-Land Binaries (LOLBins), and high-risk execution paths.
"""

from __future__ import annotations

# Inbound / exposed Windows & infrastructure ports frequently targeted by
# Red Teams, automated vulnerability scanners, and ransomware operators.
RED_TEAM_TARGET_PORTS: dict[int, tuple[str, str]] = {
    21: ("FTP", "Unencrypted file transfer; frequent brute-force target"),
    22: ("SSH", "Remote shell; targeted by automated credential stuffing"),
    23: ("Telnet", "Cleartext remote administration; should never be exposed"),
    135: ("MS-RPC", "Windows RPC Endpoint Mapper; used in lateral movement"),
    137: ("NetBIOS-NS", "NetBIOS Name Service; used for LAN reconnaissance/poisoning"),
    138: ("NetBIOS-DGM", "NetBIOS Datagram Service; legacy LAN attack surface"),
    139: ("NetBIOS-SSN", "Legacy SMB over NetBIOS; should be blocked on untrusted LANs"),
    445: ("SMB", "Primary Windows lateral movement & ransomware propagation port"),
    1433: ("MSSQL", "SQL Server; frequently brute-forced when exposed"),
    1521: ("Oracle DB", "Database listener; should not be exposed externally"),
    3306: ("MySQL", "Database listener; frequent scanner target"),
    3389: ("RDP", "#1 ransomware initial-access vector on Windows"),
    5432: ("PostgreSQL", "Database listener; should stay bound to localhost"),
    5900: ("VNC", "Remote desktop protocol; often weakly authenticated"),
    5985: ("WinRM-HTTP", "PowerShell Remoting HTTP; abused for lateral movement"),
    5986: ("WinRM-HTTPS", "PowerShell Remoting HTTPS; verify if intentionally enabled"),
    6379: ("Redis", "In-memory store; frequently exploited if unauthenticated"),
    9200: ("Elasticsearch", "Search API; frequently exposed without auth"),
    27017: ("MongoDB", "Database listener; should stay bound to localhost"),
}

# Ports commonly associated with Red Team C2 frameworks, reverse shells,
# SOCKS proxies, or unauthorized remote tunnels.
RED_TEAM_C2_PORTS: dict[int, str] = {
    1080: "SOCKS proxy / pivot tunnel",
    1337: "Common reverse shell / CTF / backdoor port",
    2222: "Alternate SSH / backdoor listener",
    4444: "Metasploit default reverse shell / Meterpreter",
    4445: "Metasploit secondary listener",
    5555: "Android Debug Bridge (ADB) / common backdoor port",
    6667: "IRC (classic botnet C2 channel)",
    8081: "Alternate HTTP proxy / C2 listener",
    8888: "Alternate proxy / web shell / notebook exposure",
    9001: "Tor ORPort / common reverse shell",
    9050: "Tor SOCKS proxy",
    12345: "Legacy NetBus / backdoor port",
    27374: "Legacy SubSeven / backdoor port",
    31337: "Classic backdoor / reverse shell port",
    50050: "Cobalt Strike Team Server default port",
}

# Living-Off-The-Land Binaries (LOLBins) often abused by human Red Teams and
# AI-orchestrated malware for fileless execution, staging, or C2 beacons.
LOLBIN_PROCESSES: set[str] = {
    "powershell",
    "pwsh",
    "cmd",
    "mshta",
    "wscript",
    "cscript",
    "rundll32",
    "regsvr32",
    "certutil",
    "bitsadmin",
    "msiexec",
    "installutil",
    "regasm",
    "regsvcs",
    "odbcconf",
    "forfiles",
    "pcalua",
    "curl",
    "wget",
    "ftp",
    "hh",
    "cmstp",
}

# Execution path fragments commonly used by droppers, infostealers, and staged payloads.
SUSPICIOUS_EXEC_PATH_FRAGMENTS: tuple[str, ...] = (
    "\\users\\public\\",
    "\\appdata\\local\\temp\\",
    "\\windows\\temp\\",
    "\\downloads\\",
    "\\$recycle.bin\\",
    "\\programdata\\temp\\",
)

# Standard Windows system listeners on LAN/wildcard interfaces that are expected
# on Windows 10 when Windows Firewall Inbound=Block is enforced.
EXPECTED_WINDOWS_SYSTEM_LISTENERS: set[tuple[str, int]] = {
    ("svchost", 135),
    ("system", 139),
    ("system", 445),
    ("svchost", 5040),
    ("system", 5357),
}

# Known benign local-only workflows for this workstation (used to reduce noise
# while still tracking drift in baseline.json if command lines or paths change).
KNOWN_BENIGN_LOCAL_PROCESSES: set[str] = {
    "antigravity",
    "antigravity ide",
    "language_server",
    "nvidia web helper",
    "nvidia share",
    "nvcontainer",
    "onedrive.sync.service",
}

# Sensitive secret file names commonly targeted by AI-driven infostealers.
SENSITIVE_FILE_PATTERNS: tuple[str, ...] = (
    ".env",
    "token.json",
    "tokens.json",
    "client_secret*.json",
    "credentials*.json",
    "*.pem",
    "*.key",
)
