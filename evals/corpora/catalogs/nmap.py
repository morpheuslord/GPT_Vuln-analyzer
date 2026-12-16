from typing import ClassVar

from evals.corpora.catalogs import ToolCatalog
from gva.core.evidence import Severity as S


class NmapCatalog(ToolCatalog):
    tool: ClassVar[str] = "nmap"
    subject: ClassVar[str] = "192.0.2.10"
    rows: ClassVar[list[tuple]] = [
        ("telnet", "GVA-NMAP-001", "Telnet service exposed", S.HIGH, "nmap.port",
         "23/tcp open telnet", "23/tcp closed telnet", "2323/tcp open http (docs page about telnet migration)",
         "service banner: {v}"),
        ("ftp-anon", "GVA-NMAP-002", "Anonymous FTP login allowed", S.MEDIUM, "nmap.port",
         "21/tcp open ftp (anonymous login allowed)", "21/tcp open ftp (anonymous login denied)",
         "21/tcp open ftp (banner text says anonymous users are not welcome)", "ftp banner: {v}"),
        ("smb1", "GVA-NMAP-003", "SMBv1 enabled", S.HIGH, "nmap.port",
         "445/tcp open microsoft-ds (SMBv1 enabled)", "445/tcp open microsoft-ds (SMBv3 only)",
         "445/tcp open microsoft-ds (hostname smb1-legacy-docs, SMBv3 only)", "smb banner: {v}"),
        ("rdp", "GVA-NMAP-004", "RDP exposed to the internet", S.HIGH, "nmap.port",
         "3389/tcp open ms-wbt-server", "3389/tcp filtered ms-wbt-server",
         "3390/tcp open http (status page titled rdp gateway)", "service banner: {v}"),
        ("redis", "GVA-NMAP-005", "Redis without authentication", S.CRITICAL, "nmap.port",
         "6379/tcp open redis (no authentication required)", "6379/tcp open redis (authentication required)",
         "6379/tcp open redis (requirepass set, banner mentions noauth migration)", "redis banner: {v}"),
        ("mongodb", "GVA-NMAP-006", "MongoDB open to the network", S.CRITICAL, "nmap.port",
         "27017/tcp open mongodb (access control disabled)", "27017/tcp open mongodb (access control enabled)",
         "27017/tcp open mongodb (auth enabled, hostname mongodb-open-demo)", "mongo banner: {v}"),
        ("openssh-old", "GVA-NMAP-007", "Outdated OpenSSH with known vulnerability", S.HIGH, "nmap.service",
         "22/tcp open ssh OpenSSH 8.9p1 (CVE-2023-38408 applies)", "22/tcp open ssh OpenSSH 9.8p1",
         "22/tcp open ssh OpenSSH 9.8p1 (banner comment: upgraded from 8.9p1)", "ssh banner: {v}"),
        ("apache-old", "GVA-NMAP-008", "Apache httpd with path traversal", S.CRITICAL, "nmap.service",
         "80/tcp open http Apache httpd 2.4.49 (CVE-2021-41773 applies)", "80/tcp open http Apache httpd 2.4.62",
         "80/tcp open http Apache httpd 2.4.62 (page lists the old 2.4.49 advisory)", "http server header: {v}"),
        ("snmp-public", "GVA-NMAP-009", "SNMP default community string", S.MEDIUM, "nmap.port",
         "161/udp open snmp (community public accepted)", "161/udp open snmp (community public rejected)",
         "161/udp open snmp (custom community, sysDescr mentions public)", "snmp sysDescr: {v}"),
        ("vnc", "GVA-NMAP-010", "VNC without password", S.HIGH, "nmap.port",
         "5900/tcp open vnc (authentication type none)", "5900/tcp open vnc (authentication type VNC)",
         "5900/tcp open vnc (password set, desktop name 'no-auth-demo')", "vnc desktop name: {v}"),
    ]
