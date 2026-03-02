#!/usr/bin/env python3
"""netmap — Local Network Mapping & Change Detection Tool.

Automates nmap scanning, stores results over time in SQLite + XML,
and highlights changes between scans using ndiff or a pure-Python fallback.

Usage:
    sudo python3 netmap.py scan [--profile quick|full|ping]
    python3 netmap.py history
    python3 netmap.py diff <scan1> <scan2>
    python3 netmap.py baseline set|show|compare
    python3 netmap.py report [--format text|html]
    python3 netmap.py config [--auto-detect] [--set key=value]

Requires: Python 3.8+, nmap binary (sudo apt install nmap)
"""

import argparse
import hashlib
import ipaddress
import json
import os
import re
import shutil
import sqlite3
import subprocess
import sys
import textwrap
import xml.etree.ElementTree as ET
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

# ---------------------------------------------------------------------------
# Globals
# ---------------------------------------------------------------------------

BASE_DIR = Path(__file__).resolve().parent
DEFAULT_CONFIG_PATH = BASE_DIR / "config.json"

# ---------------------------------------------------------------------------
# Config
# ---------------------------------------------------------------------------

class Config:
    """Load, validate, and persist config.json."""

    DEFAULTS = {
        "targets": "auto",
        "default_profile": "quick",
        "profiles": {
            "quick": {
                "description": "Top 100 ports with version detection",
                "args": "-sV --top-ports 100 -T4",
            },
            "full": {
                "description": "All ports with OS detection and default scripts",
                "args": "-sV -sC -O -p- -T4",
            },
            "ping": {
                "description": "Host discovery only (no port scan)",
                "args": "-sn",
            },
        },
        "auto_diff": True,
        "output_dir": "scans",
        "report_dir": "reports",
        "database": "netmap.db",
    }

    def __init__(self, path: Optional[Path] = None):
        self.path = path or DEFAULT_CONFIG_PATH
        if self.path.exists():
            with open(self.path) as f:
                self._data = json.load(f)
        else:
            self._data = dict(self.DEFAULTS)
            self.save()

    # Dotted-key access: config.get("profiles.quick.args")
    def get(self, key: str, default: Any = None) -> Any:
        parts = key.split(".")
        node = self._data
        for p in parts:
            if isinstance(node, dict) and p in node:
                node = node[p]
            else:
                return default
        return node

    def set(self, key: str, value: Any) -> None:
        parts = key.split(".")
        node = self._data
        for p in parts[:-1]:
            if p not in node or not isinstance(node[p], dict):
                node[p] = {}
            node = node[p]
        # Try to parse JSON values (booleans, numbers)
        if isinstance(value, str):
            try:
                value = json.loads(value)
            except (json.JSONDecodeError, ValueError):
                pass
        node[parts[-1]] = value
        self.save()

    @property
    def data(self) -> dict:
        return self._data

    def save(self) -> None:
        with open(self.path, "w") as f:
            json.dump(self._data, f, indent=4)
            f.write("\n")

    def resolve_path(self, key: str) -> Path:
        """Resolve a config path relative to BASE_DIR."""
        return BASE_DIR / self.get(key, self.DEFAULTS.get(key, ""))


# ---------------------------------------------------------------------------
# Subnet detection
# ---------------------------------------------------------------------------

def detect_subnets() -> List[str]:
    """Detect local subnets from network interfaces.

    Parses ``ip -4 addr show`` and returns CIDR strings for all
    global-scope interfaces, excluding loopback.
    """
    try:
        output = subprocess.check_output(
            ["ip", "-4", "addr", "show"], text=True, stderr=subprocess.DEVNULL
        )
    except (FileNotFoundError, subprocess.CalledProcessError):
        # Fallback: try hostname -I
        try:
            output = subprocess.check_output(
                ["hostname", "-I"], text=True, stderr=subprocess.DEVNULL
            )
            ips = output.strip().split()
            return [f"{ip}/24" for ip in ips if not ip.startswith("127.")]
        except (FileNotFoundError, subprocess.CalledProcessError):
            return []

    subnets = []
    for line in output.splitlines():
        line = line.strip()
        # Match lines like: inet 192.168.1.100/24 brd 192.168.1.255 scope global eth0
        m = re.match(r"inet\s+(\d+\.\d+\.\d+\.\d+/\d+)\s+.*scope\s+global", line)
        if m:
            try:
                net = ipaddress.ip_network(m.group(1), strict=False)
                subnets.append(str(net))
            except ValueError:
                continue
    return subnets


# ---------------------------------------------------------------------------
# Database
# ---------------------------------------------------------------------------

class Database:
    """SQLite store for scan metadata and per-host results."""

    SCHEMA = """
    CREATE TABLE IF NOT EXISTS scans (
        id          TEXT PRIMARY KEY,
        timestamp   TEXT NOT NULL,
        targets     TEXT NOT NULL,
        profile     TEXT NOT NULL,
        xml_path    TEXT NOT NULL,
        host_count  INTEGER DEFAULT 0,
        is_baseline INTEGER DEFAULT 0,
        nmap_args   TEXT DEFAULT '',
        duration    REAL DEFAULT 0
    );

    CREATE TABLE IF NOT EXISTS scan_hosts (
        scan_id     TEXT NOT NULL,
        ip          TEXT NOT NULL,
        mac         TEXT DEFAULT '',
        vendor      TEXT DEFAULT '',
        hostname    TEXT DEFAULT '',
        os          TEXT DEFAULT '',
        open_ports  TEXT DEFAULT '[]',
        state       TEXT DEFAULT 'up',
        PRIMARY KEY (scan_id, ip),
        FOREIGN KEY (scan_id) REFERENCES scans(id) ON DELETE CASCADE
    );
    """

    def __init__(self, db_path: Path):
        self.db_path = db_path
        self.conn = sqlite3.connect(str(db_path))
        self.conn.row_factory = sqlite3.Row
        self.conn.execute("PRAGMA journal_mode=WAL")
        self.conn.execute("PRAGMA foreign_keys=ON")
        self.conn.executescript(self.SCHEMA)
        self.conn.commit()

    def close(self):
        self.conn.close()

    # -- Scans --

    def insert_scan(self, scan_id: str, timestamp: str, targets: str,
                    profile: str, xml_path: str, host_count: int = 0,
                    nmap_args: str = "", duration: float = 0) -> None:
        self.conn.execute(
            "INSERT INTO scans (id, timestamp, targets, profile, xml_path, "
            "host_count, nmap_args, duration) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            (scan_id, timestamp, targets, profile, xml_path, host_count,
             nmap_args, duration),
        )
        self.conn.commit()

    def insert_host(self, scan_id: str, ip: str, mac: str = "",
                    vendor: str = "", hostname: str = "", os_name: str = "",
                    open_ports: str = "[]", state: str = "up") -> None:
        self.conn.execute(
            "INSERT OR REPLACE INTO scan_hosts "
            "(scan_id, ip, mac, vendor, hostname, os, open_ports, state) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            (scan_id, ip, mac, vendor, hostname, os_name, open_ports, state),
        )
        self.conn.commit()

    def update_scan_host_count(self, scan_id: str, count: int) -> None:
        self.conn.execute(
            "UPDATE scans SET host_count = ? WHERE id = ?", (count, scan_id)
        )
        self.conn.commit()

    def list_scans(self, limit: int = 50) -> List[sqlite3.Row]:
        return self.conn.execute(
            "SELECT * FROM scans ORDER BY timestamp DESC LIMIT ?", (limit,)
        ).fetchall()

    def get_scan(self, scan_id: str) -> Optional[sqlite3.Row]:
        return self.conn.execute(
            "SELECT * FROM scans WHERE id = ?", (scan_id,)
        ).fetchone()

    def get_scan_by_index(self, index: int) -> Optional[sqlite3.Row]:
        """Get scan by reverse-chronological index (negative = from end).

        -1 = latest, -2 = second-latest, 1 = first ever, etc.
        """
        if index < 0:
            offset = abs(index) - 1
            row = self.conn.execute(
                "SELECT * FROM scans ORDER BY timestamp DESC LIMIT 1 OFFSET ?",
                (offset,),
            ).fetchone()
        else:
            offset = index - 1
            row = self.conn.execute(
                "SELECT * FROM scans ORDER BY timestamp ASC LIMIT 1 OFFSET ?",
                (offset,),
            ).fetchone()
        return row

    def resolve_scan_ref(self, ref: str) -> Optional[sqlite3.Row]:
        """Resolve a scan reference — either a scan ID or a numeric index."""
        try:
            idx = int(ref)
            return self.get_scan_by_index(idx)
        except ValueError:
            return self.get_scan(ref)

    def get_latest_scan(self) -> Optional[sqlite3.Row]:
        return self.get_scan_by_index(-1)

    def get_previous_scan(self) -> Optional[sqlite3.Row]:
        return self.get_scan_by_index(-2)

    def get_scan_hosts(self, scan_id: str) -> List[sqlite3.Row]:
        return self.conn.execute(
            "SELECT * FROM scan_hosts WHERE scan_id = ? ORDER BY ip",
            (scan_id,),
        ).fetchall()

    # -- Baseline --

    def set_baseline(self, scan_id: str) -> None:
        self.conn.execute("UPDATE scans SET is_baseline = 0")
        self.conn.execute(
            "UPDATE scans SET is_baseline = 1 WHERE id = ?", (scan_id,)
        )
        self.conn.commit()

    def get_baseline(self) -> Optional[sqlite3.Row]:
        return self.conn.execute(
            "SELECT * FROM scans WHERE is_baseline = 1"
        ).fetchone()

    def scan_count(self) -> int:
        row = self.conn.execute("SELECT COUNT(*) FROM scans").fetchone()
        return row[0] if row else 0


# ---------------------------------------------------------------------------
# Nmap XML Parser
# ---------------------------------------------------------------------------

class HostInfo:
    """Parsed host data from nmap XML."""

    def __init__(self):
        self.ip: str = ""
        self.mac: str = ""
        self.vendor: str = ""
        self.hostname: str = ""
        self.os: str = ""
        self.state: str = "up"
        self.ports: List[Dict[str, Any]] = []

    def ports_json(self) -> str:
        return json.dumps(self.ports)

    def port_summary(self) -> str:
        if not self.ports:
            return ""
        parts = []
        for p in self.ports:
            svc = p.get("service", "")
            entry = f"{p['port']}/{p['proto']}"
            if svc:
                entry += f" ({svc})"
            parts.append(entry)
        return ", ".join(parts)

    def __repr__(self):
        return f"<Host {self.ip} [{self.state}] ports={len(self.ports)}>"


class ScanResult:
    """Parsed scan data from nmap XML."""

    def __init__(self):
        self.hosts: List[HostInfo] = []
        self.start_time: str = ""
        self.end_time: str = ""
        self.elapsed: float = 0.0
        self.nmap_args: str = ""
        self.hosts_up: int = 0
        self.hosts_total: int = 0

    @property
    def up_hosts(self) -> List[HostInfo]:
        return [h for h in self.hosts if h.state == "up"]


class NmapXMLParser:
    """Parse nmap XML output into structured data."""

    @staticmethod
    def parse_file(xml_path: str) -> ScanResult:
        result = ScanResult()
        try:
            tree = ET.parse(xml_path)
        except ET.ParseError as e:
            print(f"  [!] Failed to parse XML: {e}", file=sys.stderr)
            return result

        root = tree.getroot()

        # Scan metadata
        result.nmap_args = root.get("args", "")
        result.start_time = root.get("startstr", "")

        # Run stats
        runstats = root.find(".//finished")
        if runstats is not None:
            result.end_time = runstats.get("timestr", "")
            try:
                result.elapsed = float(runstats.get("elapsed", "0"))
            except ValueError:
                result.elapsed = 0.0

        hosts_elem = root.find(".//hosts")
        if hosts_elem is not None:
            try:
                result.hosts_up = int(hosts_elem.get("up", "0"))
                result.hosts_total = int(hosts_elem.get("total", "0"))
            except ValueError:
                pass

        # Parse each host
        for host_elem in root.findall("host"):
            host = HostInfo()

            # State
            status = host_elem.find("status")
            if status is not None:
                host.state = status.get("state", "up")

            # Addresses
            for addr in host_elem.findall("address"):
                atype = addr.get("addrtype", "")
                if atype == "ipv4":
                    host.ip = addr.get("addr", "")
                elif atype == "mac":
                    host.mac = addr.get("addr", "")
                    host.vendor = addr.get("vendor", "")

            # Hostname
            hostnames = host_elem.find("hostnames")
            if hostnames is not None:
                hn = hostnames.find("hostname")
                if hn is not None:
                    host.hostname = hn.get("name", "")

            # OS detection
            oselem = host_elem.find("os")
            if oselem is not None:
                osmatch = oselem.find("osmatch")
                if osmatch is not None:
                    host.os = osmatch.get("name", "")

            # Ports
            ports_elem = host_elem.find("ports")
            if ports_elem is not None:
                for port in ports_elem.findall("port"):
                    state_elem = port.find("state")
                    if state_elem is None:
                        continue
                    pstate = state_elem.get("state", "")
                    if pstate != "open":
                        continue

                    port_info: Dict[str, Any] = {
                        "port": int(port.get("portid", "0")),
                        "proto": port.get("protocol", "tcp"),
                        "state": pstate,
                    }

                    svc = port.find("service")
                    if svc is not None:
                        port_info["service"] = svc.get("name", "")
                        port_info["product"] = svc.get("product", "")
                        port_info["version"] = svc.get("version", "")
                        port_info["extrainfo"] = svc.get("extrainfo", "")

                    host.ports.append(port_info)

            result.hosts.append(host)

        return result


# ---------------------------------------------------------------------------
# Scanner
# ---------------------------------------------------------------------------

class Scanner:
    """Execute nmap scans and store results."""

    TIMEOUT = 600  # 10 minutes

    def __init__(self, config: Config, db: Database):
        self.config = config
        self.db = db
        self.scans_dir = config.resolve_path("output_dir")
        self.scans_dir.mkdir(parents=True, exist_ok=True)

    @staticmethod
    def _check_nmap() -> bool:
        return shutil.which("nmap") is not None

    @staticmethod
    def _is_root() -> bool:
        return os.geteuid() == 0

    def _generate_scan_id(self) -> str:
        now = datetime.now()
        ts = now.strftime("%Y%m%d-%H%M%S")
        h = hashlib.md5(f"{ts}{os.getpid()}".encode()).hexdigest()[:4]
        return f"{ts}-{h}"

    def _resolve_targets(self) -> str:
        targets = self.config.get("targets", "auto")
        if targets == "auto":
            subnets = detect_subnets()
            if not subnets:
                print("  [!] Could not auto-detect subnets. "
                      "Set targets in config.json.", file=sys.stderr)
                sys.exit(1)
            return " ".join(subnets)
        return targets

    def _build_args(self, profile_name: str) -> List[str]:
        profile = self.config.get(f"profiles.{profile_name}")
        if profile is None:
            print(f"  [!] Unknown profile: {profile_name}", file=sys.stderr)
            sys.exit(1)

        args_str = profile.get("args", "") if isinstance(profile, dict) else ""
        args = args_str.split()

        # Privilege adjustments
        if not self._is_root():
            # Replace SYN scan with TCP connect scan
            args = [a if a != "-sS" else "-sT" for a in args]
            # If -sV is present but no scan type, nmap defaults to -sS which
            # needs root — add -sT explicitly
            scan_types = {"-sS", "-sT", "-sU", "-sA", "-sW", "-sN", "-sF",
                          "-sX", "-sn"}
            if not any(a in scan_types for a in args) and "-sn" not in args:
                args.insert(0, "-sT")
            # Remove OS detection (requires root)
            args = [a for a in args if a != "-O"]

        return args

    def run(self, profile_name: Optional[str] = None,
            targets: Optional[str] = None) -> Optional[str]:
        """Run an nmap scan. Returns the scan ID or None on failure."""

        if not self._check_nmap():
            print("\n  [!] nmap is not installed.")
            print("      Install with: sudo apt install nmap\n")
            return None

        if profile_name is None:
            profile_name = self.config.get("default_profile", "quick")

        scan_id = self._generate_scan_id()
        xml_path = self.scans_dir / f"{scan_id}.xml"

        target_str = targets or self._resolve_targets()
        nmap_args = self._build_args(profile_name)

        cmd = ["nmap"] + nmap_args + ["-oX", str(xml_path)] + target_str.split()

        profile_desc = self.config.get(f"profiles.{profile_name}.description", profile_name)
        is_root = self._is_root()

        print(f"\n  Scan ID:   {scan_id}")
        print(f"  Profile:   {profile_name} — {profile_desc}")
        print(f"  Targets:   {target_str}")
        print(f"  Privilege: {'root (SYN scan)' if is_root else 'unprivileged (TCP connect)'}")
        print(f"  Command:   {' '.join(cmd)}")
        print()

        try:
            proc = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                timeout=self.TIMEOUT,
            )
        except subprocess.TimeoutExpired:
            print(f"  [!] Scan timed out after {self.TIMEOUT}s", file=sys.stderr)
            return None
        except PermissionError:
            print("  [!] Permission denied. Try running with sudo.", file=sys.stderr)
            return None

        if proc.returncode != 0 and not xml_path.exists():
            print(f"  [!] nmap exited with code {proc.returncode}", file=sys.stderr)
            if proc.stderr:
                for line in proc.stderr.strip().splitlines()[:5]:
                    print(f"      {line}", file=sys.stderr)
            return None

        # Parse results
        if not xml_path.exists():
            print("  [!] No XML output produced", file=sys.stderr)
            return None

        result = NmapXMLParser.parse_file(str(xml_path))
        timestamp = datetime.now().isoformat()

        # Store scan metadata
        self.db.insert_scan(
            scan_id=scan_id,
            timestamp=timestamp,
            targets=target_str,
            profile=profile_name,
            xml_path=str(xml_path),
            host_count=len(result.up_hosts),
            nmap_args=" ".join(cmd),
            duration=result.elapsed,
        )

        # Store host data
        for host in result.up_hosts:
            self.db.insert_host(
                scan_id=scan_id,
                ip=host.ip,
                mac=host.mac,
                vendor=host.vendor,
                hostname=host.hostname,
                os_name=host.os,
                open_ports=host.ports_json(),
                state=host.state,
            )

        self.db.update_scan_host_count(scan_id, len(result.up_hosts))

        # Print summary
        self._print_summary(result, scan_id)

        return scan_id

    def _print_summary(self, result: ScanResult, scan_id: str) -> None:
        print(f"  Scan complete: {scan_id}")
        print(f"  Duration:     {result.elapsed:.1f}s")
        print(f"  Hosts up:     {len(result.up_hosts)}/{len(result.hosts)}")
        print()

        if result.up_hosts:
            # Table header
            print(f"  {'IP':<18} {'Hostname':<25} {'MAC':<20} {'OS':<20} {'Open Ports'}")
            print(f"  {'─'*18} {'─'*25} {'─'*20} {'─'*20} {'─'*30}")

            for host in result.up_hosts:
                ip = host.ip or "?"
                hn = (host.hostname or "—")[:24]
                mac = (host.mac or "—")[:19]
                os_name = (host.os or "—")[:19]
                ports = host.port_summary() or "—"
                if len(ports) > 50:
                    ports = ports[:47] + "..."
                print(f"  {ip:<18} {hn:<25} {mac:<20} {os_name:<20} {ports}")

            print()


# ---------------------------------------------------------------------------
# Diff Engine
# ---------------------------------------------------------------------------

class DiffResult:
    """Structured diff between two scans."""

    def __init__(self):
        self.new_hosts: List[str] = []       # IPs added
        self.removed_hosts: List[str] = []   # IPs removed
        self.changed_hosts: List[Dict] = []  # {ip, changes: [...]}
        self.text: str = ""                  # Human-readable diff text
        self.has_changes: bool = False


class DiffEngine:
    """Compare two nmap scans using ndiff or pure-Python fallback."""

    @staticmethod
    def _has_ndiff() -> bool:
        return shutil.which("ndiff") is not None

    def diff(self, xml_a: str, xml_b: str,
             label_a: str = "Scan A", label_b: str = "Scan B") -> DiffResult:
        """Compare two scans. Tries ndiff first, falls back to Python."""
        if self._has_ndiff():
            return self._ndiff(xml_a, xml_b, label_a, label_b)
        return self._python_diff(xml_a, xml_b, label_a, label_b)

    def _ndiff(self, xml_a: str, xml_b: str,
               label_a: str, label_b: str) -> DiffResult:
        result = DiffResult()
        try:
            proc = subprocess.run(
                ["ndiff", xml_a, xml_b],
                capture_output=True, text=True, timeout=60,
            )
            output = proc.stdout.strip()
        except (FileNotFoundError, subprocess.TimeoutExpired):
            return self._python_diff(xml_a, xml_b, label_a, label_b)

        if not output or output.startswith("-Nmap"):
            # ndiff prints scan headers even with no changes —
            # check if there's anything beyond the headers
            lines = output.splitlines()
            meaningful = [l for l in lines
                          if l.strip() and not l.startswith("-Nmap")
                          and not l.startswith("+Nmap")]
            if not meaningful:
                result.text = "  No changes detected."
                return result

        result.has_changes = True
        result.text = f"  Diff: {label_a} → {label_b}\n"
        result.text += "  " + "─" * 60 + "\n"

        for line in output.splitlines():
            if line.startswith("+") and not line.startswith("+Nmap"):
                result.text += f"  \033[32m{line}\033[0m\n"  # green
            elif line.startswith("-") and not line.startswith("-Nmap"):
                result.text += f"  \033[31m{line}\033[0m\n"  # red
            else:
                result.text += f"  {line}\n"

        # Also parse for summary
        self._parse_ndiff_changes(output, result)
        return result

    @staticmethod
    def _parse_ndiff_changes(output: str, result: DiffResult) -> None:
        """Extract structured changes from ndiff text output."""
        current_host = None
        for line in output.splitlines():
            # New host line: +Host: 192.168.1.5 ...
            m = re.match(r"\+Host:\s+(\d+\.\d+\.\d+\.\d+)", line)
            if m:
                result.new_hosts.append(m.group(1))
                continue
            # Removed host
            m = re.match(r"-Host:\s+(\d+\.\d+\.\d+\.\d+)", line)
            if m:
                result.removed_hosts.append(m.group(1))
                continue
            # Host context
            m = re.match(r"\s*Host:\s+(\d+\.\d+\.\d+\.\d+)", line)
            if m:
                current_host = m.group(1)
                continue
            # Changed port
            if current_host and (line.startswith("+") or line.startswith("-")):
                result.changed_hosts.append({
                    "ip": current_host,
                    "change": line.strip(),
                })

    def _python_diff(self, xml_a: str, xml_b: str,
                     label_a: str, label_b: str) -> DiffResult:
        """Pure-Python diff by parsing both XMLs and comparing host/port data."""
        result = DiffResult()

        hosts_a = self._parse_to_dict(xml_a)
        hosts_b = self._parse_to_dict(xml_b)

        ips_a = set(hosts_a.keys())
        ips_b = set(hosts_b.keys())

        result.new_hosts = sorted(ips_b - ips_a)
        result.removed_hosts = sorted(ips_a - ips_b)
        common = sorted(ips_a & ips_b)

        lines = [f"  Diff: {label_a} → {label_b}"]
        lines.append("  " + "─" * 60)

        if result.new_hosts:
            result.has_changes = True
            lines.append("")
            lines.append("  \033[32mNew hosts:\033[0m")
            for ip in result.new_hosts:
                h = hosts_b[ip]
                ports = h.get("ports_str", "no open ports")
                lines.append(f"    \033[32m+ {ip:<18} {h.get('hostname', ''):<20} {ports}\033[0m")

        if result.removed_hosts:
            result.has_changes = True
            lines.append("")
            lines.append("  \033[31mRemoved hosts:\033[0m")
            for ip in result.removed_hosts:
                h = hosts_a[ip]
                ports = h.get("ports_str", "no open ports")
                lines.append(f"    \033[31m- {ip:<18} {h.get('hostname', ''):<20} {ports}\033[0m")

        # Check for port/service changes on common hosts
        changes_section = []
        for ip in common:
            ha = hosts_a[ip]
            hb = hosts_b[ip]

            ports_a = set(ha.get("port_set", set()))
            ports_b = set(hb.get("port_set", set()))

            new_ports = sorted(ports_b - ports_a)
            removed_ports = sorted(ports_a - ports_b)

            os_a = ha.get("os", "")
            os_b = hb.get("os", "")
            os_changed = os_a != os_b and (os_a or os_b)

            if new_ports or removed_ports or os_changed:
                result.has_changes = True
                changes_section.append(f"    {ip}:")
                result.changed_hosts.append({
                    "ip": ip,
                    "new_ports": new_ports,
                    "removed_ports": removed_ports,
                })

                for p in new_ports:
                    svc = hb.get("services", {}).get(p, "")
                    svc_str = f" ({svc})" if svc else ""
                    changes_section.append(
                        f"      \033[32m+ port {p}{svc_str}\033[0m"
                    )
                for p in removed_ports:
                    svc = ha.get("services", {}).get(p, "")
                    svc_str = f" ({svc})" if svc else ""
                    changes_section.append(
                        f"      \033[31m- port {p}{svc_str}\033[0m"
                    )
                if os_changed:
                    changes_section.append(
                        f"      \033[33m~ OS: {os_a or '?'} → {os_b or '?'}\033[0m"
                    )

        if changes_section:
            lines.append("")
            lines.append("  \033[33mChanged hosts:\033[0m")
            lines.extend(changes_section)

        if not result.has_changes:
            lines.append("")
            lines.append("  No changes detected.")

        result.text = "\n".join(lines)
        return result

    @staticmethod
    def _parse_to_dict(xml_path: str) -> Dict[str, Dict]:
        """Parse nmap XML into a dict keyed by IP."""
        hosts = {}
        try:
            scan = NmapXMLParser.parse_file(xml_path)
        except Exception:
            return hosts

        for h in scan.up_hosts:
            port_set = set()
            services = {}
            for p in h.ports:
                key = f"{p['port']}/{p['proto']}"
                port_set.add(key)
                services[key] = p.get("service", "")

            ports_str = ", ".join(sorted(port_set)) if port_set else "no open ports"

            hosts[h.ip] = {
                "hostname": h.hostname,
                "mac": h.mac,
                "vendor": h.vendor,
                "os": h.os,
                "port_set": port_set,
                "services": services,
                "ports_str": ports_str,
            }

        return hosts


# ---------------------------------------------------------------------------
# Report Generator
# ---------------------------------------------------------------------------

class ReportGenerator:
    """Generate text and HTML reports from scan data."""

    def __init__(self, config: Config, db: Database):
        self.config = config
        self.db = db
        self.reports_dir = config.resolve_path("report_dir")
        self.reports_dir.mkdir(parents=True, exist_ok=True)

    def generate(self, scan_id: str, fmt: str = "text",
                 diff_result: Optional[DiffResult] = None) -> str:
        """Generate a report. Returns the file path."""
        scan = self.db.get_scan(scan_id)
        if not scan:
            print(f"  [!] Scan not found: {scan_id}", file=sys.stderr)
            return ""

        hosts = self.db.get_scan_hosts(scan_id)

        if fmt == "html":
            return self._generate_html(scan, hosts, diff_result)
        return self._generate_text(scan, hosts, diff_result)

    def _generate_text(self, scan: sqlite3.Row, hosts: List[sqlite3.Row],
                       diff_result: Optional[DiffResult]) -> str:
        lines = []
        lines.append("=" * 70)
        lines.append(f"  NETMAP SCAN REPORT")
        lines.append("=" * 70)
        lines.append("")
        lines.append(f"  Scan ID:    {scan['id']}")
        lines.append(f"  Timestamp:  {scan['timestamp']}")
        lines.append(f"  Profile:    {scan['profile']}")
        lines.append(f"  Targets:    {scan['targets']}")
        lines.append(f"  Hosts up:   {scan['host_count']}")
        baseline = "Yes" if scan['is_baseline'] else "No"
        lines.append(f"  Baseline:   {baseline}")
        lines.append(f"  Duration:   {scan['duration']:.1f}s")
        lines.append("")
        lines.append("-" * 70)
        lines.append(f"  {'IP':<18} {'Hostname':<22} {'MAC':<20} {'OS':<15} {'Ports'}")
        lines.append("-" * 70)

        for h in hosts:
            ip = h['ip']
            hn = (h['hostname'] or "—")[:21]
            mac = (h['mac'] or "—")[:19]
            os_name = (h['os'] or "—")[:14]
            try:
                ports = json.loads(h['open_ports'])
                port_str = ", ".join(
                    f"{p['port']}/{p['proto']}" for p in ports
                ) or "—"
            except (json.JSONDecodeError, TypeError):
                port_str = "—"
            if len(port_str) > 40:
                port_str = port_str[:37] + "..."
            lines.append(f"  {ip:<18} {hn:<22} {mac:<20} {os_name:<15} {port_str}")

        lines.append("")

        if diff_result and diff_result.has_changes:
            # Strip ANSI codes for text file
            clean = re.sub(r"\033\[[0-9;]*m", "", diff_result.text)
            lines.append("=" * 70)
            lines.append("  CHANGES SINCE PREVIOUS SCAN")
            lines.append("=" * 70)
            lines.append(clean)

        lines.append("")
        lines.append(f"  Generated by netmap — {datetime.now().isoformat()}")
        lines.append("")

        content = "\n".join(lines)
        filepath = self.reports_dir / f"{scan['id']}-report.txt"
        with open(filepath, "w") as f:
            f.write(content)

        return str(filepath)

    def _generate_html(self, scan: sqlite3.Row, hosts: List[sqlite3.Row],
                       diff_result: Optional[DiffResult]) -> str:
        # Build host rows
        host_rows = ""
        for h in hosts:
            try:
                ports = json.loads(h['open_ports'])
                port_str = ", ".join(
                    f"{p['port']}/{p['proto']} ({p.get('service', '')})"
                    for p in ports
                ) or "—"
            except (json.JSONDecodeError, TypeError):
                port_str = "—"

            host_rows += f"""
            <tr>
                <td>{_esc(h['ip'])}</td>
                <td>{_esc(h['hostname'] or '—')}</td>
                <td>{_esc(h['mac'] or '—')}</td>
                <td>{_esc(h['vendor'] or '—')}</td>
                <td>{_esc(h['os'] or '—')}</td>
                <td class="ports">{_esc(port_str)}</td>
            </tr>"""

        # Build diff section
        diff_html = ""
        if diff_result and diff_result.has_changes:
            diff_lines = re.sub(r"\033\[[0-9;]*m", "", diff_result.text)
            diff_items = ""
            for line in diff_lines.splitlines():
                stripped = line.strip()
                if stripped.startswith("+"):
                    diff_items += f'<div class="added">{_esc(stripped)}</div>\n'
                elif stripped.startswith("-"):
                    diff_items += f'<div class="removed">{_esc(stripped)}</div>\n'
                elif stripped.startswith("~"):
                    diff_items += f'<div class="changed">{_esc(stripped)}</div>\n'
                elif stripped:
                    diff_items += f'<div>{_esc(stripped)}</div>\n'

            diff_html = f"""
            <h2>Changes</h2>
            <div class="diff-section">
                {diff_items}
            </div>"""

        baseline = "Yes" if scan['is_baseline'] else "No"

        html = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Netmap Report — {_esc(scan['id'])}</title>
<style>
    * {{ margin: 0; padding: 0; box-sizing: border-box; }}
    body {{
        font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, monospace;
        background: #0d1117; color: #c9d1d9; padding: 2rem;
        max-width: 1200px; margin: 0 auto;
    }}
    h1 {{ color: #58a6ff; margin-bottom: 0.5rem; font-size: 1.5rem; }}
    h2 {{ color: #58a6ff; margin: 1.5rem 0 0.75rem; font-size: 1.2rem; }}
    .meta {{ background: #161b22; border: 1px solid #30363d; border-radius: 6px;
             padding: 1rem; margin: 1rem 0; }}
    .meta span {{ display: inline-block; min-width: 200px; margin: 0.25rem 1rem 0.25rem 0; }}
    .meta .label {{ color: #8b949e; }}
    table {{ width: 100%; border-collapse: collapse; margin: 1rem 0; }}
    th {{ background: #161b22; color: #58a6ff; text-align: left;
         padding: 0.5rem 0.75rem; border-bottom: 2px solid #30363d; }}
    td {{ padding: 0.5rem 0.75rem; border-bottom: 1px solid #21262d; }}
    tr:hover {{ background: #161b22; }}
    .ports {{ font-size: 0.85rem; color: #8b949e; max-width: 300px; word-break: break-all; }}
    .diff-section {{ background: #161b22; border: 1px solid #30363d;
                     border-radius: 6px; padding: 1rem; font-family: monospace;
                     font-size: 0.9rem; white-space: pre-wrap; }}
    .added {{ color: #3fb950; }}
    .removed {{ color: #f85149; }}
    .changed {{ color: #d29922; }}
    .footer {{ margin-top: 2rem; color: #484f58; font-size: 0.85rem; }}
</style>
</head>
<body>
<h1>Netmap Scan Report</h1>
<div class="meta">
    <span><span class="label">Scan ID:</span> {_esc(scan['id'])}</span>
    <span><span class="label">Time:</span> {_esc(scan['timestamp'])}</span>
    <span><span class="label">Profile:</span> {_esc(scan['profile'])}</span><br>
    <span><span class="label">Targets:</span> {_esc(scan['targets'])}</span>
    <span><span class="label">Hosts:</span> {scan['host_count']}</span>
    <span><span class="label">Baseline:</span> {baseline}</span>
    <span><span class="label">Duration:</span> {scan['duration']:.1f}s</span>
</div>

<h2>Discovered Hosts</h2>
<table>
    <thead>
        <tr>
            <th>IP Address</th>
            <th>Hostname</th>
            <th>MAC</th>
            <th>Vendor</th>
            <th>OS</th>
            <th>Open Ports</th>
        </tr>
    </thead>
    <tbody>
        {host_rows or '<tr><td colspan="6" style="text-align:center;color:#8b949e">No hosts discovered</td></tr>'}
    </tbody>
</table>

{diff_html}

<div class="footer">
    Generated by netmap &mdash; {datetime.now().isoformat()}
</div>
</body>
</html>"""

        filepath = self.reports_dir / f"{scan['id']}-report.html"
        with open(filepath, "w") as f:
            f.write(html)

        return str(filepath)


def _esc(s: str) -> str:
    """Escape HTML special characters."""
    return (str(s)
            .replace("&", "&amp;")
            .replace("<", "&lt;")
            .replace(">", "&gt;")
            .replace('"', "&quot;"))


# ---------------------------------------------------------------------------
# CLI Handlers
# ---------------------------------------------------------------------------

def cmd_scan(args: argparse.Namespace, config: Config, db: Database) -> None:
    """Run an nmap scan, store results, optionally diff against previous."""
    scanner = Scanner(config, db)
    previous = db.get_latest_scan()

    scan_id = scanner.run(
        profile_name=args.profile,
        targets=args.targets if hasattr(args, "targets") and args.targets else None,
    )

    if scan_id is None:
        sys.exit(1)

    # Auto-diff against previous scan
    if config.get("auto_diff", True) and previous:
        current = db.get_scan(scan_id)
        if current:
            print("  Comparing with previous scan...")
            engine = DiffEngine()
            diff = engine.diff(
                previous["xml_path"], current["xml_path"],
                label_a=f"Previous ({previous['id']})",
                label_b=f"Current ({scan_id})",
            )
            print(diff.text)
            print()


def cmd_history(args: argparse.Namespace, config: Config, db: Database) -> None:
    """List past scans."""
    scans = db.list_scans(limit=getattr(args, "limit", 50))
    if not scans:
        print("\n  No scans recorded yet. Run: sudo python3 netmap.py scan\n")
        return

    print(f"\n  {'#':<4} {'Scan ID':<24} {'Timestamp':<22} {'Profile':<8} "
          f"{'Hosts':<6} {'Targets':<22} {'Base'}")
    print(f"  {'─'*4} {'─'*24} {'─'*22} {'─'*8} {'─'*6} {'─'*22} {'─'*4}")

    for i, s in enumerate(reversed(scans), 1):
        base = " *" if s["is_baseline"] else ""
        targets = s["targets"]
        if len(targets) > 21:
            targets = targets[:18] + "..."
        print(f"  {i:<4} {s['id']:<24} {s['timestamp'][:19]:<22} "
              f"{s['profile']:<8} {s['host_count']:<6} {targets:<22}{base}")

    print(f"\n  Total: {len(scans)} scan(s)\n")


def cmd_diff(args: argparse.Namespace, config: Config, db: Database) -> None:
    """Compare two scans."""
    scan_a = db.resolve_scan_ref(args.scan_a)
    scan_b = db.resolve_scan_ref(args.scan_b)

    if not scan_a:
        print(f"  [!] Scan not found: {args.scan_a}", file=sys.stderr)
        sys.exit(1)
    if not scan_b:
        print(f"  [!] Scan not found: {args.scan_b}", file=sys.stderr)
        sys.exit(1)

    print(f"\n  Comparing: {scan_a['id']} → {scan_b['id']}\n")

    engine = DiffEngine()
    diff = engine.diff(
        scan_a["xml_path"], scan_b["xml_path"],
        label_a=scan_a["id"], label_b=scan_b["id"],
    )
    print(diff.text)
    print()


def cmd_baseline(args: argparse.Namespace, config: Config, db: Database) -> None:
    """Manage the baseline scan."""
    action = args.action

    if action == "set":
        scan = db.get_latest_scan()
        if not scan:
            print("\n  [!] No scans recorded. Run a scan first.\n", file=sys.stderr)
            sys.exit(1)
        db.set_baseline(scan["id"])
        print(f"\n  Baseline set to: {scan['id']}")
        print(f"  Timestamp:       {scan['timestamp']}")
        print(f"  Hosts:           {scan['host_count']}\n")

    elif action == "show":
        baseline = db.get_baseline()
        if not baseline:
            print("\n  No baseline set. Run: python3 netmap.py baseline set\n")
            return
        print(f"\n  Current baseline:")
        print(f"  Scan ID:    {baseline['id']}")
        print(f"  Timestamp:  {baseline['timestamp']}")
        print(f"  Profile:    {baseline['profile']}")
        print(f"  Targets:    {baseline['targets']}")
        print(f"  Hosts:      {baseline['host_count']}\n")

    elif action == "compare":
        baseline = db.get_baseline()
        if not baseline:
            print("\n  [!] No baseline set. Run: python3 netmap.py baseline set\n",
                  file=sys.stderr)
            sys.exit(1)
        latest = db.get_latest_scan()
        if not latest:
            print("\n  [!] No scans to compare.\n", file=sys.stderr)
            sys.exit(1)
        if latest["id"] == baseline["id"]:
            print("\n  Latest scan IS the baseline. Run another scan first.\n")
            return

        print(f"\n  Comparing baseline ({baseline['id']}) → latest ({latest['id']})\n")
        engine = DiffEngine()
        diff = engine.diff(
            baseline["xml_path"], latest["xml_path"],
            label_a=f"Baseline ({baseline['id']})",
            label_b=f"Latest ({latest['id']})",
        )
        print(diff.text)
        print()


def cmd_report(args: argparse.Namespace, config: Config, db: Database) -> None:
    """Generate a report for the latest scan."""
    scan_id = args.scan if hasattr(args, "scan") and args.scan else None

    if scan_id:
        scan = db.resolve_scan_ref(scan_id)
        if not scan:
            print(f"  [!] Scan not found: {scan_id}", file=sys.stderr)
            sys.exit(1)
        scan_id = scan["id"]
    else:
        latest = db.get_latest_scan()
        if not latest:
            print("\n  [!] No scans recorded.\n", file=sys.stderr)
            sys.exit(1)
        scan_id = latest["id"]

    # Optionally get diff for report
    diff_result = None
    prev = db.get_previous_scan()
    if prev and prev["id"] != scan_id:
        current = db.get_scan(scan_id)
        if current:
            engine = DiffEngine()
            diff_result = engine.diff(
                prev["xml_path"], current["xml_path"],
                label_a=prev["id"], label_b=scan_id,
            )

    gen = ReportGenerator(config, db)
    fmt = getattr(args, "format", "text") or "text"
    filepath = gen.generate(scan_id, fmt=fmt, diff_result=diff_result)

    if filepath:
        print(f"\n  Report generated: {filepath}\n")
    else:
        print("\n  [!] Failed to generate report.\n", file=sys.stderr)


def cmd_config(args: argparse.Namespace, config: Config, db: Database) -> None:
    """Show or modify configuration."""
    if getattr(args, "auto_detect", False):
        subnets = detect_subnets()
        if subnets:
            print(f"\n  Detected subnets:")
            for s in subnets:
                print(f"    {s}")
            target_str = " ".join(subnets)
            config.set("targets", target_str)
            print(f"\n  Updated config: targets = {target_str}\n")
        else:
            print("\n  [!] Could not detect any subnets.\n", file=sys.stderr)
        return

    if getattr(args, "set_value", None):
        kv = args.set_value
        if "=" not in kv:
            print("  [!] Use format: --set key=value", file=sys.stderr)
            sys.exit(1)
        key, value = kv.split("=", 1)
        config.set(key.strip(), value.strip())
        print(f"\n  Set {key.strip()} = {config.get(key.strip())}\n")
        return

    # Show current config
    print(f"\n  Configuration ({config.path}):\n")
    print(json.dumps(config.data, indent=4))

    # Show resolved targets
    targets = config.get("targets")
    if targets == "auto":
        subnets = detect_subnets()
        if subnets:
            print(f"\n  Auto-detected targets: {' '.join(subnets)}")
        else:
            print("\n  [!] Auto-detect: no subnets found")

    print()


# ---------------------------------------------------------------------------
# CLI Parser
# ---------------------------------------------------------------------------

def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="netmap",
        description="Local Network Mapping & Change Detection Tool",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=textwrap.dedent("""\
            Examples:
              sudo python3 netmap.py scan                  # Quick scan, auto-detect subnet
              sudo python3 netmap.py scan --profile full   # Full scan (all ports + OS)
              python3 netmap.py history                     # List past scans
              python3 netmap.py diff -1 -2                 # Compare last two scans
              python3 netmap.py baseline set                # Mark latest scan as baseline
              python3 netmap.py baseline compare            # Diff latest vs baseline
              python3 netmap.py report --format html        # Generate HTML report
              python3 netmap.py config --auto-detect        # Detect local subnets
        """),
    )

    sub = parser.add_subparsers(dest="command", help="Available commands")

    # scan
    p_scan = sub.add_parser("scan", help="Run an nmap scan")
    p_scan.add_argument(
        "--profile", "-p", default=None,
        help="Scan profile (quick, full, ping). Default: from config",
    )
    p_scan.add_argument(
        "--targets", "-t", default=None,
        help="Override scan targets (e.g. '192.168.1.0/24')",
    )

    # history
    p_hist = sub.add_parser("history", help="List past scans")
    p_hist.add_argument(
        "--limit", "-l", type=int, default=50,
        help="Maximum number of scans to show (default: 50)",
    )

    # diff
    p_diff = sub.add_parser("diff", help="Compare two scans")
    p_diff.add_argument(
        "scan_a", help="First scan (ID or index, e.g. -2 for second-to-last)",
    )
    p_diff.add_argument(
        "scan_b", help="Second scan (ID or index, e.g. -1 for latest)",
    )

    # baseline
    p_base = sub.add_parser("baseline", help="Manage baseline scan")
    p_base.add_argument(
        "action", choices=["set", "show", "compare"],
        help="set: mark latest as baseline, show: display baseline, "
             "compare: diff latest vs baseline",
    )

    # report
    p_report = sub.add_parser("report", help="Generate a scan report")
    p_report.add_argument(
        "--format", "-f", choices=["text", "html"], default="text",
        help="Report format (default: text)",
    )
    p_report.add_argument(
        "--scan", "-s", default=None,
        help="Scan ID or index (default: latest)",
    )

    # config
    p_config = sub.add_parser("config", help="Show or modify configuration")
    p_config.add_argument(
        "--auto-detect", action="store_true",
        help="Detect local subnets and update config",
    )
    p_config.add_argument(
        "--set", dest="set_value", default=None,
        help="Set a config value (e.g. --set targets=192.168.1.0/24)",
    )

    return parser


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------

HANDLERS = {
    "scan": cmd_scan,
    "history": cmd_history,
    "diff": cmd_diff,
    "baseline": cmd_baseline,
    "report": cmd_report,
    "config": cmd_config,
}


def main() -> None:
    parser = build_parser()
    args = parser.parse_args()

    if not args.command:
        parser.print_help()
        sys.exit(0)

    config = Config()
    db_path = config.resolve_path("database")
    db = Database(db_path)

    try:
        handler = HANDLERS.get(args.command)
        if handler:
            handler(args, config, db)
        else:
            parser.print_help()
    finally:
        db.close()


if __name__ == "__main__":
    main()
