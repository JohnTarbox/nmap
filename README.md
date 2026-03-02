# netmap — Local Network Mapping & Change Detection

A Python CLI tool that automates nmap scanning, stores results over time, and highlights what changed between scans.

## Requirements

- Python 3.8+ (standard library only — no pip installs)
- nmap: `sudo apt install nmap`
- Root/sudo for SYN scans and OS detection (auto-falls-back to TCP connect scan without root)

## Quick Start

```bash
# 1. Install nmap if needed
sudo apt install nmap

# 2. Run your first scan (auto-detects local subnet)
sudo python3 netmap.py scan

# 3. View scan history
python3 netmap.py history

# 4. Set a baseline for future comparisons
python3 netmap.py baseline set

# 5. Run another scan later — changes auto-display
sudo python3 netmap.py scan

# 6. Generate an HTML report
python3 netmap.py report --format html
```

## Commands

### `scan` — Run a network scan

```bash
sudo python3 netmap.py scan                    # Quick scan (default profile)
sudo python3 netmap.py scan --profile full     # Full scan (all ports + OS)
sudo python3 netmap.py scan --profile ping     # Host discovery only
sudo python3 netmap.py scan -t 192.168.1.0/24  # Override target network
```

After each scan, if `auto_diff` is enabled (default), the tool automatically compares against the previous scan and highlights changes.

### `history` — List past scans

```bash
python3 netmap.py history            # Show last 50 scans
python3 netmap.py history --limit 10 # Show last 10
```

### `diff` — Compare two scans

```bash
python3 netmap.py diff -1 -2                    # Latest vs second-to-latest
python3 netmap.py diff 20250302-143022-a1b2 -1  # Specific scan vs latest
```

Scan references can be:
- **Negative index**: `-1` (latest), `-2` (second-to-latest), etc.
- **Positive index**: `1` (first ever), `2` (second ever), etc.
- **Scan ID**: the full ID like `20250302-143022-a1b2`

### `baseline` — Manage baseline scan

```bash
python3 netmap.py baseline set      # Mark latest scan as baseline
python3 netmap.py baseline show     # Display current baseline details
python3 netmap.py baseline compare  # Diff latest scan vs baseline
```

### `report` — Generate reports

```bash
python3 netmap.py report                # Text report for latest scan
python3 netmap.py report --format html  # HTML report (self-contained, inline CSS)
python3 netmap.py report --scan -2      # Report for a specific scan
```

HTML reports are self-contained with inline CSS — no external dependencies. Open directly in any browser.

### `config` — View/edit configuration

```bash
python3 netmap.py config                          # Show current config
python3 netmap.py config --auto-detect            # Detect local subnets
python3 netmap.py config --set targets=192.168.1.0/24  # Set a value
python3 netmap.py config --set default_profile=full    # Change default profile
```

## Scan Profiles

| Profile | nmap Arguments | Use Case |
|---------|---------------|----------|
| **quick** | `-sV --top-ports 100 -T4` | Fast daily scans (~30s for /24) |
| **full** | `-sV -sC -O -p- -T4` | Complete audit (all 65535 ports + OS + scripts) |
| **ping** | `-sn` | Quick host discovery, no port scanning |

## Privilege Handling

| With sudo | Without sudo |
|-----------|-------------|
| SYN scan (`-sS`) — stealthier, faster | TCP connect scan (`-sT`) — noisier but works |
| OS detection (`-O`) enabled | OS detection disabled |
| All features available | Version detection still works |

## File Layout

```
nmap/
├── netmap.py     # CLI tool (single file, ~900 lines)
├── config.json   # User-editable configuration
├── netmap.db     # SQLite metadata (auto-created)
├── scans/        # Raw nmap XML output (auto-created)
├── reports/      # Generated text/HTML reports (auto-created)
└── README.md     # This file
```

## Change Detection

The tool uses two strategies for comparing scans:

1. **ndiff** (preferred): Uses nmap's built-in `ndiff` tool for precise XML-aware diffing
2. **Python fallback**: If ndiff isn't installed, parses both XML files and compares host/port data directly

Changes are color-coded in terminal output:
- **Green**: New hosts or ports
- **Red**: Removed hosts or ports
- **Orange/Yellow**: Changed services or OS fingerprints

## Configuration Reference

`config.json` fields:

| Key | Default | Description |
|-----|---------|-------------|
| `targets` | `"auto"` | Scan targets — `"auto"` detects local subnets, or set a CIDR like `"192.168.1.0/24"` |
| `default_profile` | `"quick"` | Default scan profile |
| `profiles` | *(3 built-in)* | Scan profile definitions with nmap arguments |
| `auto_diff` | `true` | Auto-compare against previous scan after each new scan |
| `output_dir` | `"scans"` | Directory for nmap XML output files |
| `report_dir` | `"reports"` | Directory for generated reports |
| `database` | `"netmap.db"` | SQLite database filename |
