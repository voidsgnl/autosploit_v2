<div align="center">

# 🔐 AutoSploit v2

### Authorized reconnaissance, intelligent matching, and evidence-based verification

[![Python](https://img.shields.io/badge/Python-3.11+-3776AB?logo=python&logoColor=white)](pyproject.toml)
[![Nmap](https://img.shields.io/badge/Nmap-required-2F7D32)](https://nmap.org/)
[![Metasploit](https://img.shields.io/badge/Metasploit-optional-1F4E79)](https://www.metasploit.com/)
[![Stars](https://img.shields.io/github/stars/voidsgnl/autosploit_v2?style=social)](https://github.com/voidsgnl/autosploit_v2/stargazers)

**Discover → Correlate → Match → Verify → Report**

[Quick Start](#-quick-start) · [Features](#-features) · [Usage](#-usage) · [Pipeline](#-pipeline) · [Testing](#-testing)

</div>

---

> [!CAUTION]
> **Authorized use only.** Run this tool exclusively against systems you own or are explicitly approved to assess. Live verification and exploitation may affect availability, integrity, and security monitoring.

AutoSploit v2 discovers network services, correlates service and threat-intelligence clues, ranks Metasploit modules, and produces structured verification reports for controlled security assessments.

## ✨ Features

<table>
<tr>
<td width="50%">

### 🔎 Discovery

- IP, hostname, CIDR, and target-file inputs
- Iterative Nmap service and NSE discovery
- Banners, CPEs, OS clues, and open ports
- Configurable CIDR expansion limits

</td>
<td width="50%">

### 🧠 Intelligence

- NVD 2.0 lookup by observed CVE and precise product/version CPE
- NVD affected-version range correlation
- Product, version, CPE, and CVE correlation
- TTL-based local NVD caching

</td>
</tr>
<tr>
<td>

### 🎯 Candidate Matching

- Strict Metasploit module ranking
- Score filtering and per-service limits
- Module prerequisites and match reasons
- Evidence-aware candidate selection

</td>
<td>

### 🛡️ Verification

- Safe `--dry-run` fallback analysis
- Metasploit `check` support
- Interactive or `-y` authorization
- JSON session data and analyst-ready PDF reports

</td>
</tr>
</table>

## 📦 Requirements

- Python 3.11+
- Nmap
- Metasploit Framework for live verification
- Linux or a Linux-compatible environment
- `sudo` for operations that require elevated privileges
- Optional NVD API key

## 🚀 Quick Start

### Install

The installer creates `.venv`, installs dependencies, creates `.env`, and enables the launcher scripts:

```bash
chmod +x install.sh
./install.sh
```

Or install manually:

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
python -m pip install --no-build-isolation --no-deps -e .
cp .env.example .env
```

### Configure optional API keys

```dotenv
# .env
NVD_API_KEY=your_nvd_key
```

`.env` is excluded by `.gitignore` and should never be committed.

### Run a safe dry-run

```bash
sudo ./start.sh -t 127.0.0.1 --dry-run
```

The launcher loads `.env`, uses `.venv/bin/python` when available, and re-launches with `sudo` when required.

## 💻 Usage

### Target a single host

```bash
sudo ./start.sh -t 192.168.1.10 --dry-run
```

### Choose scan depth

```bash
# Faster discovery across the 100 most common TCP ports
sudo ./start.sh -t 192.168.1.10 --scan-profile quick --dry-run

# Broader discovery across all TCP ports, with longer Nmap timeouts
sudo ./start.sh -t 192.168.1.10 --scan-profile thorough --dry-run
```

The default `standard` profile scans Nmap's top 1000 TCP ports. An explicit
`--ports` value overrides the profile's port scope. Thorough scans can take
substantially longer, especially across filtered networks.

Add `--udp-scan` to also scan Nmap's top 50 UDP ports and identify UDP service
versions. UDP scans are slower and may report `open|filtered` when the target
does not return a response.

Service probing uses version detection, Nmap's default scripts, OS fingerprinting,
and scoped follow-up scripts. Add `--aggressive-scan` to use Nmap's `-A` mode,
which also enables traceroute.

### Opt in to targeted vulnerability probes

```bash
sudo ./start.sh -t 192.168.1.10 --vuln-checks
```

`--vuln-checks` enables a limited allowlist of service-specific Nmap NSE checks
when the scan identifies a matching product. These checks send active probes,
including when `--dry-run` is set (that flag controls Metasploit verification and
execution). AutoSploit reports when no check matched or when a target was
skipped; it does not run Nmap's broad `vuln` script category.

### Scan a CIDR range

```bash
sudo ./start.sh -t 192.168.1.0/28 --max-hosts 16 --dry-run -y
```

### Use a target file

```text
# targets.txt
192.168.1.10
lab.example.local
192.168.1.0/28
```

```bash
sudo ./start.sh -T targets.txt --dry-run -y
```

### Use a module list

```text
# modules.txt
exploit/multi/http/apache_normalize_path_rce
exploit/linux/ssh/example
```

```bash
sudo ./start.sh \
  -t 192.168.1.10 \
  --modules-file modules.txt \
  --dry-run \
  -y
```

### Live Metasploit verification

```bash
sudo ./start.sh \
  -t 192.168.1.10 \
  --workspace lab_assessment \
  --lhost 192.168.1.5 \
  --lport 4444 \
  --report-dir ./reports
```

Remove `--dry-run` only after confirming authorization and reviewing the selected modules.
After a separately approved exploit opens a session, AutoSploit attempts the
post-session commands from the workflow (`sysinfo`, `getuid`, `ipconfig`,
`hashdump`, and `post/multi/recon/local_exploit_suggester`) in the same
Metasploit process. Commands that do not apply to the session type or target OS
may report an error; Metasploit output is included in the session report.

## 🧭 Command Reference

| Option | Description |
|:--|:--|
| `-t, --target` | IP, hostname, comma-separated targets, or CIDR range |
| `-T, --targets-file` | File containing targets; `#` lines are comments |
| `-p, --ports` | Ports or ranges to scan; defaults to Nmap's top 1000 |
| `--scan-profile` | Nmap depth: `quick` (top 100), `standard` (top 1000), or `thorough` (all TCP ports with longer timeouts) |
| `--udp-scan` | Also scan and identify Nmap's top 50 UDP ports; this can take several minutes |
| `--aggressive-scan` | Use Nmap `-A` during service probing, including default scripts and traceroute |
| `--vuln-checks` | Opt in to allowlisted service-specific Nmap vulnerability probes |
| `--os-detection` | Run Nmap OS fingerprinting (default) |
| `--no-os-detection` | Skip Nmap OS fingerprinting |
| `--max-hosts` | Maximum CIDR hosts to expand; default `4096` |
| `--modules-file` | Metasploit module paths, one per line |
| `--msf-path` | Explicit `msfconsole` binary path |
| `--ruby-exec` | Run `msfconsole` through Ruby |
| `--sudo` | Prefix Metasploit invocations with `sudo -n` |
| `--workspace` | Metasploit workspace; default `default` |
| `--lhost` | Local listener IP |
| `--lport` | Local listener port; default `4444` |
| `--msf-option NAME=VALUE` | Set an additional Metasploit module option; repeat for multiple options |
| `--msf-module-option MODULE:NAME=VALUE` | Set an option for one Metasploit module only |
| `--msf-auxiliary-checks` | Opt in to targeted SMB, RDP, and SMTP Metasploit checks |
| `--max-candidates-per-service` | Maximum ranked candidates; default `5` |
| `--min-score` | Minimum candidate score; default `1.0` |
| `--dry-run` | Skip live checks and exploitation |
| `-y, --yes` | Auto-approve authorized verification prompts |
| `--report-dir` | Session JSON output directory |
| `--config` | JSON configuration file |

Display the complete built-in help:

```bash
./start.sh --help
```

## 🔄 Pipeline

```mermaid
flowchart LR
    A[Target Resolution] --> B[Nmap Discovery]
    B --> C[NVD Enrichment]
    C --> D[MSF Search by CVE and Product]
    D --> E[Strict Module Matching]
    E --> F[Check / Evidence Fallback]
    F --> G[Authorization Gate]
    G --> H[Configure RHOSTS / LHOST / Payload]
    H --> I[Authorized Execution and Post-Session Checks]
    I --> J[JSON and PDF Session Reports]
```

## 📊 Session Reports

Each run writes a machine-readable `report_*.json` and a formatted
`report_*.pdf` for analyst review.

- **Default:** `./reports/<workspace>` inside the project, so reports remain visible when runs use `sudo`
- **XDG state:** set `XDG_STATE_HOME` to use a custom state root
- **Custom:** `--report-dir ./reports`
- **PDF sections:** run summary, host reachability, discovered services, ranked module candidates,
  verification verdicts, authorized execution results, and run notes
- **JSON contents:** full targets, clues, candidates, verdicts, executions, and errors
- **PDF support:** installed with the standard Python dependencies (`reportlab`)

Generated `reports/` output is excluded by `.gitignore`.

## ⚙️ Configuration

The default settings live in [config/defaults.json](config/defaults.json).

Metasploit module options can be supplied globally with repeated
`--msf-option NAME=VALUE` flags or the `msf_options` object, and per-module with
`--msf-module-option MODULE:NAME=VALUE` or the `msf_module_options` object in
`config/defaults.json`. Per-module values override global values. Before matching,
AutoSploit uses Metasploit's native `search cve:... type:exploit`,
`search name:... type:exploit platform:...`, and `search type:exploit platform:...`
queries based on discovered CVEs, products, and OS fingerprints, then adds those
results to its local module inventory. The strict matcher ranks those platform
results against the discovered service evidence. During verification and
authorized execution, it sets `RHOSTS`/`RPORT`, selects the route's local address
for `LHOST`, and chooses a compatible reverse TCP payload from the target's OS
and architecture clues when Metasploit exposes one. Explicit `LHOST`, `PAYLOAD`,
and module options override these automatic choices. Metasploit search's `Check`
column is retained; modules marked `No` go directly to evidence-based fallback
instead of relying on an unsupported `check` command.
Required options that have neither a Metasploit default nor a configured value
are requested interactively with their Metasploit descriptions before the
check. Leaving a value blank skips the check; non-interactive runs report the
missing options instead. Prompted values are kept for the current process and
redacted from saved Metasploit output.

For example, the installed Barracuda SMTP exploit requires a recipient address
(`MAILTO`) without a default. Supply the address for your authorized test target:

```bash
./start.sh -t 192.0.2.10 \
  --msf-module-option exploit/linux/smtp/barracuda_esg_spreadsheet_rce:MAILTO=recipient@example.test
```

Other SMTP modules can require `MAILFROM` as well. Modules that define defaults,
such as Exim's `root@localhost` and `postmaster@localhost`, use those defaults
without extra configuration.

Targeted Metasploit auxiliary checks are opt-in with `--msf-auxiliary-checks`.
They run only the SMB MS17-010 check, the RDP BlueKeep scan action, and SMTP
NTLM-domain extraction when matching services were discovered. The BlueKeep
action is explicitly set to `Scan`; enumeration and login modules are not run.
The SMB check connects to `IPC$`; Metasploit marks its side effects unknown, so
enable this flag only for targets covered by your authorization.

```bash
sudo ./start.sh \
  -t 127.0.0.1 \
  --config config/defaults.json \
  --dry-run
```

CLI arguments override resolved configuration values.

## 🧪 Testing

<details>
<summary><strong>Run with pytest</strong></summary>

```bash
python -m pytest -v
```

</details>

<details>
<summary><strong>Run with unittest discovery</strong></summary>

```bash
python -m unittest discover -s tests -v
```

</details>

---

<div align="center">

Built for controlled security assessments and authorized testing.

</div>
