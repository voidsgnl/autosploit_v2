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
- Per-service CVE applicability assessments separate from module candidates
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

Use `config/msf_options.example.json` as a template for Metasploit verification or
exploit settings. Copy the values you need into your selected config file. Global
`msf_options` apply broadly; `msf_module_options["*"]` supplies shared defaults,
and a module-specific entry overrides them. Supported placeholders are
`{{TARGET_IP}}`, `{{TARGET_PORT}}`, `{{LHOST}}`, and `{{LPORT}}`. Empty example
values are ignored. Credentials and payload choices should be supplied explicitly.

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

Add `--time-budget MINUTES` to cap Nmap assessment time. If the budget expires,
remaining deep probes and follow-ups are skipped and recorded in the report's
coverage section. The default `0` leaves the scan-profile timeouts unchanged.

Use `--resume-report report_<run-id>.json` to reuse hosts and open services from a
saved report, skip initial port discovery, and continue service probing, matching,
and reporting. The saved targets pass through the normal authorization gate. If
targets are also supplied, they must match the report exactly.

Add `--udp-scan` to also scan Nmap's top 50 UDP ports and identify UDP service
versions. UDP scans are slower and may report `open|filtered` when the target
does not return a response.

Service probing uses version detection, Nmap's default scripts, OS fingerprinting,
and scoped follow-up scripts. Add `--aggressive-scan` to use Nmap's `-A` mode,
which also enables traceroute.

Ubuntu package/banner evidence can supplement Nmap OS fingerprinting; generic SSH
banners alone do not identify Linux. Versioned OS CPEs are queried separately for
host-level CVE findings, so they are not attributed to an unrelated service port.
The report's coverage distinguishes targeted checks that were not requested,
not applicable to identified services, completed, or skipped/incomplete. A missing
local Metasploit module is reported separately and does not mean the host is clear.

### HTTP response sampling

```bash
sudo ./start.sh -t 192.168.1.10 --http-sampling --dry-run
```

`--http-sampling` sends two bounded requests to discovered web services and records
status, redirect, WAF/CDN, and rate-limit evidence. Use `--origin-url` only for an
explicitly authorized origin or test environment:

```bash
sudo ./start.sh -t 192.168.1.10 --http-sampling --origin-url https://192.168.1.10:8443/
```

The origin URL must use HTTP or HTTPS and its host must match the authorized target
scope. Credentials and URL fragments are rejected.

Optional specialist adapters can preserve their runtime and coverage in the JSON
and PDF reports:

```bash
sudo ./start.sh -t 192.168.1.10 --dry-run --zap-path /path/to/zap-baseline.py
sudo ./start.sh -t 192.168.1.10 --dry-run --greenbone-path /usr/bin/gvm-cli
```

### Opt in to targeted vulnerability probes

```bash
sudo ./start.sh -t 192.168.1.10 --vuln-checks
```

`--vuln-checks` enables a limited allowlist of service-specific Nmap NSE checks
when the scan identifies a matching product. These checks send active probes,
including when `--dry-run` is set (that flag controls Metasploit verification and
execution). AutoSploit reports when no check matched or when a target was
skipped; it does not run Nmap's broad `vuln` script category.

### Update and use local CVE data

Install cve-bin-tool separately, refresh its local data when convenient, then
opt in to offline enrichment during a scan:

```bash
./.venv/bin/python -m pip install cve-bin-tool
./start.sh --update-cve-db
sudo ./start.sh -t 192.168.1.10 --dry-run
```

The update command refreshes cve-bin-tool's own local vulnerability database.
After an initialized local database is present, scans automatically query it offline
for precise versioned application and OS CPEs. Matching CVEs and their sources are
added to AutoSploit's report and used when matching CVE references in installed
Metasploit modules. `--use-cve-bin-tool` forces the lookup even when no initialized
cache is detected. These database matches are unconfirmed leads, not proof that a
CVE is exploitable or unaffected by a vendor backport. The update does not add
modules to Metasploit. Use `--cve-bin-tool-path` if the executable is not on `PATH`.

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

Exploit execution is a separate opt-in action. By default, the tool reports
verification results and candidate options without executing modules. Add
`--verify` to run live Metasploit check methods. Add `--exploit` as well to enable
the separate interactive exploit authorization gate; `--yes` does not
automatically approve exploitation. `--exploit` requires `--verify`.

## 🧭 Command Reference

| Short | Long option | Description |
|:--|:--|:--|
| `-t` | `--target` | IP, hostname, comma-separated targets, or CIDR range |
| `-T` | `--targets-file` | File containing targets; `#` lines are comments |
| `-m` | `--max-hosts` | Maximum CIDR hosts to expand; default `4096` |
| `-p` | `--ports` | Ports or ranges to scan; defaults to Nmap's top 1000 |
| `-P` | `--scan-profile` | Nmap depth: `quick` (top 100), `standard` (top 1000), or `thorough` (all TCP ports with longer timeouts) |
| `-B` | `--time-budget` | Optional assessment time budget in minutes |
| `-R` | `--resume-report` | Resume service probing from a prior JSON report |
| `-V` | `--vuln-checks` | Opt in to allowlisted service-specific Nmap vulnerability probes |
| `-O` | `--os-detection` | Run Nmap OS fingerprinting (default) |
| `-N` | `--no-os-detection` | Skip Nmap OS fingerprinting |
| `-u` | `--udp-scan` | Also scan and identify Nmap's top 50 UDP ports; this can take several minutes |
| `-A` | `--aggressive-scan` | Use Nmap `-A` during service probing, including default scripts and traceroute |
| `-H` | `--http-sampling` | Send two bounded HTTP requests to discovered web services |
| `-U` | `--origin-url` | Explicit in-scope origin/test URL for HTTP sampling and ZAP |
| `-Z` | `--zap-path` | Optional OWASP ZAP baseline executable or Python script |
| `-G` | `--greenbone-path` | Optional Greenbone/gvm-cli executable |
| `-F` | `--modules-file` | Metasploit module paths, one per line |
| `-M` | `--msf-path` | Explicit `msfconsole` binary path |
| `-r` | `--ruby-exec` | Run `msfconsole` through Ruby |
| `-s` | `--sudo` | Prefix Metasploit invocations with `sudo -n` |
| `-w` | `--workspace` | Metasploit workspace; default `default` |
| `-L` | `--lhost` | Local listener IP |
| `-l` | `--lport` | Local listener port; default `4444` |
| `-o` | `--msf-option NAME=VALUE` | Set an additional Metasploit module option; repeat for multiple options |
| `-q` | `--msf-module-option MODULE:NAME=VALUE` | Set an option for one Metasploit module only |
| `-X` | `--msf-auxiliary-checks` | Opt in to targeted SMB, RDP, and SMTP Metasploit checks |
| `-c` | `--max-candidates-per-port` | Maximum ranked candidates per port; default `5` |
| `-S` | `--min-score` | Minimum candidate score; default `20.0` |
| `-d` | `--dry-run` | Skip live checks and exploitation |
| `-e` | `--exploit` | Enable exploit execution after verification and interactive authorization; off by default |
| `-v` | `--verify` | Run live Metasploit module check methods; off by default |
| `-y` | `--yes` | Auto-approve authorized verification prompts |
| `-D` | `--report-dir` | Session JSON output directory |
| `-C` | `--config` | JSON configuration file |
| `-n` | `--include-nvd` | Include the large NVD CVE record dump in the session report |
| — | `--use-cve-bin-tool` | Force local cve-bin-tool enrichment when no initialized cache is detected |
| — | `--cve-bin-tool-path` | Path to the cve-bin-tool executable |
| — | `--update-cve-db` | Update cve-bin-tool's local vulnerability feeds and exit |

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
- Runtime progress is concise; detailed scan events remain in the JSON report.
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

CVE intelligence is reported separately from module candidates. A service/CVE
pair is marked potentially applicable only when its observed CPE identity and
version fit NVD criteria; unavailable or ambiguous version evidence remains
uncertain. A module match is a verification option, not proof of vulnerability.
Service CVEs are linked to modules only when the module explicitly references
the same CVE; shared product names or overlapping description terms are not
enough to treat an unrelated module as a match.
Passive CVE/CPE correlation alone produces an inconclusive verdict; only an
explicit targeted check can elevate fallback analysis.
An exact CVE string does not override service-family, product-exclusive, or
known-platform compatibility checks. OS mismatch filtering uses explicit or
unambiguous platform evidence; generic OpenSSH/SSH fingerprints are not treated
as proof that a host runs Linux.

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
