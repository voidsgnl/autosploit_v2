# AutoSploit implementation roadmap

## Product direction

AutoSploit starts with hosts and discovers whatever services are exposed. It is a
multi-service assessment orchestrator, not a web-only scanner. Its differentiator
should be an evidence-led assessment that makes coverage and uncertainty visible,
then recommends the next useful check within the available time.

## Architecture

Keep shared orchestration in the core pipeline: target scope, authorization,
scan scheduling and budgets, normalized evidence, vulnerability intelligence,
Metasploit module discovery, and reporting. Put service-specific probes behind
assessor interfaces grouped by family (`web`, `ssh`, `smb`, `database`, and so on).
Assessors consume a discovered service plus a budget and return structured
observations, findings, coverage results, and follow-up options. Nmap remains the
shared discovery layer; optional specialist tools are adapters, not replacements
for the common evidence model.

## Core data model

Normalize every observation with source/tool, target and service, timestamp,
evidence, confidence, and whether it is directly observed or inferred. Track each
check as `completed`, `not_applicable`, `blocked`, `timed_out`, `skipped_budget`,
or `not_run`, with a short reason. Keep findings separate from verification
options and from executed actions. Preserve raw tool output as a bounded artifact
or reference so reports remain reviewable without becoming enormous.

## User-controlled action boundary

Expose exploitation as a short, distinct **Exploit** action, disabled by default.
With it disabled, continue discovery and assessment within the configured budget;
never silently spend unused time on exploit attempts. Present verification choices
before execution, including the check's purpose, evidence sought, access needs,
expected impact, and whether it is read-only or intrusive. Require explicit
selection and authorization for intrusive actions. Keep scan authorization,
verification authorization, and exploit authorization distinct.

## Staged, budget-aware workflow

1. Discover hosts, ports, and service families quickly.
2. Run baseline identification across all discovered services.
3. Rank follow-up checks by expected information gain, severity, and cost; run
   checks until the time/request budget is exhausted.
4. Save partial state as work completes and support resuming a run.
5. Report findings alongside a coverage ledger: what ran, what did not, why, and
   which uncertainties remain. Distinguish “checked, no evidence found” from
   “not checked” and “could not assess.”

Use deterministic priority rules initially; add adaptive prioritization only
after the evidence and coverage records are reliable. Do not let one noisy service
consume the whole budget.

## Visibility and WAF handling

For web services, record response changes, blocks, redirects, and rate limiting as
visibility constraints. Mark affected checks incomplete and explain which results
may be hidden. Do not treat filtered responses as proof that a route or issue is
absent. For an authorized assessment, allow the owner to provide origin endpoints
or test-environment details explicitly; do not make discovering an unprovided
origin address a default scanner behavior.

## CVE and module correlation

Keep vulnerability intelligence independent from the local Metasploit inventory.
Report a potentially applicable CVE even when no local module exists. Separately
search installed modules by CVE, product, and vulnerability terms; show match
evidence, unmet prerequisites, and module availability. A module match is a
verification option, not a confirmed finding.

## Integration strategy

Integrate external tools only where they add a clear capability, through adapters
that preserve scope, budgets, and normalized evidence. Candidate first integrations
are OWASP ZAP for web crawling/passive assessment and Greenbone for broader
service vulnerability assessment. Keep both optional and make their runtime,
coverage, and findings visible in the report.

## Delivery milestones

- [x] **Evidence and coverage foundation (initial):** normalized coverage records
  and stage-level Nmap results are reported; clues and coverage records carry UTC
  timestamps, and clues distinguish observed from inferred evidence.
- [x] **Evidence and coverage foundation (complete):** per-check outcomes,
  timestamps, and uncertainty explanations.
- [x] **Service assessor interface (initial):** follow-up and targeted check
  selection is delegated to service-family assessors; Nmap executes centrally.
- [x] **Service assessor interface (complete):** assessors return normalized
  findings, evidence, coverage, and follow-up options.
- [x] **Time budget:** `--time-budget` limits Nmap work and reports skipped passes.
- [x] **Resume from report:** `--resume-report` reuses saved discovery and
  continues service probing, matching, and reporting.
- [x] **Resumability (complete):** in-progress checkpoints and adaptive
  prioritization by information value, severity, and cost.
- [x] **HTTP visibility (initial):** likely WAF and rate-limit signals are recorded
  as incomplete-coverage clues.
- [x] **HTTP assessment:** response-behavior sampling and optional passive ZAP
  adapter.
- [x] **CVE/module separation (initial):** reports inventory observed CVEs and
  local module matches, including CVEs without a matching local module.
- [x] **CVE/module correlation (complete):** product applicability, broader
  vulnerability intelligence, and richer match explanations.
- [x] **Service grouping (initial):** follow-up and allowlisted vulnerability
  check selection is delegated by service family.
- [x] **Service coverage (complete):** richer SSH, SMB, database, and other-family
  evidence plus optional specialist integrations.
- [x] **Exploit control (initial):** `--exploit` is separate and off by default;
  reports list evidence review, MSF check, and exploit options with requirements
  and impact summaries.
- [x] **Verification opt-in:** `--verify` separately enables live Metasploit
  check methods; `--exploit` requires verification and interactive approval.
- [x] **Option autofill:** shared and module-specific MSF option defaults support
  target and listener placeholders; blank example values are ignored.
- [x] **Verification controls (complete):** refine impact details and record
  separate authorization for scan, verification, and exploit actions.

## Completion criteria

Each stage must produce structured, attributable evidence; report what was and was
not assessed; respect scope and budgets; preserve partial results; and explain
why a suggested next step is relevant. Add integrations only when they improve
coverage or evidence quality beyond the existing pipeline.
