# Changelog

All notable changes to PentOS are documented here.

The format is based on [Keep a Changelog](https://keepachangelog.com/),
and the versioning follows [Semantic Versioning](https://semver.org/).

> German version: [`CHANGELOG.md`](CHANGELOG.md)

Every version from 2.17.0 on has a git tag (`v2.44.0` etc.). 2.12.0–2.16.0 predate the
public repository and are included in the first public state (v2.17.0); 2.25.0 shipped
together with 2.25.1, 2.28.1 together with 2.29.0.

## [Unreleased]

## [2.44.1] - 2026-12-25
### Fixed
- **The project export could fill the disk.** With the target inside the project folder
  (default: `exports/`), the archive packed its own growing file. A few images or an earlier
  export in the project were enough for it never to end. Earlier exports are now left out too.
- **A second nmap import adds to known services.** Until now the first state stayed: scanning
  all ports quickly first and then with `-sC -sV` lost the versions, host names and script
  findings. What the later scan doesn't know is kept.
- **Missing SMB signing is detected.** nmap stores the result of `smb2-security-mode` under
  `<hostscript>`, while the import only read the scripts listed with the ports.
- **Square brackets from banners, titles and tool output** stay visible. Parts such as
  `[critical] [http]` used to disappear, and a `[/search]` in a title made `finding list`
  crash on every call.
- **`evidence add` copies the file to `evidence/`** instead of only storing the path you
  typed. Otherwise the image was missing from a report made in another folder and from the
  export. A file that doesn't exist is rejected.
- `ai explain-finding` and `ai enum` give the offline answer again when no AI backend is set.
- Dashboard and MCP server count finished tasks (always 0 before). On a phone nothing sticks
  out over the edge any more.
- CI: since PR #6 the test run on Python 3.10/3.11 aborted about halfway through
  (INTERNALERROR in `test_permissions`: patched `os.name` vs. the pathlib flavour); the CI
  also installed a `tui` extra that no longer exists. Only the test suite was affected,
  not PentOS itself.

### Added
- `pentos --version`.

### Changed
- README restructured, with screenshots and installation through `pipx`. The CI also tests
  Python 3.13 and 3.14 as well as Windows.

### Removed
- `requirements.txt`: was incomplete (`defusedxml` was missing). The dependencies are in
  `pyproject.toml`.

## [2.44.0] - 2026-08-21
### Changed
- **Consolidated the data collection behind the severity-based reports
  (Markdown/HTML/PDF)**: `report.py::build_markdown` gathered the same
  aggregates (severity counts, evidence grouped by finding, status
  history, a finding's host/service location) completely independently
  from `export.py`'s `build_html`/`build_pdf`. Every new finding field
  (e.g. ATT&CK/EPSS, added in an earlier session) therefore had to be
  wired up in several places separately. New: `pentos/report_data.py`
  collects the shared data once (`collect()`, `location_of()`), and all
  three reports now use the same source. Deliberately NOT unified: the
  actual rendering (Markdown lines/HTML tags/ReportLab flowables are too
  different for one shared template) and the learning report
  (`build_learning_markdown` - structurally a different report, a
  chronological run history instead of a severity overview, no shared
  basis).
  - Side effect: a finding's host/service location now also shows up in
    the Markdown report when a finding is only linked to a host (rather
    than a specific service) - previously only the HTML/PDF report
    handled that case, the Markdown report showed no location at all. No
    test relied on the old, inconsistent behavior.
  - Verified via the full test suite (394 tests, unchanged in count)
    including all report-specific tests (`test_evidence_reports.py`,
    `test_risk_in_reports.py`, `test_epss_in_reports.py`,
    `test_timeline_in_reports.py`, `test_policy_in_reports.py`,
    `test_attack_in_reports.py`, `test_learning_report.py`,
    `test_templates.py`).

## [2.43.0] - 2026-08-20
### Changed
- **Split `cli/app.py` into five modules** (pure structure, no behavior
  changed): the file had grown to 2,554 lines - hard to keep an overview
  of, every change to one command touched a file with 18 other,
  unrelated command groups. Split along the `--help` categories that
  already existed (Workspace, Recon & Import, Findings & Docs, Reporting
  & Overview, AI & Integration):
  - `cli/_shared.py`: console, status symbols, the `_repo()` helper (48 lines)
  - `cli/workspace.py`: project/host/service/scope/timeline/policy (401 lines)
  - `cli/findings.py`: task/finding/template/note/loot/evidence/journal/graph (639 lines)
  - `cli/recon_extra.py`: scan-import/wordlists/playbook (435 lines)
  - `cli/ai_cmds.py`: the entire AI-mentor command tree (477 lines)
  - `cli/app.py`: only the main `app` object plus the commands that
    deliberately hang directly off it instead of a sub-group (`recommend`,
    `report`, `dashboard`, `serve`, `mcp`, `tools`, `run`, `sweep`, `runs`) -
    these stay standalone on purpose, otherwise e.g. `pentos run` would
    become a nested `pentos recon run` and break existing scripts/muscle
    memory. Now 645 lines instead of 2,554.

  `--help` output (command names, grouping, options) is identical to
  before, as is every individual command's behavior - verified via the
  full test suite (394 tests, unchanged in count) plus a manual check of
  `pentos --help`/`pentos run --help`/`pentos ai --help`.

## [2.42.0] - 2026-08-20
### Security
- **`defusedxml` instead of `xml.etree.ElementTree` for XML parsing** (nmap
  import, Nessus/OpenVAS/Burp import, nikto parser): Python's own docs list
  `xml.etree.ElementTree` as vulnerable to entity-expansion DoS (billion
  laughs/quadratic blowup) - relevant because scanner exports typically
  don't come from your own scans but from colleagues/other systems (a real
  trust boundary). `defusedxml.ElementTree` is an API-compatible drop-in
  replacement (`parse`/`fromstring`/`iterparse`/`ParseError` unchanged) and
  rejects crafted files with a clear error instead of exhausting memory/CPU.
  `pentos/importers/scanners.py::detect_format()` and `pentos/runners/
  parsers.py::_parse_nikto_xml()` catch the rejection and fall back to their
  existing fallback paths (text heuristic / empty hit list) instead of
  aborting the whole import.
- **Restrictive file permissions for project folders, the SQLite DB, and
  the config file** (`pentos.config.harden()`, POSIX/Linux/macOS only):
  loot/credentials land in plaintext in the project DB - on multi-user
  systems with a permissive umask, project folders, `pentos.db`, and
  `config.yaml` were previously created without explicit permissions,
  potentially readable by other local users. Project folders are now
  `0700` (traversing the root folder itself is already denied, regardless
  of individual subfolder/file permissions), `pentos.db` and `config.yaml`
  are `0600`. Deliberately a no-op on Windows (no POSIX owner/group/other
  semantics there - a no-op `chmod` would just fake a security property
  that isn't actually there).

## [2.41.0] - 2026-08-20
### Removed
- **TUI (`pentos tui`):** a third interface for the same data as the CLI and
  web dashboard, with no workflow advantage of its own. `pentos/tui/`
  including the `textual` dependency/extra removed.
- **Obsidian vault export (`pentos obsidian`):** a niche export for a
  third-party product, solved no core pentest problem. `pentos/obsidian.py`
  removed.
- **Vision/image analysis (`pentos ai analyze-image`, `--vision-model`):** a
  dedicated model pipeline for an edge case that a screenshot via
  `evidence add` plus a short note solves just as well. `AIClient.
  analyze_image()` and the image-transport plumbing in the chat path removed.
- **Knowledge base CRUD (`pentos knowledge add/list`):** duplicated
  `note add` 1:1. The `KnowledgeEntry` data model and its DB table removed.
  Untouched: the static tool/finding explanations in `pentos/knowledge.py`
  used by the learning report and the MCP server (`pentos_knowledge`) - a
  completely different "knowledge" despite the similar name.
- **Wordlist catalog downloader (`pentos wordlists catalog`/`add`):** turned
  PentOS into an (incomplete) SecLists mirror client, not a core workflow.
  `pentos wordlists setup` (default bruteforce wordlists) is unchanged.

Result of a full critical architecture/product audit of this repository:
PentOS carried more subsystems than its actual core (Scope → Recon → Finding
→ Evidence → Retest → Report) needs - every extra feature is a place that
has to be dragged along through every future refactor without making the
core workflow better. Deliberately NOT removed: the engagement timeline
subsystem (`timeline`) - unlike the five above, it has real operational ties
to the core (blackout windows are part of program rules, not cosmetic) and
was built specifically for bug-bounty engagements only recently.

## [2.40.0] - 2026-08-19
### Security
- **Web dashboard: access token for all API endpoints (including reads).**
  Previously `pentos serve` had no authentication at all - with `--host`
  other than `127.0.0.1`, findings, notes, and above all loot captured in
  plaintext (credentials/hashes/tokens) were readable by anyone on the same
  network. The only prior write guard (an Origin-header check) was also
  trivially bypassed by simply omitting the Origin header (no browser
  needed) - and that only covered writes, not the actual read-exposure
  problem. Every `pentos serve` start now generates a random token, printed
  only in the terminal (Jupyter-style): all `/api/...` endpoints require it
  as an `X-Pentos-Token` header or `?token=` parameter, otherwise `401`. A
  header-based token is itself complete CSRF protection (a foreign website
  can't know it), so it replaces the old Origin check entirely rather than
  supplementing it. Additionally: `--host` other than `127.0.0.1`/`localhost`
  now triggers an explicit warning + confirmation (`--yes` skips it),
  matching the existing `--shell` warning pattern on `pentos run`.

## [2.39.0] - 2026-08-19
### Added
- **`pentos run --proto-extra` for hydra modules with extra parameters:**
  `http-post-form`/`http-get-form` (and similar hydra modules) need their own
  module-specific parameter string besides the module name itself (path,
  form fields, failure detection) - `--proto-extra` passes it through
  unchanged as a single token, combinable with `--userlist`/`--passlist`/
  `--proto`. Deliberately hydra-only: medusa's module options (`-m`,
  repeatable, structured differently per module) don't fit this simple
  scheme - `--args` remains the right tool there.

## [2.38.0] - 2026-08-18
### Added
- **`pentos run --userlist/--passlist/--proto` for hydra/medusa/nxc-smb/
  nxc-winrm:** a simple, tool-agnostic shorthand for brute-force runs
  instead of hand-assembling `--args` with each tool's own flag syntax
  (`-L`/`-P` for hydra, `-U`/`-M` for medusa, `-u`/`-p` for netexec). If
  `--userlist`/`--passlist` are omitted, it falls back automatically to
  `wordlists/usernames.txt`/`passwords.txt` in the project (see `pentos
  wordlists setup`); if those are missing too, you get a clear error up
  front instead of a run that just fails with a cryptic return code.

### Fixed
- **`pentos recommend` suggestions for hydra/medusa/nxc-smb/nxc-winrm:**
  used to hardcode a relative wordlist path that never reliably resolved
  (PentOS' active project is database-bound, not tied to the working
  directory) - and wrongly applied hydra's flag syntax across the board,
  including to netexec. Suggestions now use `--proto` (only where needed)
  and rely on the new automatic wordlist resolution.

## [2.37.0] - 2026-08-17
### Added
- **Engagement policy for bug bounty programs (`pentos policy setup`):**
  set per-project program rules - is brute-force/active exploitation/
  offline cracking/automated testing allowed at all? Enforceable answers
  block the matching runner category in `pentos run` and `sweep --run`
  with a clear error message (override like the existing scope guard, via
  `--force`); non-enforceable rules (DoS/rate-limit testing, social
  engineering, production-only, free-text notes) are documentation-only
  and show up in the report as evidence of what constraints testing
  happened under. `pentos policy show`/`clear` manage the current state.
  Deliberately framed as a memory aid/self-protection, not a compliance
  guarantee - PentOS can't technically prevent DoS-like behavior, for
  example, since that depends on tool configuration, not which tool you
  picked.

## [2.36.0] - 2026-08-17
### Added
- **MITRE ATT&CK mapping for findings (`pentos finding attack`):** an
  optional technique tag per finding (e.g. `T1110`), purely manual/curated -
  PentOS only checks the ID format (`Txxxx`/`Txxxx.xxx`), not against the
  real ATT&CK matrix (no drift risk on future ATT&CK revisions). Shown in
  `finding show` and next to CVSS/EPSS in all three report formats.
- **ATT&CK Navigator export (`pentos report --attack-navigator`):** exports
  all tagged findings as an official Navigator layer JSON (schema verified
  against `layers/spec/v4.5/layerformat.md` in the
  mitre-attack/attack-navigator repo) - importable straight into
  https://mitre-attack.github.io/attack-navigator/. Score per technique =
  finding count, comment = affected finding titles.

## [2.35.0] - 2026-08-16
### Added
- **Wordlist catalog (`pentos wordlists catalog`/`add`):** builds on
  `wordlists setup` - instead of just the two fixed files, now a curated
  catalog of 12 further SecLists lists across four categories (usernames,
  password lists in several sizes, directories, subdomains), each
  searchable (`--category`/`--filter`) and loadable into the project by
  name. All URLs are real `raw.githubusercontent.com` SecLists paths.
- **gitleaks integration:** new runner entry `gitleaks` for secret scans
  against a local git repo dump (`pentos run gitleaks <path>`, target = a
  local path, not a network target). A thematic follow-up to the existing
  `.git` exposure detector, whose finding text now points at this next
  step. Schema verified against the real `report.Finding` struct in the
  gitleaks/gitleaks repo. Hits become findings (tracking, with a masked
  secret preview) and loot (full value, type via a RuleID heuristic).

### Noted (not shipped)
- **AzureHound support researched but deferred:** the schema is
  substantially bigger/more complex than SharpHound's (follows the full
  Microsoft Graph API object model) and couldn't be verified with the same
  confidence as this session's other importers/parsers. Details and
  findings-so-far are in ROADMAP.en.md.

## [2.34.0] - 2026-08-16
### Added
- **testssl.sh parser:** new runner entry `testssl` (`testssl.sh --jsonfile
  {outfile} --quiet {target}`) plus a structured parser for TLS/SSL findings
  (protocols, weak ciphers, certificate chain, Heartbleed/ROBOT/POODLE
  etc.). Schema verified against the official `fileout_json_finding()`
  function in the testssl/testssl.sh repo. Severity comes straight from the
  tool, no heuristic needed.
- **ProjectDiscovery parsers httpx/naabu/dnsx:** three new runner entries for
  native JSON instead of text format. Pure recon/enumeration tools (not a
  vulnerability scan) - hits land as a structured collection note per
  target, like subfinder, not as findings.
- **EPSS enrichment (`pentos finding epss`):** new module `pentos/epss.py`
  extracts CVE IDs from a finding's title/description and looks up the
  exploit prediction score at the free FIRST.org API (batched). Opt-in like
  cloud AI calls - asks explicitly before sending. Shown next to CVSS in
  `finding show` and in all three report formats.
- **Proxychains support (`pentos run <tool> <target> --proxy "proxychains4
  -q"`):** prepends a proxy chain to the tool invocation, for the pivot case
  after a foothold into an internal network. Deliberately no Tor support
  (see ROADMAP.en.md, "Deliberately not planned").
- **Default wordlists (`pentos wordlists setup`):** a generic username list
  (352 entries, plain patterns/names) ships directly with PentOS. The
  password list is deliberately NOT bundled in the repo (it stems from a
  real 2009 data breach) - instead it's fetched opt-in from the official
  SecLists source (`rockyou-75.txt`, a curated 75-entry short list).
- **`ai next --act`:** the advisor has long formulated concrete `pentos run
  …` suggestions in its answer text - these are now filtered out, shown as
  a pick list, and only started (via the same runner path as `pentos run`,
  scope check included) after two explicit confirmations. Without `--act`,
  `ai next` stays plain text output as before - doesn't violate the "AI
  never executes itself" principle, every run remains a deliberate human
  action.

### Fixed
- **`pentos recommend`: hydra/medusa shortcuts ran into nothing.** Both were
  listed under "ready (installed)" with a bare `pentos run hydra <target>`
  - without `-L`/`-P`/a protocol module that doesn't do anything useful.
  Now shows a command template with `--args` pointing at the paths `pentos
  wordlists setup` creates.

## [2.33.0] - 2026-08-15
### Added
- **BloodHound attack path in the dashboard graph:** the SharpHound import
  (`scan import-bloodhound`) now also lands in the project DB in structured
  form (new `bloodhound_imports` table) in addition to findings/notes, and
  renders as its own graph section in the web dashboard next to
  hosts/services/findings: domain → Domain Admins / kerberoastable accounts /
  AS-REP-roastable accounts / unconstrained delegation → affected members.
  `GET /api/project/{name}/graph` now returns an extra `ad` field (`null`
  without an import).
- **Risk score with chart:** new module `pentos/risk.py` computes a
  transparent, documented risk score from the currently open findings
  (severity weighting: Critical=10/High=6/Medium=3/Low=1/Info=0, summed;
  closed/false-positive findings deliberately don't count - plain arithmetic
  over project data, no AI/cloud call). Now shown in the summary of all three
  report formats (Markdown line, HTML with an inline SVG donut chart, PDF
  with a native reportlab pie chart) and at the top of the web dashboard
  overview.
- **Engagement timeline (`pentos timeline add/list/rm`):** track milestones,
  test windows and blackout periods per project (title, kind, start/end,
  note - e.g. an escalation contact). Shown as its own section in the
  Markdown, HTML and PDF report whenever entries exist.

## [2.32.0] - 2026-08-15
### Added
- **Status history in the HTML/PDF report too:** a finding's status history
  (retest tracking, previously only in the Markdown report) now also shows
  up in `pentos report --html` and `--pdf` - every real status change with
  timestamp, old/new status and an optional note, right under the finding's
  description. The initial "created" entry is omitted just like in the
  Markdown report; the section is skipped entirely when there are no status
  changes. Data is collected once in `export._collect()`
  (`history_by_finding`), shared by both HTML and PDF. 3 new tests in
  `tests/test_status_history.py`.

## [2.31.1] - 2026-08-15
### Fixed
Systematic bug hunt across the whole codebase (multi-agent review, 6 finder
passes + independent re-verification against real code/fixtures). All ten
findings covered with a regression test, 173/173 tests green.

- **[Critical] Zip-slip on project import (`pentos/archive.py`):**
  `pentos project import <file.zip>` without `--name` took the destination
  folder from the **unvalidated** `project` field in the ZIP manifest. A
  crafted archive with `"project": "../../../../someone/elses/path"` (or an
  absolute path) could bypass the entire zip-slip check and write files
  outside the workspace - exactly the "share an export with someone"
  scenario makes this exploitable. The project name is now validated (no
  path separators, no `..`, no absolute path), and the resulting destination
  is additionally re-checked against `projects_dir()`.
- **AI cloud consent missing on two commands:** `ai explain-finding` and
  `ai enum` sent finding/service data straight to the AI without the
  confirm-before-sending-to-cloud prompt (`_confirm_ai_send`) every other AI
  command goes through. Both commands now use the same consent gate as
  `ai analyze`/`ai next`/`ai analyze-image`.
- **SMB share detection broke on backslash-escaped names (`ADMIN\$`,
  `IPC\$`):** the share-header regex in the enum4linux-ng parser didn't
  allow a backslash, which real enum4linux-ng output uses for default
  shares. Share "type" stayed `?` forever, and the exclusion of `IPC$` from
  the "anonymously readable share" finding never fired (a false-positive
  finding for perfectly normal IPC$ null-session access). Names are now
  normalized.
- **Open SQLite transaction after a duplicate insert:** `add_host()`/
  `add_service()` caught `IntegrityError` on duplicates but never called
  `rollback()` - the transaction stayed open and could block a second,
  concurrently running connection (e.g. `pentos serve`/TUI next to a
  `scan import-nmap`) with "database is locked".
- **`pentos scan import-bloodhound` crashed on stray JSON files:** a
  `*.json` file with a top-level array/scalar in the export folder made the
  import crash with `AttributeError` instead of being skipped, as the
  module's own docstring promises.
- **`pentos finding add --host/--service` with an invalid ID:** crashed
  with a raw `sqlite3.IntegrityError` traceback (foreign-key violation)
  instead of a clean error message, and the DB connection wasn't closed.
  Now validated upfront, matching `template apply --host`.
- **`pentos report --html --out <path>` silently ignored the path** when
  the extension wasn't exactly `.html`, writing to `reports/report.html`
  instead with no warning. `--out` is now always honored, like `--pdf`.
- **CVSS score 0.0 on Nessus import:** `cvss = v3 or v2` treated a valid
  CVSSv3 score of `0.0` as falsy and wrongly replaced it with the (higher)
  CVSSv2 score.
- **Command palette (Ctrl+K) lost short subtitle matches:** the additive
  penalty for subtitle matches (`- 2`) could push a genuine but short match
  (e.g. searching `w` against the subtitle "switch view") below zero and
  drop it from the results. Now a multiplicative penalty (`× 0.5`) that can
  never turn a positive score negative.

## [2.31.0] - 2026-08-15
### Added
- **BloodHound data import** (`pentos scan import-bloodhound <export>`,
  BloodHound CE / on-prem AD): reads a SharpHound export (a ZIP archive, the
  way SharpHound produces it, or an already-unpacked folder) and turns it
  into findings - kerberoastable accounts (SPN set), AS-REP-roastable
  accounts (Kerberos preauth disabled), unconstrained delegation (users and
  computers), and Domain Admins membership (detected via the well-known RID
  `-512`, independent of domain name/locale). `--host` optionally links
  findings/note to a host (e.g. the domain controller). PentOS does **not**
  rebuild a graph - that stays BloodHound's job; for full attack-path
  analysis it points to the real BloodHound UI. New module
  `pentos/importers/bloodhound.py`. Schema (data/meta wrapper per file,
  lowercase properties like `hasspn`/`dontreqpreauth`/`enabled`, a
  `Members` array per group) verified against the official SharpHound
  documentation and multiple independent sources, not guessed. Only
  SharpHound (on-prem AD) is supported - AzureHound (Entra ID) has a
  different schema and is noted as an open roadmap item. 16 new tests
  (`tests/test_bloodhound_importer.py`, `tests/test_cli_bloodhound.py`)
  with a hand-built but schema-accurate fixture under
  `tests/fixtures/sharphound/`.

## [2.30.0] - 2026-08-15
### Added
- **Structured nikto parser:** `nikto` now runs with `-o {outfile} -Format
  xml` instead of plain capture. The new parser (`_parse_nikto` in
  `pentos/runners/parsers.py`) reads the XML report's `<item>` elements
  (schema taken from the official `nikto_report_xml.plugin`, robust against
  arbitrary nesting depth via `root.iter()` and against known nikto XML
  quirks on malformed documents). Common header noise (missing
  `X-Frame-Options`, `X-Content-Type-Options`, etc.) is collected into a
  single note instead of spamming findings - same as the nuclei parser.
  Everything else becomes a finding with a heuristically derived severity
  (nikto itself provides no CVSS): CVE references, SQLi/XSS/command
  injection etc. → High, RCE hints → Critical, outdated software/directory
  listing/phpinfo/backup files → Medium, everything else → Low. New test
  fixture `tests/fixtures/nikto_scan.xml` (built to match the confirmed
  nikto XML schema) and `tests/test_nikto_parser.py` (6 tests: parsing,
  noise filtering, severity heuristics, path/references in the
  description, no duplicates on a second run).

## [2.29.0] - 2026-08-14
### Added
- **Project export/import:** `pentos project export [name]` packs the whole
  workspace (database + all subfolders: scans/, screenshots/, evidence/,
  notes/, loot/, findings/, reports/, ...) into a single ZIP file - for
  backup, moving to another machine, or sharing a project. `pentos project
  import <file.zip>` restores such a file as a (new) project, with `--name`
  for a different target name and `--force` to overwrite a project of the
  same name; `--no-activate` skips setting it active after import. New
  module `pentos/archive.py`: export writes to a temporary file first
  (prevents a destination path inside the project folder from packing
  itself), import checks every entry for zip-slip (paths that escape the
  destination folder) before extracting anything, and rejects archives
  without `database/pentos.db` as invalid. Note: evidence files outside the
  project folder are not included. 14 new tests in `tests/test_archive.py`
  (module and CLI level).
- **Command palette (Ctrl+K) in the web dashboard:** global fuzzy search over
  the active project's hosts, findings and notes plus quick actions
  (currently "add a new note"), the way Linear/Vercel/Raycast do it - the
  web counterpart to the already keyboard-driven TUI. Open with
  `Ctrl+K`/`Cmd+K` or by clicking the new "Jump to …" button in the topbar;
  navigate with arrow keys, select with Enter, close with Escape or a click
  outside. Results cover views (overview/findings/hosts/…), findings (jumps
  to the finding detail view), hosts (jumps to the host detail view) and
  notes; data is reloaded fresh every time it opens. Frontend-only
  (`pentos/web/static/{index.html,app.js,style.css}`), no new backend
  endpoints - reuses the existing `findings`/`hosts`/`notes` routes.
  Functionally verified against a real browser (fuzzy search across every
  entry type, keyboard navigation, all three open/close paths, no console
  errors); since the project has no JS test runner, the new test
  `test_command_palette_markup_and_wiring_served` at least checks that the
  markup and core functions are actually served.

## [2.28.1] - 2026-08-14
### Fixed
- **Crash on non-UTF-8 Windows consoles:** `pentos project list` marked the
  active project with "●" (U+25CF). When stdout runs under a non-UTF-8
  codepage (e.g. cp1252, the Windows default - or when `pentos`/
  `python -m pentos` is invoked as a subprocess without `PYTHONUTF8=1`/
  `PYTHONIOENCODING=utf-8`), Rich wrote the character raw to the stream and
  a `UnicodeEncodeError` made the command crash instead of showing the
  table. Replaced every Unicode-only marker in `pentos/cli/app.py`
  (●/→/▶/✓/✗/⚠/█/░ plus three emoji icons in the playbook legend) and the
  equivalent spots in `pentos/runners/base.py` (live spinner, ⏱, ✓) and
  `pentos/tui/app.py` (●, ⚠, →, █/░) with ASCII substitutes (`*`, `->`,
  `>>`, `x`, `!`, `#`/`-`, …). New test `tests/test_cli_encoding.py`:
  reproduces the cp1252 console directly (failed with the same
  `UnicodeEncodeError` as the bug report before the fix) plus a static
  guard against future non-ASCII markers in the three files.

## [2.28.0] - 2026-08-14
### Added
- **Structured web-path parser** (`gobuster`/`ffuf`/`feroxbuster`): hits used
  to be stored only as a raw note. PentOS now recognizes security-relevant
  paths - exposed `.git`/`.svn`/`.hg` directories, `.env`/`.htpasswd`/private
  SSH keys, backup/legacy files (`.sql`/`.bak`/`.zip`/…), `web.config`, and
  admin/DB management interfaces (phpMyAdmin, Adminer, wp-admin, …) - and
  automatically creates findings with matching severity/category for them
  (only for reachable status codes 200/204/301/302/401/403; duplicates are
  skipped). Modeled after the existing nuclei/enum4linux-ng parsers. New test
  `tests/test_gobuster_parser.py`.
- **Host detail view in the web dashboard:** clicking a host address under
  "Hosts & Services" opens a drawer (following the existing finding detail
  view) with all its services, linked findings (directly on the host as well
  as via its services), notes and loot. New API endpoint
  `GET /api/project/{name}/host/{hid}` in `pentos/web/server.py`; findings
  inside the drawer are themselves clickable and open the full finding
  detail view. Three new tests in `tests/test_web_dashboard.py`.

## [2.27.2] - 2026-08-14
### Fixed
- **MCP server with the current SDK:** `mcp.server.fastmcp.FastMCP` was removed in
  MCP SDK 2.0; since `pyproject.toml` allowed `mcp>=1.0`, 2.x got installed and
  `pentos mcp` aborted with "MCP-SDK fehlt". Constrained the dependency to
  `mcp>=1.0,<2.0` until the code is migrated to the 2.x API.
### Added
- **CI workflow** (`.github/workflows/ci.yml`): matrix build against Python 3.10,
  3.11 and 3.12 with `compileall` (syntax guard) and `pytest`.

## [2.27.1] - 2026-07-13
### Fixed
- **Report export on Python 3.10/3.11:** a nested f-string with escaped quotes in
  `export.py` is only valid from Python 3.12 onwards and raised a `SyntaxError` on
  3.10/3.11 - the whole `export` module failed to import (HTML/PDF report broken).
  The expression is now built into a variable beforehand, so export works again
  with the minimum version declared in `pyproject.toml` (3.10).

## [2.27.0] - 2026-06-28
### Added
- **AI output language:** selectable (Deutsch, English, Español, Français, 中文, हिन्दी,
  العربية, Português, Русский, 日本語 or free text). Asked once on first AI use, then
  stored in the config; overridable per call via `--lang`. Technical terms, CVE IDs and
  tool/command names optionally stay in the original (`keep_terms`).
- **Automatic per-task model selection** (`ai config --auto-model`): for each task
  (analyze/next/explain/enum/ask/vision) the best installed model is picked from a
  preference list. Explicit mapping via `--model-for analyze=deepseek-r1:14b`.
- **Fallback chain:** if a model fails or is missing, the next candidate is tried.
- **Persona / customizable prompt** (`ai config --persona "..."`), also settable in the
  dashboard.
- **Streaming output** in the CLI (`--stream` on analyze/next/ask) with a live filter
  for `<think>` reasoning blocks (deepseek-r1 et al.).
- **Temperature & verbosity** configurable (`--temperature`, `--verbosity concise|normal|detailed`).
- **Vision:** `pentos ai analyze-image <image>` analyses screenshots with a vision model
  (e.g. qwen3-vl); `--vision-model` or auto-selection.
- **AI in the dashboard:** new "AI" tab with "Ask your project" (RAG) and a settings
  panel for language, verbosity, temperature, auto-model and persona.
- New API endpoints: `GET/POST /api/ai/config` and `POST /api/project/{name}/ai/ask`.

### Changed
- The whole AI chat path now runs through one central method (model selection,
  language, persona, temperature, streaming, vision in one place).

## [2.26.0] - 2026-06-28
### Added
- **Status history / retest tracking:** every status change of a finding is
  recorded with a timestamp and an optional note (including the initial entry at
  creation). New command `pentos finding history <id>` shows the timeline;
  `pentos finding status <id> <status> --note "..."` records the rationale. The
  status history also appears in the Markdown report. Status changes via the TUI
  and the web dashboard feed into the history automatically.
- **Dashboard detail view:** clicking a finding title opens a drawer with
  description, remediation, CVSS, evidence and the full status timeline; status
  changes can be made right there, including a note field.
- **Attack path, visual:** new "Attack path" tab in the web dashboard renders
  hosts → services → findings as an SVG graph (findings in their severity colour,
  clickable for the detail view). Offline, no CDN.
- New API endpoints: `GET /api/project/{name}/finding/{id}` (detail incl. history
  and evidence) and `GET /api/project/{name}/graph` (graph data). The status
  endpoint now accepts an optional `note` field.

## [2.25.2] - 2026-06-28
### Changed
- `template apply --host` now accepts both the host ID and the host address
  (previously address only) - consistent with `finding add --host`, which takes
  the ID. So `--host 1` works just like `--host 10.10.10.5`.
### Added
- `--category` as an alias for `--cat` on `note add` and `finding add`.

## [2.25.1] - 2026-06-28
### Changed
- **Documentation internationalized:** the English side is now complete and
  self-contained - README, CHANGELOG, ROADMAP and COMMANDS are available in
  English (`*.en.md`), linked from the English README. The English README was
  brought to feature parity with the German one (AI configuration and install
  from the repo added, among others).
### Removed
- Baseldütsch README (`README.bl.md`) removed; PentOS is now maintained in German
  and English.
### Fixed
- `pentos graph mermaid` and `graph dot` crashed when printing to stdout if
  loot/node labels contained brackets (the Mermaid shape `[/"…"/]` was
  misinterpreted as Rich markup). Output is now printed without markup.

## [2.25.0] - 2026-06-28
### Added
- **Terminal UI (TUI):** `pentos tui` opens a keyboard-driven dashboard of the
  active project (Textual). Tabs for overview, hosts, services, findings, tasks,
  loot and journal; navigate with arrow keys/Tab. Finding and task status can be
  cycled directly with the `s` key (written to the project), `r` refreshes, `q`
  quits. View and status editing only - nothing is executed. New extra:
  `pip install -e ".[tui]"` (Textual).
### Changed
- The TUI data layer (`pentos/tui/data.py`) is deliberately separated from the
  interface and testable without a running terminal.

## [2.24.0] - 2026-06-28
### Added
- **Scan diff:** `pentos scan diff <nmap.xml>` compares a fresh nmap scan against
  the current project state and shows new hosts, new services, version changes
  and what is missing from the new scan. Read-only - nothing is imported or
  modified.
- **Loot/credential matching:** `pentos loot match [loot-id]` suggests which
  services in the project a found password, hash (pass-the-hash), SSH key or
  API key/cookie could be reused against - including ready-to-copy command
  templates and the matching runner tool. Without an argument, all matching loot
  entries are evaluated. Suggestion only, no execution.
- **Project-wide follow-up tool suggestions:** `pentos recommend` without a
  service ID now shows a project-wide overview of the runnable run shortcuts
  across all services. The same overview also appears automatically at the end of
  `scan import-nmap`, so right after an import it is clear what runs next (only
  installed tools = "ready").
- **Shell completion:** `pentos --install-completion` / `--show-completion` for
  Bash/Zsh/Fish.
### Fixed
- `pentos runs` accidentally opened the repository twice; the redundant call was
  removed.

## [2.23.0] - 2026-06-27
### Added
- **Live progress in the runner:** `pentos run` and `sweep` show a running timer
  while a tool runs (elapsed time plus remaining time until timeout) and the
  tool's last output lines, instead of blocking silently until the end. The full
  output is still captured and passed to the parsers. In non-interactive
  environments (pipes, tests) the plain behaviour is kept.

## [2.22.0] - 2026-06-27
### Added
- **Interactive web dashboard:** change finding status directly in the browser
  (per-finding dropdown, optimistic UI with save feedback) and create notes via a
  form.
- Write endpoints in the backend: `POST /api/project/{name}/finding/{id}/status`,
  `POST /api/project/{name}/notes`, and `GET /api/meta` (status list).
### Security
- **Origin check** on all write accesses: foreign websites cannot modify the local
  dashboard via drive-by (CSRF/DNS rebinding).
### Changed
- CLI help grouped into categories (`pentos --help` shows Workspace,
  Recon & Import, Findings & Docs, Reporting & Overview, AI & Integration).
- Documentation slimmed down: central command reference (`COMMANDS.md`), READMEs
  shortened to the core workflow, roadmap moved to `ROADMAP.md`.

## [2.21.0] - 2026-06-26
### Added
- **MCP server** (`pentos mcp`): makes the workspace queryable for MCP clients
  like Claude Code/Cursor. Tools: `pentos_list_projects`, `pentos_summary`,
  `pentos_findings`, `pentos_hosts`, `pentos_loot`, `pentos_notes`,
  `pentos_knowledge`. Optional extra `[mcp]`.
### Changed
- All MCP tools are strictly **read-only/analytical** - no tool runs scans or
  attacks (core guardrail).

## [2.20.0] - 2026-06-26
### Added
- **Web dashboard** (`pentos serve`): local situation overview in the browser with
  a severity donut, findings, hosts/services, loot and notes. FastAPI backend +
  self-contained frontend (offline, no CDN). Optional extra `[web]`.
- Binds to `127.0.0.1` only by default (no open attack surface).

## [2.19.0] - 2026-06-26
### Added
- **AI advisor:** `pentos ai analyze` (interpret a scan/log/output + next steps,
  also via stdin) and `pentos ai next` (suggestions based on project state).
- Advisor toggle (`ai config --advisor/--no-advisor`).
### Security
- Privacy prompt before sending to the AI; with cloud providers a clear warning
  that data leaves the machine (local Ollama stays private).

## [2.18.0] - 2026-06-25
### Added
- **Evidence/screenshots in reports:** evidence attached to a finding is embedded
  in HTML (base64 inline), PDF (reportlab) and Markdown.

## [2.17.0] - 2026-06-18
### Changed
- **nuclei parser** rewritten: only Low+ become findings (clean title), Info hits
  as a single summary note instead of many noise findings.
### Added
- `pentos note show <id>` (show note content).
- `--severity` as an alias for `--sev` on `finding add`.

## [2.16.0] - 2026-06-18
### Added
- **Scanner import** (`pentos scan import-scanner`): Nessus, OpenVAS/Greenbone and
  Burp Suite (auto-detection or `--format`), incl. host/finding dedup, CVSS and
  remediation.

## [2.15.0] - 2026-06-17
### Added
- **Finding template library** (`pentos template ...`): reusable templates with
  CVSS and remediation, pre-filled from the knowledge base and extensible;
  CVSS/remediation appear in reports.

## [2.14.0] - 2026-06-16
### Added
- **HTML and PDF reports** (`pentos report --html` / `--pdf`), branding optional
  via the configuration. PDF via the optional extra `[pdf]` (reportlab).

## [2.13.0] - 2026-06-16
### Added
- **Learning report** (`pentos report --explain`): didactic report from the
  curated knowledge base (no AI generation).

## [2.12.0] - 2026-06-16
### Changed
- **enum4linux parser** hardened against real domain controller data (group
  counting, domain SID, krbtgt/Kerberoast detection).

## [2.11.0 and earlier] - 2026-06-09 to 2026-06-16
### Added
- Foundation: per-project pentest workspace, journal, tasks, findings, loot,
  evidence, knowledge base.
- Recommendation engine and guided recon/enum chain (`sweep`).
- Opt-in runner layer (tool execution on demand, no shell eval, scope guard).
- Methodology/playbook library (Web/AD/Linux/Windows privesc).
- Attack-path graph (Mermaid/DOT), Obsidian export.
- nmap XML import, local AI mentor (Ollama) with offline fallback, RAG over your
  own project data.

[Unreleased]: https://github.com/kaldox/pentos/compare/v2.44.1...HEAD
[2.44.1]: https://github.com/kaldox/pentos/compare/v2.44.0...v2.44.1
[2.44.0]: https://github.com/kaldox/pentos/compare/v2.43.0...v2.44.0
[2.43.0]: https://github.com/kaldox/pentos/compare/v2.42.0...v2.43.0
[2.42.0]: https://github.com/kaldox/pentos/compare/v2.41.0...v2.42.0
[2.41.0]: https://github.com/kaldox/pentos/compare/v2.40.0...v2.41.0
[2.40.0]: https://github.com/kaldox/pentos/compare/v2.39.0...v2.40.0
[2.39.0]: https://github.com/kaldox/pentos/compare/v2.38.0...v2.39.0
[2.38.0]: https://github.com/kaldox/pentos/compare/v2.37.0...v2.38.0
[2.37.0]: https://github.com/kaldox/pentos/compare/v2.36.0...v2.37.0
[2.36.0]: https://github.com/kaldox/pentos/compare/v2.35.0...v2.36.0
[2.35.0]: https://github.com/kaldox/pentos/compare/v2.34.0...v2.35.0
[2.34.0]: https://github.com/kaldox/pentos/compare/v2.33.0...v2.34.0
[2.33.0]: https://github.com/kaldox/pentos/compare/v2.32.0...v2.33.0
[2.32.0]: https://github.com/kaldox/pentos/compare/v2.31.1...v2.32.0
[2.31.1]: https://github.com/kaldox/pentos/compare/v2.31.0...v2.31.1
[2.31.0]: https://github.com/kaldox/pentos/compare/v2.30.0...v2.31.0
[2.30.0]: https://github.com/kaldox/pentos/compare/v2.29.0...v2.30.0
[2.29.0]: https://github.com/kaldox/pentos/compare/v2.28.0...v2.29.0
[2.28.1]: https://github.com/kaldox/pentos/compare/v2.28.0...v2.29.0
[2.28.0]: https://github.com/kaldox/pentos/compare/v2.27.2...v2.28.0
[2.27.2]: https://github.com/kaldox/pentos/compare/v2.27.1...v2.27.2
[2.27.1]: https://github.com/kaldox/pentos/compare/v2.27.0...v2.27.1
[2.27.0]: https://github.com/kaldox/pentos/compare/v2.26.0...v2.27.0
[2.26.0]: https://github.com/kaldox/pentos/compare/v2.25.2...v2.26.0
[2.25.2]: https://github.com/kaldox/pentos/compare/v2.25.1...v2.25.2
[2.25.1]: https://github.com/kaldox/pentos/compare/v2.24.0...v2.25.1
[2.25.0]: https://github.com/kaldox/pentos/compare/v2.24.0...v2.25.1
[2.24.0]: https://github.com/kaldox/pentos/compare/v2.23.0...v2.24.0
[2.23.0]: https://github.com/kaldox/pentos/compare/v2.22.0...v2.23.0
[2.22.0]: https://github.com/kaldox/pentos/compare/v2.21.0...v2.22.0
[2.21.0]: https://github.com/kaldox/pentos/compare/v2.20.0...v2.21.0
[2.20.0]: https://github.com/kaldox/pentos/compare/v2.19.0...v2.20.0
[2.19.0]: https://github.com/kaldox/pentos/compare/v2.18.0...v2.19.0
[2.18.0]: https://github.com/kaldox/pentos/compare/v2.17.0...v2.18.0
[2.17.0]: https://github.com/kaldox/pentos/releases/tag/v2.17.0
[2.16.0]: https://github.com/kaldox/pentos/releases/tag/v2.17.0
[2.15.0]: https://github.com/kaldox/pentos/releases/tag/v2.17.0
[2.14.0]: https://github.com/kaldox/pentos/releases/tag/v2.17.0
[2.13.0]: https://github.com/kaldox/pentos/releases/tag/v2.17.0
[2.12.0]: https://github.com/kaldox/pentos/releases/tag/v2.17.0
