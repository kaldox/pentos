# PentOS

[Deutsch](README.md) · **English**

[![CI](https://github.com/kaldox/pentos/actions/workflows/ci.yml/badge.svg)](https://github.com/kaldox/pentos/actions/workflows/ci.yml)

PentOS keeps everything from a pentest in one place: hosts and services from your scans,
findings, evidence, credentials, tasks and notes. In the end it turns them into the report.
You work in the terminal, with a browser dashboard on the side. The data stays on your own
machine, in one SQLite file per project.

> For authorized testing only: your own labs, CTFs (TryHackMe, Hack The Box), bug bounty
> programs and engagements with written permission.

The interface and the reports are in German. Only the language of the AI answers can be changed.

![Dashboard of a sample project: risk score, counters, distribution of findings, recent activity](docs/dashboard.png)

## What it does

- **Imports scans:** nmap, Nessus, OpenVAS, Burp and SharpHound (BloodHound). They become
  hosts, services, first findings and tasks. A later scan adds to the earlier one, and
  `scan diff` shows what changed.
- **Tracks findings:** severity, CVSS, EPSS, ATT&CK technique, and a status with history for
  the retest. Recurring findings come from templates.
- **Evidence and loot:** screenshots and other files are copied into the project. For
  credentials you found, PentOS names the services they might fit.
- **Reports:** Markdown, HTML and PDF with your company name and color, plus a learning report
  that explains every step.
- **Runs tools:** 28 tools from nmap to hydra, only when you say so, with a scope check and a
  timeout. The output is parsed into the project.
- **Playbooks:** checklists for web, Active Directory and privilege escalation, your own as YAML.
- **AI (optional):** explains findings, interprets scans, suggests next steps. Runs locally
  through Ollama or LM Studio, or through OpenAI if you want. It executes nothing.
- **Takes a project along:** export and import as a single ZIP file.

What is still planned, and what is deliberately not, is in the [roadmap](ROADMAP.en.md).

## Installation

Python 3.10 or newer on Linux, macOS or Windows. The easiest way is
[pipx](https://pipx.pypa.io), which creates the virtual environment itself (Git required):

```bash
pipx install "pentos[pdf,web,mcp] @ git+https://github.com/kaldox/pentos.git"
pentos --help
```

Get `pipx` with `sudo apt install pipx` on Kali, Debian and Ubuntu, `brew install pipx` on
macOS, or `py -m pip install --user pipx` on Windows. Then run `pipx ensurepath` once
(Windows: `py -m pipx ensurepath`) and open a new terminal. `pipx upgrade pentos` fetches a
new version.

To work on the code, clone the repo and use your own environment:

```bash
git clone https://github.com/kaldox/pentos.git
cd pentos
python3 -m venv .venv
source .venv/bin/activate          # Windows: .venv\Scripts\Activate.ps1
pip install -e ".[pdf,web,mcp]"
```

The extras are optional: `pdf` is for `report --pdf`, `web` for the dashboard, `mcp` for the
MCP server.

The first start creates `~/.config/pentos/config.yaml`; projects live in `~/pentos/projects`.
[`config.example.yaml`](config.example.yaml) explains every setting, and the environment
variable `PENTOS_CONFIG` sets a different location.

| Message | Fix |
|---|---|
| `error: externally-managed-environment` | `pip` ran outside a virtual environment. Use `pipx` or activate `.venv` first, don't force it with `--break-system-packages`. |
| `pentos: command not found` | With pipx: `pipx ensurepath`, then open a new terminal. With your own environment: `source .venv/bin/activate` in the project folder, in every new terminal. |
| `No module named 'pentos'` | Wrong folder. The right one contains `pyproject.toml`, it is not the subfolder `pentos/`. |

## Quickstart

```bash
# Create a project (becomes active right away)
pentos project new THM_Alfred

# Import a scan made with: nmap -sC -sV -oX scan.xml <target>
pentos scan import-nmap scan.xml          # Nessus, OpenVAS, Burp: scan import-scanner

# Overview and next steps
pentos dashboard
pentos recommend                          # suggestions across all services
pentos recommend 1                        # for service 1 only

# Document your work
pentos finding list
pentos finding status 1 confirmed
pentos evidence add ./shot.png --kind screenshot --finding 1   # copied into the project
pentos loot add "admin:Passw0rd" --type cred --host 1 --source smb

# Report
pentos report --html                      # also --pdf, --explain, or no option (Markdown)
```

Without a finished scan you can also start straight from a target:

```bash
pentos project new demo
pentos scope add 10.10.10.0/24            # allowed targets, CIDR or hostname
pentos sweep 10.10.10.5                   # shows the chain, --run starts it
```

All commands are in the [command reference](COMMANDS.en.md) and in `pentos --help`.

![HTML report with risk score and findings](docs/report.png)

## Web dashboard

```bash
pentos serve                              # http://127.0.0.1:8787
pentos serve --port 9000 --project demo
```

Shows findings, hosts, attack path, loot and notes; you can also change the status of a
finding and add notes there. The link in the terminal contains an access token that is new
on every start. Without it the dashboard answers no request, not even a read. It is reachable
from your own machine only; `--host` opens it to the network, and PentOS then warns you and
asks first.

![Attack path in the dashboard: hosts, services and findings with their connections](docs/angriffspfad.png)

## MCP server

Lets MCP clients such as Claude Code or Cursor read the project ("show the high findings",
"what do the notes say about SMB"). All functions are read-only.

```json
{ "mcpServers": { "pentos": { "command": "pentos", "args": ["mcp"] } } }
```

Available are `pentos_list_projects`, `pentos_summary`, `pentos_findings`, `pentos_hosts`,
`pentos_loot`, `pentos_notes` and `pentos_knowledge`. If the client uses a cloud model, the
data it asks for goes there, including loot.

## Running tools

`pentos run <tool> <target>` starts a tool, stores the raw output under `scans/` and imports
the result: `nmap` as hosts, services and findings, `nuclei`, `nikto` and `testssl.sh` as
findings, logins from `hydra` and `nxc` as loot. `pentos tools` shows what is installed.

- **Scope:** once `pentos scope add` has set targets, PentOS refuses all others (`--force`
  overrides). Without a scope there is no restriction, which is meant for CTFs.
- **Program rules:** `pentos policy setup` blocks brute force, for example, if the bug bounty
  program forbids it.
- **No shell:** tools run with fixed arguments and a timeout. If one needs a real shell,
  `--shell` enables it. Only use that with trusted input.
- **Chain (`sweep`):** runs basic recon and then matching enumeration per service, asking
  before each step. Brute force and exploits are only suggested.

## Setting up the AI

```bash
pentos ai config --provider ollama --base-url http://127.0.0.1:11434 --model llama3.1
pentos ai status                          # reachable? which models?
```

Choose between `ollama`, `lmstudio`, `openai` and `none`. PentOS asks before it sends anything
to the model and tells you when the data leaves your machine. The OpenAI key is never stored
in the config, only read from the environment variable named in `api_key_env`.

Without a model, `ai explain-finding` and `ai enum` give a short answer from the built-in
knowledge. `ai analyze`, `ai next` and `ai ask` need a model.

If Ollama runs on the host and PentOS in a VM: start Ollama with
`OLLAMA_HOST=0.0.0.0:11434 ollama serve`, open port 11434 in the firewall, and set
`--base-url http://<host-ip>:11434` inside the VM.

## Structure

```mermaid
flowchart LR
    CLI["CLI"] --> REPO
    WEB["Web dashboard"] --> REPO
    MCP["MCP server (read-only)"] -.-> REPO
    IMP["Importers: nmap, scanners, BloodHound"] --> REPO
    RUN["Runner: starts tools"] --> PARSE["Parsers"] --> REPO
    REPO[("Repository and journal")] --> DB[("SQLite per project")]
    REPO --> REP["Reports: Markdown, HTML, PDF"]
    REPO --> AI["AI (optional)"]
```

| Folder | Content |
|---|---|
| `pentos/cli/` | all commands, split by topic |
| `pentos/importers/` | nmap, Nessus/OpenVAS/Burp, BloodHound |
| `pentos/runners/` | tool definitions, execution, parsing of the output |
| `pentos/web/` | dashboard (FastAPI and one static page) |
| `pentos/repository.py` | all database access, also writes the journal |

## Security and liability

PentOS starts nothing on its own, and the AI triggers no commands. Credentials are stored
unencrypted in the project database and in the export; on Linux and macOS only your own user
can read the project folder.

Testing systems without explicit permission is a criminal offense in most countries. The
authors accept no liability for misuse or damage; whoever triggers an action is responsible
for it.

Please [report](SECURITY.md) a vulnerability in PentOS itself privately, not as an issue.

## Contributing

Contributions are welcome, see [CONTRIBUTING.md](CONTRIBUTING.md). Run the tests with
`pip install pytest` and `pytest -q`. Changes are listed in the [changelog](CHANGELOG.en.md).

[MIT License](LICENSE)
