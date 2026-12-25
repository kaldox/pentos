# PentOS

**Deutsch** · [English](README.en.md)

[![CI](https://github.com/kaldox/pentos/actions/workflows/ci.yml/badge.svg)](https://github.com/kaldox/pentos/actions/workflows/ci.yml)

PentOS hält bei einem Pentest alles an einem Ort zusammen: Hosts und Dienste aus den
Scans, Findings, Beweise, Zugangsdaten, Aufgaben und Notizen. Daraus entsteht am Schluss
der Report. Bedient wird es im Terminal, dazu gibt es ein Dashboard im Browser. Die Daten
bleiben auf dem eigenen Rechner, in einer SQLite-Datei pro Projekt.

> Nur für autorisierte Tests: eigene Labore, CTF (TryHackMe, Hack The Box),
> Bug-Bounty-Programme und Aufträge mit schriftlicher Genehmigung.

![Dashboard eines Beispielprojekts: Risk-Score, Zähler, Verteilung der Findings, letzte Aktivität](docs/dashboard.png)

## Was es kann

- **Scans einlesen:** nmap, Nessus, OpenVAS, Burp und SharpHound (BloodHound). Daraus
  entstehen Hosts, Dienste, erste Findings und Aufgaben. Ein späterer Scan ergänzt den
  früheren, `scan diff` zeigt die Unterschiede.
- **Findings führen:** Severity, CVSS, EPSS, ATT&CK-Technik und Status samt Verlauf für den
  Retest. Wiederkehrende Befunde kommen aus Vorlagen.
- **Beweise und Loot:** Screenshots und andere Dateien werden ins Projekt kopiert. Zu
  gefundenen Zugangsdaten nennt PentOS die Dienste, bei denen sie passen könnten.
- **Reports:** Markdown, HTML und PDF mit eigener Farbe und Firma, dazu ein Lern-Report, der
  jeden Schritt erklärt.
- **Tools starten:** 28 Tools von nmap bis hydra, nur auf Befehl, mit Scope-Prüfung und
  Timeout. Die Ausgabe landet ausgewertet im Projekt.
- **Playbooks:** Checklisten für Web, Active Directory und Privilege Escalation, eigene als YAML.
- **KI (optional):** erklärt Findings, deutet Scans, schlägt nächste Schritte vor. Läuft lokal
  über Ollama oder LM Studio, auf Wunsch über OpenAI. Sie führt nichts aus.
- **Projekt mitnehmen:** Export und Import als eine ZIP-Datei.

Was noch kommen soll und was bewusst nicht, steht in der [Roadmap](ROADMAP.md).

## Installation

Ab Python 3.10, unter Linux, macOS und Windows. Am einfachsten mit
[pipx](https://pipx.pypa.io), das die virtuelle Umgebung selbst anlegt (braucht Git):

```bash
pipx install "pentos[pdf,web,mcp] @ git+https://github.com/kaldox/pentos.git"
pentos --help
```

`pipx` gibt es auf Kali, Debian und Ubuntu mit `sudo apt install pipx`, auf dem Mac mit
`brew install pipx`, unter Windows mit `py -m pip install --user pipx`. Danach einmal
`pipx ensurepath` ausführen (Windows: `py -m pipx ensurepath`) und ein neues Terminal öffnen.
Eine neue Version holt `pipx upgrade pentos`.

Wer am Code arbeiten will, nimmt das Repo und eine eigene Umgebung:

```bash
git clone https://github.com/kaldox/pentos.git
cd pentos
python3 -m venv .venv
source .venv/bin/activate          # Windows: .venv\Scripts\Activate.ps1
pip install -e ".[pdf,web,mcp]"
```

Die Extras lassen sich weglassen: `pdf` braucht es für `report --pdf`, `web` für das
Dashboard, `mcp` für den MCP-Server.

Beim ersten Start entsteht `~/.config/pentos/config.yaml`, die Projekte liegen unter
`~/pentos/projects`. Alle Einstellungen erklärt [`config.example.yaml`](config.example.yaml),
einen anderen Ort setzt die Umgebungsvariable `PENTOS_CONFIG`.

| Meldung | Lösung |
|---|---|
| `error: externally-managed-environment` | `pip` lief ausserhalb einer virtuellen Umgebung. `pipx` verwenden oder zuerst `.venv` aktivieren, nicht mit `--break-system-packages` erzwingen. |
| `pentos: command not found` | Mit pipx: `pipx ensurepath`, dann ein neues Terminal öffnen. Mit eigener Umgebung: `source .venv/bin/activate` im Projektordner, in jedem neuen Terminal. |
| `No module named 'pentos'` | Falscher Ordner. Richtig ist der mit der Datei `pyproject.toml`, nicht der Unterordner `pentos/`. |

## Quickstart

```bash
# Projekt anlegen (wird gleich aktiv)
pentos project new THM_Alfred

# Scan einlesen, erstellt mit: nmap -sC -sV -oX scan.xml <ziel>
pentos scan import-nmap scan.xml          # Nessus, OpenVAS, Burp: scan import-scanner

# Überblick und nächste Schritte
pentos dashboard
pentos recommend                          # Vorschläge über alle Dienste
pentos recommend 1                        # nur für Dienst 1

# Dokumentieren
pentos finding list
pentos finding status 1 confirmed
pentos evidence add ./shot.png --kind screenshot --finding 1   # wird ins Projekt kopiert
pentos loot add "admin:Passw0rd" --type cred --host 1 --source smb

# Report
pentos report --html                      # auch --pdf, --explain oder ohne Option (Markdown)
```

Ohne fertigen Scan geht es auch direkt gegen ein Ziel:

```bash
pentos project new demo
pentos scope add 10.10.10.0/24            # erlaubte Ziele, CIDR oder Hostname
pentos sweep 10.10.10.5                   # zeigt die Kette, --run startet sie
```

Alle Befehle stehen in der [Befehls-Referenz](COMMANDS.md) und in `pentos --help`.

![HTML-Report mit Risk-Score und Findings](docs/report.png)

## Web-Dashboard

```bash
pentos serve                              # http://127.0.0.1:8787
pentos serve --port 9000 --project demo
```

Zeigt Findings, Hosts, Angriffspfad, Loot und Notizen; den Status von Findings und neue
Notizen kann man dort auch eintragen. Der Link im Terminal enthält einen Zugriffs-Token, der
bei jedem Start neu ist. Ohne ihn beantwortet das Dashboard keine Anfrage, auch keine lesende.
Es ist nur auf dem eigenen Rechner erreichbar; mit `--host` lässt es sich im Netz öffnen, dann
warnt PentOS und fragt nach.

![Angriffspfad im Dashboard: Hosts, Dienste und Findings mit ihren Verbindungen](docs/angriffspfad.png)

## MCP-Server

Damit lesen MCP-Clients wie Claude Code oder Cursor das Projekt („zeig die High-Findings“,
„was steht in den Notizen zu SMB“). Alle Funktionen lesen nur.

```json
{ "mcpServers": { "pentos": { "command": "pentos", "args": ["mcp"] } } }
```

Verfügbar sind `pentos_list_projects`, `pentos_summary`, `pentos_findings`, `pentos_hosts`,
`pentos_loot`, `pentos_notes` und `pentos_knowledge`. Benutzt der Client ein Cloud-Modell,
gehen die abgefragten Daten dorthin, auch Loot.

## Tools starten

`pentos run <tool> <ziel>` startet ein Tool, legt die Rohausgabe unter `scans/` ab und
übernimmt das Ergebnis: `nmap` als Hosts, Dienste und Findings, `nuclei`, `nikto` und
`testssl.sh` als Findings, Logins aus `hydra` und `nxc` als Loot. `pentos tools` zeigt, was
installiert ist.

- **Scope:** Sind mit `pentos scope add` Ziele festgelegt, lehnt PentOS alle anderen ab
  (ausser mit `--force`). Ohne Scope gibt es keine Einschränkung, das ist für CTFs gedacht.
- **Programm-Regeln:** `pentos policy setup` sperrt zum Beispiel Brute-Force, wenn das
  Bug-Bounty-Programm es verbietet.
- **Ohne Shell:** Tools laufen mit festen Argumenten und Timeout. Braucht eines eine echte
  Shell, schaltet `--shell` sie frei. Das nur mit vertrauenswürdiger Eingabe verwenden.
- **Kette (`sweep`):** startet die Basis-Recon und danach je Dienst passende Enumeration, mit
  Rückfrage vor jedem Schritt. Brute-Force und Exploits schlägt sie nur vor.

## KI einrichten

```bash
pentos ai config --provider ollama --base-url http://127.0.0.1:11434 --model llama3.1
pentos ai status                          # erreichbar? welche Modelle?
```

Möglich sind `ollama`, `lmstudio`, `openai` und `none`. PentOS fragt nach, bevor es etwas an
das Modell schickt, und sagt dazu, wenn die Daten den Rechner verlassen. Der OpenAI-Schlüssel
steht nie in der Konfiguration, sondern in der Umgebungsvariable aus `api_key_env`.

Ohne Modell geben `ai explain-finding` und `ai enum` eine kurze Antwort aus dem eingebauten
Wissen. `ai analyze`, `ai next` und `ai ask` brauchen ein Modell.

Läuft Ollama auf dem Hauptrechner und PentOS in einer VM: Ollama mit
`OLLAMA_HOST=0.0.0.0:11434 ollama serve` starten, Port 11434 in der Firewall freigeben und in
der VM `--base-url http://<ip-des-hauptrechners>:11434` setzen.

## Aufbau

```mermaid
flowchart LR
    CLI["CLI"] --> REPO
    WEB["Web-Dashboard"] --> REPO
    MCP["MCP-Server (nur lesend)"] -.-> REPO
    IMP["Importer: nmap, Scanner, BloodHound"] --> REPO
    RUN["Runner: Tools starten"] --> PARSE["Parser"] --> REPO
    REPO[("Repository und Journal")] --> DB[("SQLite pro Projekt")]
    REPO --> REP["Reports: Markdown, HTML, PDF"]
    REPO --> AI["KI (optional)"]
```

| Ordner | Inhalt |
|---|---|
| `pentos/cli/` | alle Befehle, nach Themen aufgeteilt |
| `pentos/importers/` | nmap, Nessus/OpenVAS/Burp, BloodHound |
| `pentos/runners/` | Tool-Definitionen, Ausführung, Auswertung der Ausgabe |
| `pentos/web/` | Dashboard (FastAPI und eine statische Seite) |
| `pentos/repository.py` | alle Datenbankzugriffe, schreibt das Journal mit |

## Sicherheit und Haftung

PentOS startet nichts von sich aus, und die KI löst keine Befehle aus. Zugangsdaten stehen
unverschlüsselt in der Projekt-Datenbank und im Export; unter Linux und macOS ist der
Projektordner nur für den eigenen Benutzer lesbar.

Der Einsatz gegen Systeme ohne ausdrückliche Erlaubnis ist in den meisten Ländern strafbar.
Für Missbrauch und Schäden übernehmen die Autorinnen und Autoren keine Haftung, die
Verantwortung für jede Aktion liegt bei der Person, die sie auslöst.

Eine Lücke in PentOS selbst bitte [privat melden](SECURITY.md), nicht als Issue.

## Mitmachen

Beiträge sind willkommen, der Ablauf steht in [CONTRIBUTING.md](CONTRIBUTING.md). Die Tests
laufen mit `pip install pytest` und `pytest -q`. Änderungen stehen im [Changelog](CHANGELOG.md).

[MIT-Lizenz](LICENSE)
