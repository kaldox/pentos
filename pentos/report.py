"""
Reporting für PentOS.

Erzeugt einen Markdown-Report aus Findings, Journal, Aufgabenstatus, Hosts,
Services und Attack-Path. Basis für spätere HTML-/PDF-Ausgabe.

"""
from __future__ import annotations

import os
from pathlib import Path
from urllib.parse import quote

from . import config, graph, knowledge, report_data
from . import policy as policy_mod
from .models import SEVERITY_ORDER, Severity, TaskStatus, TimelineKind, _now
from .repository import Repository
from .runners import registry as tool_registry
from .workspace import evidence_file

_TIMELINE_LABEL = {
    TimelineKind.MILESTONE: "Meilenstein", TimelineKind.WINDOW: "Zeitfenster", TimelineKind.BLACKOUT: "Blackout",
}


def _image_link(root: Path, path: str, folder: Path) -> str:
    """Verweis auf ein Beweisbild, gültig ab dem Ordner, in dem der Report liegt."""
    file = evidence_file(root, path)
    if not file.exists():
        return path
    try:
        return quote(Path(os.path.relpath(file.resolve(), folder.resolve())).as_posix())
    except ValueError:              # Windows: anderes Laufwerk, dorthin führt kein relativer Pfad
        return file.resolve().as_uri()


def build_markdown(repo: Repository, project: str, folder: Path | None = None) -> str:
    """`folder`: wo der Report abgelegt wird (Standard: <projekt>/reports), für die Bildverweise."""
    root = config.project_path(project)
    folder = folder or root / "reports"
    d = report_data.collect(repo)
    hosts, services, findings = d["hosts"], d["services"], d["findings"]
    tasks, loot = d["tasks"], d["loot"]
    journal = repo.journal()
    ev_by_finding = d["evidence_by_finding"]
    sev_count = d["sev_count"]
    done = d["done"]

    md: list[str] = []
    md.append(f"# Pentest-Report: {project}")
    md.append("")
    md.append(f"_Erzeugt: {_now()} · PentOS_")
    md.append("")

    # Management Summary
    risk = d["risk"]
    md.append("## Zusammenfassung")
    md.append("")
    md.append(f"- **Risk-Score: {risk['score']} ({risk['level']})** "
              f"— {risk['active_count']} offene Findings gehen in den Score ein "
              "(Geschlossen/False Positive zählen nicht mit)")
    md.append(f"- Hosts: **{len(hosts)}**")
    md.append(f"- Services: **{len(services)}**")
    md.append(f"- Findings: **{len(findings)}** "
              f"(Critical: {sev_count[Severity.CRITICAL]}, High: {sev_count[Severity.HIGH]}, "
              f"Medium: {sev_count[Severity.MEDIUM]}, Low: {sev_count[Severity.LOW]}, "
              f"Info: {sev_count[Severity.INFO]})")
    md.append(f"- Aufgaben erledigt: **{done}/{len(tasks)}**")
    md.append(f"- Loot/Credentials: **{len(loot)}**")
    md.append("")

    # Engagement-Zeitplan (Rules-of-Engagement-Zeitfenster, Blackout-Zeiten, Meilensteine)
    timeline_entries = d["timeline"]
    if timeline_entries:
        md.append("## Engagement-Zeitplan")
        md.append("")
        md.append("| Art | Titel | Start | Ende | Notiz |")
        md.append("|-----|-------|-------|------|-------|")
        for t in timeline_entries:
            md.append(f"| {_TIMELINE_LABEL.get(t.kind, t.kind)} | {t.title} | "
                      f"{t.start_ts or '-'} | {t.end_ts or '-'} | {t.note or '-'} |")
        md.append("")

    # Programm-/Auftrags-Regeln (z.B. Bug-Bounty-Scope) -- was war erlaubt?
    engagement_policy = d["policy"]
    if policy_mod.has_any_answer(engagement_policy):
        md.append("## Programm-Regeln")
        md.append("")
        md.append("_Getestet unter folgenden vom Auftraggeber/Programm vorgegebenen Einschränkungen:_")
        md.append("")
        md.append("| Regel | Status |")
        md.append("|-------|--------|")
        for row in policy_mod.summary_rows(engagement_policy):
            md.append(f"| {row['label']} | {row['value']} |")
        if engagement_policy.rate_limit_note:
            md.append(f"| Rate-Limit | {engagement_policy.rate_limit_note} |")
        if engagement_policy.scope_note:
            md.append(f"| Scope-Hinweis | {engagement_policy.scope_note} |")
        if engagement_policy.program_url:
            md.append(f"| Programm-Link | {engagement_policy.program_url} |")
        md.append("")

    # Findings
    md.append("## Findings")
    md.append("")
    if not findings:
        md.append("_Keine Findings erfasst._")
    for f in findings:
        loc = report_data.location_of(repo, f)
        loc = f" — {loc}" if loc else ""
        md.append(f"### [{f.severity.value}] {f.title}{loc}")
        md.append("")
        md.append(f"- **Kategorie:** {f.category.value}")
        md.append(f"- **Status:** {f.status.value}")
        if f.cvss_score is not None:
            vec = f" (`{f.cvss_vector}`)" if f.cvss_vector else ""
            md.append(f"- **CVSS:** {f.cvss_score}{vec}")
        if f.epss_score is not None:
            md.append(f"- **EPSS:** {f.epss_score:.3f} (Perzentil {f.epss_percentile:.2f})")
        if f.attack_technique:
            name = f" – {f.attack_technique_name}" if f.attack_technique_name else ""
            md.append(f"- **ATT&CK:** {f.attack_technique}{name}")
        md.append(f"- **Erkennung:** {'automatisch' if f.auto else 'manuell'}")
        md.append("")
        md.append(f.description or "_Keine Beschreibung._")
        md.append("")
        if f.remediation:
            md.append(f"**Remediation:** {f.remediation}")
            md.append("")
        changes = d["history_by_finding"].get(f.id, [])
        if changes:
            md.append("**Status-Verlauf:**")
            md.append("")
            for h in changes:
                note = f" — {h.note}" if h.note else ""
                md.append(f"- `{h.ts}` {h.old_status} → {h.new_status}{note}")
            md.append("")
        evs = ev_by_finding.get(f.id, [])
        if evs:
            md.append("**Belege:**")
            md.append("")
            for ev in evs:
                cap = ev.description or Path(ev.path).name
                is_img = (ev.kind or "").lower() == "screenshot" or \
                    Path(ev.path).suffix.lower() in {".png", ".jpg", ".jpeg", ".gif", ".webp", ".bmp"}
                if is_img:
                    md.append(f"![{cap}]({_image_link(root, ev.path, folder)})")
                    md.append(f"*{cap}*")
                else:
                    md.append(f"- `[{ev.kind}]` {cap} — `{ev.path}`")
                md.append("")

    # Hosts & Services
    md.append("## Hosts & Services")
    md.append("")
    for h in hosts:
        title = h.hostname or h.address
        md.append(f"### {title} ({h.address})")
        if h.os_guess:
            md.append(f"- OS: {h.os_guess}")
        md.append("")
        md.append("| Port | Proto | Service | Produkt | Version |")
        md.append("|------|-------|---------|---------|---------|")
        for s in [s for s in services if s.host_id == h.id]:
            md.append(f"| {s.port} | {s.protocol} | {s.name or '-'} | {s.product or '-'} | {s.version or '-'} |")
        md.append("")

    # Attack Path
    md.append("## Attack Path")
    md.append("")
    md.append("```mermaid")
    md.append(graph.to_mermaid(repo))
    md.append("```")
    md.append("")

    # Offene Aufgaben
    open_tasks = [t for t in tasks if t.status != TaskStatus.DONE]
    md.append("## Offene Aufgaben")
    md.append("")
    if not open_tasks:
        md.append("_Alle Aufgaben erledigt._")
    for t in open_tasks:
        md.append(f"- [ ] {t.title} _({t.status.value})_")
    md.append("")

    # Journal / Timeline
    md.append("## Timeline (Journal)")
    md.append("")
    for e in journal:
        md.append(f"- `{e.ts}` **{e.action}**" + (f" — {e.detail}" if e.detail else ""))
    md.append("")

    return "\n".join(md)


def build_learning_markdown(repo: Repository, project: str) -> str:
    """Didaktischer Lern-Report: chronologische Schritte mit Erklärungen.

    Verknüpft die echten ausgeführten Tools (Run-History) und Findings mit der
    kuratierten Wissensbasis (knowledge.py) zu einem 'Was/Warum/Ergebnis'-Bericht.
    Ziel: aus einem Engagement eine nachvollziehbare Lektion machen.
    """
    runs = repo.list_runs()
    findings = sorted(repo.list_findings(), key=lambda f: SEVERITY_ORDER.get(f.severity, 9))
    loot = repo.list_loot()
    hosts = repo.list_hosts()

    md: list[str] = []
    md.append(f"# Lern-Report: {project}")
    md.append("")
    md.append(f"_Erzeugt: {_now()} · PentOS_")
    md.append("")
    md.append("> Dieser Report erklärt **was** gemacht wurde, **warum** an dieser Stelle "
              "und **wie** das Ergebnis zu lesen ist. Erklärungen stammen aus der "
              "geprüften PentOS-Wissensbasis, nicht aus automatischer Generierung.")
    md.append("")

    # Überblick
    md.append("## Überblick")
    md.append("")
    md.append(f"- Ausgeführte Tool-Läufe: **{len(runs)}**")
    md.append(f"- Findings: **{len(findings)}**")
    md.append(f"- Gefundene Credentials/Loot: **{len(loot)}**")
    md.append(f"- Hosts: **{len(hosts)}**")
    md.append("")

    # Vorgehensschritte (chronologisch nach Run-History)
    md.append("## Vorgehen Schritt für Schritt")
    md.append("")
    if not runs:
        md.append("_Keine Tool-Läufe protokolliert. Führe Tools über `pentos run`/`pentos sweep` aus._")
        md.append("")
    for i, r in enumerate(runs, 1):
        spec = tool_registry.get(r.tool)
        phase = knowledge.PHASE_BY_CATEGORY.get(spec.category, "Schritt") if spec else "Schritt"
        md.append(f"### Schritt {i}: {r.tool} — {phase}")
        md.append("")
        if r.command:
            md.append("```bash")
            md.append(r.command)
            md.append("```")
            md.append("")
        info = knowledge.tool_info(r.tool)
        if info:
            md.append(f"**Was macht das?** {info['what']}")
            md.append("")
            md.append(f"**Warum hier?** {info['why']}")
            md.append("")
            md.append(f"**Ergebnis lesen:** {info['read']}")
            md.append("")
        else:
            md.append("_Für dieses Tool liegt noch keine Erklärung in der Wissensbasis vor._")
            md.append("")
        meta = []
        if r.target:
            meta.append(f"Ziel: `{r.target}`")
        if r.returncode is not None:
            meta.append(f"Exit-Code: {r.returncode}")
        if r.duration_ms is not None:
            meta.append(f"Dauer: {r.duration_ms} ms")
        if meta:
            md.append("_" + " · ".join(meta) + "_")
            md.append("")

    # Findings mit didaktischer Einordnung
    md.append("## Was wurde gefunden — und was bedeutet es?")
    md.append("")
    if not findings:
        md.append("_Keine Findings erfasst._")
        md.append("")
    for f in findings:
        md.append(f"### [{f.severity.value}] {f.title}")
        md.append("")
        if f.description:
            md.append(f.description)
            md.append("")
        info = knowledge.finding_info(f.title)
        if info:
            md.append(f"**Warum ist das ein Problem?** {info['why']}")
            md.append("")
            md.append(f"**Wie wird es ausgenutzt?** {info['exploit']}")
            md.append("")
            md.append(f"**Wie behebt man es?** {info['fix']}")
            md.append("")

    # Gelernt
    md.append("## Was du hier gelernt hast")
    md.append("")
    phases_used = []
    for r in runs:
        spec = tool_registry.get(r.tool)
        if spec:
            ph = knowledge.PHASE_BY_CATEGORY.get(spec.category)
            if ph and ph not in phases_used:
                phases_used.append(ph)
    if phases_used:
        md.append("Durchlaufene Methodik-Phasen: " + ", ".join(phases_used) + ".")
        md.append("")
    tools_used = sorted({r.tool for r in runs})
    if tools_used:
        md.append("Eingesetzte Werkzeuge: " + ", ".join(f"`{t}`" for t in tools_used) + ".")
        md.append("")
    sev_high = [f for f in findings if f.severity in (Severity.CRITICAL, Severity.HIGH)]
    if sev_high:
        md.append(f"Kritischster Befund: **{sev_high[0].title}** "
                  f"([{sev_high[0].severity.value}]). Das ist der Punkt, der bei einem "
                  "echten Engagement zuerst behoben werden müsste.")
        md.append("")
    md.append("> Tipp: Versuche vor dem nächsten Schritt jeweils selbst zu formulieren, "
              "*warum* du ein Tool einsetzt und *was* du im Output erwartest. Genau dieses "
              "bewusste Begründen ist der eigentliche Lerneffekt.")
    md.append("")

    return "\n".join(md)
