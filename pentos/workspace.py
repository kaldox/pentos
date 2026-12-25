"""
Workspace-Verwaltung: legt die Ordnerstruktur eines Projekts an und
bewahrt Beweisdateien darin auf.
"""
from __future__ import annotations

import filecmp
import shutil
from pathlib import Path

from . import config


def create_workspace(name: str) -> Path:
    """Legt den vollständigen Workspace für ein Projekt an und gibt den Pfad zurück."""
    root = config.project_path(name)
    root.mkdir(parents=True, exist_ok=True)
    # Nur der Owner darf den Projektordner überhaupt betreten (rwx für den
    # Rest ist irrelevant, wenn schon das Durchqueren des Wurzelordners
    # verweigert wird) -- schützt Loot/Credentials/DB vor anderen lokalen
    # Nutzern auf Mehrbenutzer-Systemen. Siehe config.harden().
    config.harden(root, 0o700)
    for sub in config.WORKSPACE_DIRS:
        (root / sub).mkdir(parents=True, exist_ok=True)
    # README im Projekt für den Menschen
    readme = root / "README.md"
    if not readme.exists():
        readme.write_text(
            f"# Pentest-Workspace: {name}\n\n"
            "Automatisch angelegt von PentOS.\n\n"
            "Struktur:\n"
            + "\n".join(f"- `{d}/`" for d in config.WORKSPACE_DIRS)
            + "\n",
            encoding="utf-8",
        )
    return root


def store_evidence(root: Path, source: Path) -> str:
    """Legt eine Beweisdatei unter `evidence/` ab und gibt ihren Pfad relativ
    zum Projektordner zurück. Als Kopie im Projekt überlebt sie das Aufräumen
    im Download-Ordner, landet im Export und steht nach einem Import wieder
    richtig da. Liegt sie schon im Projekt, wird nichts kopiert."""
    root, source = root.resolve(), source.resolve()
    if root not in source.parents:
        target, n = root / "evidence" / source.name, 2
        while target.exists() and not filecmp.cmp(source, target, shallow=False):
            target = target.with_name(f"{source.stem}-{n}{source.suffix}")
            n += 1
        target.parent.mkdir(parents=True, exist_ok=True)
        if not target.exists():
            shutil.copy2(source, target)
        source = target
    return source.relative_to(root).as_posix()


def evidence_file(root: Path, path: str) -> Path:
    """Wo die Datei eines Evidence-Eintrags liegt. Relative Pfade gelten ab dem
    Projektordner. Ältere Einträge halten den Pfad so fest, wie er eingegeben
    wurde: Sie gelten weiter, solange die Datei dort zu finden ist."""
    in_project = root / path
    return in_project if in_project.exists() else Path(path)


def list_projects() -> list[str]:
    base = config.projects_dir()
    return sorted(
        p.name
        for p in base.iterdir()
        if p.is_dir() and not p.name.startswith(".")
    )
