"""
Gemeinsame Infrastruktur für die CLI-Befehlsmodule.

Bewusst ohne Abhängigkeit auf `pentos.cli.app` (das Haupt-`app`-Objekt) --
die einzelnen Befehlsgruppen-Module (workspace.py, findings.py, ...)
importieren nur von hier, `app.py` importiert wiederum die fertigen
Typer-Sub-Apps aus diesen Modulen. Keine Zirkelbezüge in beide Richtungen.
"""
from __future__ import annotations

import re
from typing import Optional

import typer
from rich.console import Console
from rich.errors import MarkupError
from rich.text import Text

from .. import config
from ..repository import Repository

# Rich liest [so etwas] als Auszeichnung. In Bannern, Titeln und Tool-Ausgaben
# steht es aber auch als Text: "[critical] [http]" von nuclei verschwände, ein
# "[/search]" bräche den Befehl ab. Darum gelten nur die Auszeichnungen, die
# PentOS selbst setzt, alles andere bleibt Text.
_OWN_TAGS = ("bold|dim|red|green|yellow|cyan|dark_orange|grey30|grey50"
             "|bold red|bold green|bold yellow|bold cyan|bold white on red")
_FOREIGN_TAG = re.compile(rf"(?<!\\)\[(?=[a-z#/@])(?!/?(?:{_OWN_TAGS})?\])")


class _Console(Console):
    def render_str(self, text: str, *, markup: Optional[bool] = None, **kwargs) -> Text:
        if markup is not False:
            try:
                return super().render_str(_FOREIGN_TAG.sub(r"\\[", text), markup=markup, **kwargs)
            except MarkupError:     # fremder Text mit einer eigenen Auszeichnung, etwa "[/red]"
                pass
        return super().render_str(text, markup=False, **kwargs)


# emoji=False: Rich machte sonst aus ":100:" in einer passwd-Zeile ein Symbol
console = _Console(emoji=False)

# Auf Windows läuft stdout gerne in einer nicht-UTF-8-Codepage (z.B. cp1252 als
# Konsolen-Default, oder wenn `pentos`/`python -m pentos` als Subprozess ohne
# PYTHONUTF8=1 / PYTHONIOENCODING=utf-8 aufgerufen wird). Rich schreibt in dem
# Fall roh in den Stream, und ein UnicodeEncodeError für Zeichen wie ●, →, ✓
# oder ⚠ lässt den Befehl abstürzen statt die Ausgabe zu zeigen. Deshalb hier
# durchgängig ASCII-Ersatzzeichen für Marker/Status-Symbole in Rich-Ausgaben.
SYM_BULLET = "*"     # aktives Projekt / Prioritäts-Bullet
SYM_ARROW = "->"     # Statuswechsel / Wertübergänge
SYM_NEXT = ">>"      # "Nächste Schritte"-Panels
SYM_WARN = "!"       # Warnhinweis
SYM_OK = "x"         # erledigt / installiert (grün)
SYM_MISSING = "-"    # fehlt / nicht installiert (rot)
SYM_SKIP = ">"       # übersprungen (gelb)
SYM_PENDING = "."    # offen / ausstehend (dim)
BAR_FULL = "#"       # Fortschrittsbalken: gefüllt
BAR_EMPTY = "-"      # Fortschrittsbalken: leer


def _active_or_exit() -> str:
    name = config.get_active_project()
    if not name:
        console.print("[red]Kein aktives Projekt.[/red] Lege eines an: "
                      "[cyan]pentos project new <name>[/cyan]")
        raise typer.Exit(1)
    return name


def _repo() -> tuple[Repository, str]:
    name = _active_or_exit()
    return Repository(config.db_path(name)), name
