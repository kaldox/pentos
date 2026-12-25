"""Fremder Text in der CLI-Ausgabe: Banner, Titel und Tool-Ausgaben enthalten
eckige Klammern, die Rich als Auszeichnung liest. Früher verschwanden sie, und
ein "[/search]" im Titel ließ `finding list` bei jedem Aufruf abstürzen."""
import importlib

import pytest
from typer.testing import CliRunner

NMAP = """<?xml version="1.0"?>
<nmaprun scanner="nmap"><host><status state="up"/><address addr="10.10.10.5" addrtype="ipv4"/>
<ports><port protocol="tcp" portid="21"><state state="open"/>
<service name="ftp" product="[/red] vs[bold]ftpd [/INST] [link=http://x]"/></port></ports></host></nmaprun>
"""


@pytest.fixture
def run(tmp_path, monkeypatch):
    monkeypatch.setenv("PENTOS_CONFIG", str(tmp_path / "config.yaml"))
    (tmp_path / "config.yaml").write_text(
        f"projects_dir: {(tmp_path / 'projects').as_posix()}\nlanguage: de\n"
        'ai: {provider: none, base_url: "", model: "", embed_model: x, api_key_env: X, timeout: 5}\n',
        encoding="utf-8")
    from pentos import config
    importlib.reload(config)
    from pentos.cli import _shared, app as app_mod
    # breites Fenster, sonst bricht die Tabelle die Texte um
    monkeypatch.setattr(_shared.console, "_width", 200)
    monkeypatch.setattr(_shared.console, "_height", 50)

    def _run(*args):
        r = CliRunner().invoke(app_mod.app, list(args))
        assert r.exit_code == 0, (args, r.output, r.exception)
        return r.output
    _run("project", "new", "box")
    return _run


def test_banner_with_brackets_is_shown_as_text(run, tmp_path):
    (tmp_path / "scan.xml").write_text(NMAP, encoding="utf-8")
    run("scan", "import-nmap", str(tmp_path / "scan.xml"))
    for args in (("service", "list"), ("note", "show", "1")):
        assert "[/red] vs[bold]ftpd [/INST] [link=http://x]" in run(*args)
    run("dashboard")


def test_titles_and_tool_output_keep_their_brackets(run):
    run("finding", "add", "XSS in [/search] über [q]")
    assert "XSS in [/search] über [q]" in run("finding", "list")
    assert "XSS in [/search] über [q]" in run("finding", "history", "1")
    run("note", "add", "nuclei [http]", "--body", "[CVE-2021-41773] [http] [critical] http://10.10.10.5/")
    out = run("note", "show", "1")
    assert "nuclei [http]" in out and "[CVE-2021-41773] [http] [critical] http://10.10.10.5/" in out


def test_no_emoji_in_passwd_line(run):
    run("loot", "add", "games:x:5:100:games", "--type", "cred")
    assert "games:x:5:100:games" in run("loot", "list")


def test_own_markup_still_works():
    from pentos.cli._shared import console
    text = console.render_str("[bold red]!![/bold red] [green]ok[/] [http] pip install -e \".[web]\"")
    assert text.plain == '!! ok [http] pip install -e ".[web]"'
    assert {"bold red", "green"} <= {str(s.style) for s in text.spans}


def test_every_style_used_in_the_cli_is_known():
    """Wer eine neue Farbe benutzt, muss sie in _OWN_TAGS eintragen, sonst stünde sie
    als "[bold yellow]" im Terminal."""
    import re
    from pathlib import Path
    from rich.errors import StyleSyntaxError
    from rich.style import Style
    from pentos import cli
    from pentos.cli._shared import _OWN_TAGS
    known = set(_OWN_TAGS.split("|"))
    for source in Path(cli.__file__).parent.glob("*.py"):
        for tag in re.findall(r"\[/?([a-z][a-z0-9_ ]+)\]", source.read_text(encoding="utf-8")):
            try:
                Style.parse(tag)
            except StyleSyntaxError:
                continue        # gewöhnlicher Python-Code wie list[str]
            assert tag in known, f"{source.name}: [{tag}]"
