"""`pentos --version`: Die Fehlervorlage auf GitHub fragt nach der Version."""
from typer.testing import CliRunner

import pentos
from pentos.cli.app import app


def test_version_option():
    r = CliRunner().invoke(app, ["--version"])
    assert r.exit_code == 0
    assert r.output.strip() == f"PentOS {pentos.__version__}"


def test_help_still_lists_the_commands():
    out = CliRunner().invoke(app, ["--help"]).output
    assert "Knowledge-Driven" in out and "project" in out and "--version" in out
