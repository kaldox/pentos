"""Tests für Evidence-Einbettung in Reports (Markdown/HTML/PDF)."""
import os
import struct
import tempfile
import zlib

import pytest


def _png(path, w=20, h=10, rgb=(15, 118, 110)):
    raw = b""
    for _ in range(h):
        raw += b"\x00" + bytes(rgb) * w

    def chunk(t, d):
        c = t + d
        return struct.pack(">I", len(d)) + c + struct.pack(">I", zlib.crc32(c) & 0xffffffff)

    data = (b"\x89PNG\r\n\x1a\n"
            + chunk(b"IHDR", struct.pack(">IIBBBBB", w, h, 8, 2, 0, 0, 0))
            + chunk(b"IDAT", zlib.compress(raw))
            + chunk(b"IEND", b""))
    with open(path, "wb") as fh:
        fh.write(data)


def _project_with_evidence():
    tmp = tempfile.mkdtemp()
    os.environ["PENTOS_CONFIG"] = os.path.join(tmp, "config.yaml")
    open(os.environ["PENTOS_CONFIG"], "w").write(
        f"projects_dir: {tmp}/projects\nlanguage: de\n"
        'ai: {provider: none, base_url: "", model: "", embed_model: x, api_key_env: X, timeout: 5}\n'
    )
    import importlib
    from pentos import config
    importlib.reload(config)
    from pentos import db as db_mod
    from pentos.repository import Repository
    from pentos.models import (Host, Finding, Severity, FindingCategory,
                               FindingStatus, Evidence)
    config.project_path("ev").mkdir(parents=True, exist_ok=True)
    db_mod.init_db(config.db_path("ev"))
    repo = Repository(config.db_path("ev"))
    h = repo.add_host(Host(address="10.10.10.5", hostname="target01"))
    f = repo.add_finding(Finding(title="Upload ausnutzbar", severity=Severity.HIGH,
                                 category=FindingCategory.VULN,
                                 status=FindingStatus.CONFIRMED,
                                 description="RCE via Upload.", host_id=h.id))
    img = os.path.join(tmp, "proof.png")
    _png(img)
    repo.add_evidence(Evidence(kind="screenshot", path=img,
                               description="Shell als www-data", finding_id=f.id))
    repo.add_evidence(Evidence(kind="output", path=os.path.join(tmp, "nc.txt"),
                               description="Listener-Log", finding_id=f.id))
    return repo, "ev", config, tmp


def test_markdown_embeds_image_and_lists_file():
    from pentos import report
    repo, name, _config, _tmp = _project_with_evidence()
    md = report.build_markdown(repo, name)
    assert "**Belege:**" in md
    assert "![Shell als www-data]" in md       # Bild als Markdown-Bild
    assert "[output]" in md                     # Text-Beleg als Referenz
    assert "Listener-Log" in md


def test_html_inlines_image_base64():
    from pentos import export
    repo, name, config, _tmp = _project_with_evidence()
    html = export.build_html(repo, name, cfg=config.load_config())
    assert "Belege:" in html
    assert "data:image/png;base64," in html     # Bild base64-inline (self-contained)
    assert "Shell als www-data" in html
    assert "Listener-Log" in html               # Text-Beleg gelistet


def test_pdf_with_evidence_builds():
    pytest.importorskip("reportlab")
    from pentos import export
    repo, name, config, tmp = _project_with_evidence()
    out = os.path.join(tmp, "report.pdf")
    export.build_pdf(repo, name, out, cfg=config.load_config())
    assert os.path.exists(out)
    with open(out, "rb") as fh:
        assert fh.read(5) == b"%PDF-"


def test_evidence_without_finding_not_embedded():
    """Evidence ohne finding_id darf NICHT unter Findings auftauchen."""
    from pentos import report
    from pentos.models import Evidence
    repo, name, _config, tmp = _project_with_evidence()
    repo.add_evidence(Evidence(kind="output", path=os.path.join(tmp, "lose.txt"),
                               description="loser Beleg", finding_id=None))
    md = report.build_markdown(repo, name)
    assert "loser Beleg" not in md


# ── `pentos evidence add` legt die Datei im Projekt ab ────────────────────────
def _cli_project(tmp_path, monkeypatch):
    """Leeres Projekt "box" mit einem Finding. Gibt (App, Projektordner, config) zurück."""
    monkeypatch.setenv("PENTOS_CONFIG", str(tmp_path / "config.yaml"))
    (tmp_path / "config.yaml").write_text(
        f"projects_dir: {(tmp_path / 'projects').as_posix()}\nlanguage: de\n"
        'ai: {provider: none, base_url: "", model: "", embed_model: x, api_key_env: X, timeout: 5}\n',
        encoding="utf-8")
    import importlib
    from pentos import config
    importlib.reload(config)
    from typer.testing import CliRunner
    from pentos.cli import app as app_mod
    importlib.reload(app_mod)

    def run(*args):
        return CliRunner().invoke(app_mod.app, list(args))
    assert run("project", "new", "box").exit_code == 0
    assert run("finding", "add", "Upload ausnutzbar").exit_code == 0
    return run, config.project_path("box"), config


def test_evidence_survives_other_folder_and_missing_original(tmp_path, monkeypatch):
    run, root, config = _cli_project(tmp_path, monkeypatch)
    downloads, elsewhere = tmp_path / "downloads", tmp_path / "anderswo"
    downloads.mkdir(), elsewhere.mkdir()
    _png(downloads / "mein beweis.png")
    monkeypatch.chdir(downloads)
    r = run("evidence", "add", "./mein beweis.png", "--kind", "screenshot", "--finding", "1")
    assert r.exit_code == 0, r.output
    assert (root / "evidence" / "mein beweis.png").is_file()

    (downloads / "mein beweis.png").unlink()        # Original weg, Report aus einem anderen Ordner
    monkeypatch.chdir(elsewhere)
    assert run("report", "--html").exit_code == 0
    assert "data:image/png;base64," in (root / "reports" / "report.html").read_text(encoding="utf-8")
    assert run("report").exit_code == 0
    md = (root / "reports" / "report.md").read_text(encoding="utf-8")
    link = md.split("![mein beweis.png](")[1].split(")")[0]
    from urllib.parse import unquote
    assert " " not in link and (root / "reports" / unquote(link)).is_file()


def test_evidence_travels_with_export(tmp_path, monkeypatch):
    run, root, config = _cli_project(tmp_path, monkeypatch)
    _png(tmp_path / "shot.png")
    run("evidence", "add", str(tmp_path / "shot.png"), "--kind", "screenshot", "--finding", "1")
    archive = tmp_path / "box.zip"
    assert run("project", "export", "--out", str(archive)).exit_code == 0
    import shutil
    shutil.rmtree(root)                             # wie auf einem anderen Rechner:
    (tmp_path / "shot.png").unlink()                # dort gibt es auch das Original nicht
    assert run("project", "import", str(archive), "--name", "kopie").exit_code == 0
    from pentos import export
    from pentos.repository import Repository
    repo = Repository(config.db_path("kopie"))
    assert "data:image/png;base64," in export.build_html(repo, "kopie", cfg=config.load_config())
    repo.close()


def test_evidence_same_name_keeps_both_files(tmp_path, monkeypatch):
    run, root, _config = _cli_project(tmp_path, monkeypatch)
    for folder, color in (("a", (1, 2, 3)), ("b", (4, 5, 6)), ("c", (4, 5, 6))):
        (tmp_path / folder).mkdir()
        _png(tmp_path / folder / "shot.png", rgb=color)
        assert run("evidence", "add", str(tmp_path / folder / "shot.png")).exit_code == 0
    # b hat einen anderen Inhalt als a, c denselben wie b
    assert sorted(p.name for p in (root / "evidence").iterdir()) == ["shot-2.png", "shot.png"]


def test_evidence_add_inside_project_does_not_copy(tmp_path, monkeypatch):
    run, root, _config = _cli_project(tmp_path, monkeypatch)
    _png(root / "screenshots" / "drin.png")
    r = run("evidence", "add", str(root / "screenshots" / "drin.png"))
    assert "screenshots/drin.png" in r.output
    assert not list((root / "evidence").iterdir())


def test_evidence_add_missing_file_fails(tmp_path, monkeypatch):
    run, _root, _config = _cli_project(tmp_path, monkeypatch)
    r = run("evidence", "add", str(tmp_path / "tippfehler.png"))
    assert r.exit_code == 1 and "Datei nicht gefunden" in r.output
    assert "tippfehler" not in run("evidence", "list").output
