"""Erst ein schneller Scan über alle Ports, dann einer mit -sC -sV: Der zweite Import muss
Versionen, Hostnamen und Skript-Ergebnisse nachtragen. Früher blieb alles beim ersten Stand,
und die Findings aus den Skripten fehlten ohne Hinweis."""
import importlib

import pytest
from typer.testing import CliRunner

QUICK = """<?xml version="1.0"?><nmaprun><host><status state="up"/><address addr="10.0.0.5" addrtype="ipv4"/><ports>
<port protocol="tcp" portid="21"><state state="open"/><service name="ftp" method="table" conf="3"/></port>
<port protocol="tcp" portid="5000"><state state="open"/><service name="upnp" method="table" conf="3"/></port>
</ports></host></nmaprun>"""
DETAILED = """<?xml version="1.0"?><nmaprun><host><status state="up"/><address addr="10.0.0.5" addrtype="ipv4"/>
<hostnames><hostname name="box.local" type="PTR"/></hostnames><ports>
<port protocol="tcp" portid="21"><state state="open"/>
<service name="ftp" product="vsftpd" version="3.0.5" method="probed" conf="10"/>
<script id="ftp-anon" output="Anonymous FTP login allowed (FTP code 230)"/></port>
<port protocol="tcp" portid="5000"><state state="open"/>
<service name="http" product="Werkzeug httpd" version="3.0" method="probed" conf="10"/></port>
</ports></host></nmaprun>"""


@pytest.fixture
def project(tmp_path, monkeypatch):
    monkeypatch.setenv("PENTOS_CONFIG", str(tmp_path / "config.yaml"))
    (tmp_path / "config.yaml").write_text(
        f"projects_dir: {(tmp_path / 'projects').as_posix()}\nlanguage: de\n"
        'ai: {provider: none, base_url: "", model: "", embed_model: x, api_key_env: X, timeout: 5}\n',
        encoding="utf-8")
    from pentos import config
    importlib.reload(config)
    from pentos.cli import app as app_mod
    from pentos.repository import Repository

    def scan(command, xml):
        (tmp_path / "scan.xml").write_text(xml, encoding="utf-8")
        r = CliRunner().invoke(app_mod.app, ["scan", command, str(tmp_path / "scan.xml")])
        assert r.exit_code == 0, r.output
        return r.output

    def state():
        repo = Repository(config.db_path("box"))
        try:
            return (repo.list_hosts()[0], {s.port: s for s in repo.list_services()},
                    [f.title for f in repo.list_findings()], [e.action for e in repo.journal()])
        finally:
            repo.close()
    assert CliRunner().invoke(app_mod.app, ["project", "new", "box"]).exit_code == 0
    return scan, state


def test_detailed_scan_completes_the_quick_one(project):
    scan, state = project
    scan("import-nmap", QUICK)
    scan("import-nmap", DETAILED)
    host, services, findings, journal = state()
    assert host.hostname == "box.local"
    assert (services[21].product, services[21].version) == ("vsftpd", "3.0.5")
    assert services[5000].name == "http"
    assert sorted(findings) == ["Anonymer FTP-Zugriff erlaubt", "Unverschlüsseltes HTTP"]
    assert journal.count("Service aktualisiert") == 2
    assert "Keine Änderungen" in scan("diff", DETAILED)


def test_quick_scan_afterwards_removes_nothing(project):
    scan, state = project
    for xml in (DETAILED, QUICK, DETAILED):
        scan("import-nmap", xml)
    _host, services, findings, journal = state()
    assert (services[5000].name, services[5000].version) == ("http", "3.0")
    assert len(findings) == 2 and "Service aktualisiert" not in journal


def test_other_software_does_not_inherit_the_old_version(project):
    scan, state = project
    scan("import-nmap", DETAILED)
    scan("import-nmap", DETAILED.replace('product="vsftpd" version="3.0.5"', 'product="ProFTPD"'))
    ftp = state()[1][21]
    assert (ftp.product, ftp.version) == ("ProFTPD", None)
