"""Tests für das Web-Dashboard-Backend (FastAPI-API).

Übersprungen, wenn die Web-Extras (fastapi/httpx) nicht installiert sind.
"""
import os
import tempfile

import pytest

pytest.importorskip("fastapi")
pytest.importorskip("httpx")
from fastapi.testclient import TestClient  # noqa: E402


def _client_with_data():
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
    from pentos.models import (Host, Service, Finding, Severity, FindingCategory,
                               FindingStatus, Loot, LootType, Note)
    config.project_path("Box").mkdir(parents=True, exist_ok=True)
    db_mod.init_db(config.db_path("Box"))
    r = Repository(config.db_path("Box"))
    h = r.add_host(Host(address="10.10.10.5", hostname="kenobi", os_guess="Linux", status="up"))
    r.add_service(Service(host_id=h.id, port=22, protocol="tcp", name="ssh"))
    r.add_service(Service(host_id=h.id, port=80, protocol="tcp", name="http"))
    r.add_finding(Finding(title="RCE", severity=Severity.CRITICAL,
                          category=FindingCategory.VULN, status=FindingStatus.UNVERIFIED,
                          host_id=h.id, cvss_score=9.8))
    r.add_finding(Finding(title="Info leak", severity=Severity.LOW,
                          category=FindingCategory.VULN, status=FindingStatus.UNVERIFIED,
                          host_id=h.id))
    r.add_loot(Loot(type=LootType.CREDENTIAL, label="ftp", value="a:b", host_id=h.id))
    r.add_note(Note(title="Plan", body="do things", category="plan"))
    from pentos.web.server import create_app
    return TestClient(create_app("Box", _token="test-token"),
                      headers={"X-Pentos-Token": "test-token"})


def test_projects_endpoint():
    c = _client_with_data()
    data = c.get("/api/projects").json()
    assert "Box" in data["projects"]


def test_summary_counts_and_severity():
    c = _client_with_data()
    s = c.get("/api/project/Box/summary").json()
    assert s["counts"]["hosts"] == 1
    assert s["counts"]["services"] == 2
    assert s["counts"]["findings"] == 2
    assert s["severity"]["Critical"] == 1
    assert s["severity"]["Low"] == 1
    # Risk-Score: Critical(10) + Low(1) = 11 -> "Kritisch" (Critical vorhanden)
    assert s["risk"]["score"] == 11
    assert s["risk"]["level"] == "Kritisch"


def test_summary_counts_done_tasks():
    c = _client_with_data()
    from pentos import config
    from pentos.models import Task, TaskStatus
    from pentos.repository import Repository
    r = Repository(config.db_path("Box"))
    before = c.get("/api/project/Box/summary").json()["counts"]
    t = r.add_task(Task(title="fertig"))
    r.set_task_status(t.id, TaskStatus.DONE)
    r.close()
    after = c.get("/api/project/Box/summary").json()["counts"]
    assert after["tasks_done"] == before["tasks_done"] + 1
    assert after["tasks_total"] == before["tasks_total"] + 1


def test_findings_sorted_by_severity():
    c = _client_with_data()
    f = c.get("/api/project/Box/findings").json()["findings"]
    # Critical muss vor Low kommen
    assert f[0]["severity"] == "Critical"
    assert f[0]["cvss_score"] == 9.8


def test_hosts_include_ports():
    c = _client_with_data()
    h = c.get("/api/project/Box/hosts").json()["hosts"]
    assert h[0]["address"] == "10.10.10.5"
    assert [s["port"] for s in h[0]["services"]] == [22, 80]


def test_loot_and_notes():
    c = _client_with_data()
    assert c.get("/api/project/Box/loot").json()["loot"][0]["type"] == "Credential"
    assert c.get("/api/project/Box/notes").json()["notes"][0]["title"] == "Plan"


def test_unknown_project_404():
    c = _client_with_data()
    assert c.get("/api/project/Nope/summary").status_code == 404


def test_frontend_served():
    c = _client_with_data()
    assert c.get("/").status_code == 200
    assert "text/html" in c.get("/").headers["content-type"]
    assert c.get("/static/app.js").status_code == 200


def test_command_palette_markup_and_wiring_served():
    """Kein JS-Testrunner im Projekt -> zumindest sicherstellen, dass die
    Befehlspaletten-Elemente (Strg+K) tatsächlich ausgeliefert werden und die
    Kernfunktionen im Frontend-Code vorhanden sind. Funktional gegen einen
    echten Browser verifiziert (Fuzzy-Suche, Tastatur, Klick) - siehe
    Commit-Message."""
    c = _client_with_data()
    html = c.get("/").text
    assert 'id="palette"' in html
    assert 'id="palette-input"' in html
    assert 'id="palette-trigger"' in html
    js = c.get("/static/app.js").text
    for fn in ("initPalette", "openPalette", "closePalette", "filterPalette",
              "fuzzyScore", "runSelected", "switchView"):
        assert fn in js, f"{fn} fehlt in app.js"
    # Regressionsguard: der additive Subtitle-Abschlag ("- 2") konnte einen
    # echten kurzen Treffer unter 0 drücken und aus der Trefferliste werfen
    # (z.B. verschwanden bei Eingabe von 'w' alle Nav-Eintraege, weil deren
    # gemeinsames sub='Ansicht wechseln' nur Score 1 lieferte). Der Fix
    # nutzt einen multiplikativen Abschlag (subScore * 0.5), der einen
    # nichtnegativen Score nie negativ machen kann.
    assert "fuzzyScore(q, x.sub) - 2" not in js
    assert "subScore * 0.5" in js
    # AD-Angriffspfad-Ausschnitt (BloodHound-Import) muss mit ausgeliefert werden
    assert "buildAdGraphSvg" in js


# ── #3: Finding-Detail, Graph, Status-Notiz ──────────────────────────────
def test_finding_detail_with_history():
    c = _client_with_data()
    # Finding 1 (RCE) Status setzen, dann Detail prüfen
    c.post("/api/project/Box/finding/1/status",
           json={"status": "Bestätigt", "note": "verifiziert"},
           headers={"origin": "http://127.0.0.1:8787"})
    d = c.get("/api/project/Box/finding/1").json()
    assert d["title"] == "RCE"
    assert d["location"] == "10.10.10.5"
    # Ersteintrag + Wechsel
    assert len(d["history"]) == 2
    assert d["history"][-1]["new"] == "Bestätigt"
    assert d["history"][-1]["note"] == "verifiziert"


def test_finding_detail_404():
    c = _client_with_data()
    assert c.get("/api/project/Box/finding/999").status_code == 404


def test_graph_endpoint_structure():
    c = _client_with_data()
    g = c.get("/api/project/Box/graph").json()
    assert len(g["hosts"]) == 1
    assert len(g["services"]) == 2
    assert len(g["findings"]) == 2
    assert g["hosts"][0]["address"] == "10.10.10.5"
    # Findings nach Severity sortiert (Critical zuerst)
    assert g["findings"][0]["severity"] == "Critical"
    # Kein BloodHound-Import in dieser Fixture -> AD-Abschnitt fehlt
    assert g["ad"] is None


def test_graph_endpoint_includes_ad_section_after_bloodhound_import():
    import json
    from pentos.models import BloodHoundImport
    c = _client_with_data()
    from pentos import config
    from pentos.repository import Repository
    repo = Repository(config.db_path("Box"))
    summary = {
        "domain": "CORP.LOCAL",
        "domain_admins": ["ADMIN.BOB@CORP.LOCAL"],
        "kerberoastable": ["SVC-SQL@CORP.LOCAL"],
        "asrep_roastable": [],
        "unconstrained_delegation": [],
    }
    repo.add_bloodhound_import(BloodHoundImport(domain="CORP.LOCAL", summary_json=json.dumps(summary)))
    repo.close()

    g = c.get("/api/project/Box/graph").json()
    assert g["ad"] is not None
    assert g["ad"]["domain"] == "CORP.LOCAL"
    assert g["ad"]["domain_admins"] == ["ADMIN.BOB@CORP.LOCAL"]
    assert g["ad"]["kerberoastable"] == ["SVC-SQL@CORP.LOCAL"]


def test_status_post_records_note():
    c = _client_with_data()
    c.post("/api/project/Box/finding/2/status",
           json={"status": "Geschlossen", "note": "Retest ok"},
           headers={"origin": "http://127.0.0.1:8787"})
    d = c.get("/api/project/Box/finding/2").json()
    assert d["status"] == "Geschlossen"
    assert any(h["note"] == "Retest ok" for h in d["history"])


# ── Host-Detailansicht ────────────────────────────────────────────────────
def _client_with_host_detail_data():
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
    from pentos.models import (Host, Service, Finding, Severity, FindingCategory,
                               FindingStatus, Loot, LootType, Note)
    config.project_path("Box").mkdir(parents=True, exist_ok=True)
    db_mod.init_db(config.db_path("Box"))
    r = Repository(config.db_path("Box"))
    h1 = r.add_host(Host(address="10.10.10.5", hostname="kenobi", os_guess="Linux", status="up"))
    h2 = r.add_host(Host(address="10.10.10.6", status="up"))
    svc = r.add_service(Service(host_id=h1.id, port=80, protocol="tcp", name="http"))
    # Finding direkt am Host + Finding über den Dienst -> beide müssen im Host-Detail auftauchen.
    r.add_finding(Finding(title="Host-Finding", severity=Severity.HIGH,
                          category=FindingCategory.EXPOSURE,
                          status=FindingStatus.UNVERIFIED, host_id=h1.id))
    r.add_finding(Finding(title="Service-Finding", severity=Severity.CRITICAL,
                          category=FindingCategory.VULN,
                          status=FindingStatus.UNVERIFIED, service_id=svc.id))
    # Finding an einem anderen Host darf NICHT auftauchen.
    r.add_finding(Finding(title="Anderer Host", severity=Severity.LOW,
                          category=FindingCategory.VULN,
                          status=FindingStatus.UNVERIFIED, host_id=h2.id))
    r.add_note(Note(title="gobuster-Notiz", body="…", category="web", host_id=h1.id))
    r.add_note(Note(title="Notiz ohne Host", body="…"))
    r.add_loot(Loot(type=LootType.CREDENTIAL, label="admin:pw", host_id=h1.id))
    from pentos.web.server import create_app
    client = TestClient(create_app("Box", _token="test-token"),
                        headers={"X-Pentos-Token": "test-token"})
    return client, h1.id, h2.id


def test_host_detail_includes_direct_and_service_findings():
    c, h1, _h2 = _client_with_host_detail_data()
    d = c.get(f"/api/project/Box/host/{h1}").json()
    assert d["address"] == "10.10.10.5"
    titles = {f["title"] for f in d["findings"]}
    assert titles == {"Host-Finding", "Service-Finding"}
    # Nach Severity sortiert: Critical vor High
    assert d["findings"][0]["title"] == "Service-Finding"
    assert d["findings"][0]["service"] == "80/tcp"


def test_host_detail_scopes_notes_and_loot_to_host():
    c, h1, h2 = _client_with_host_detail_data()
    d1 = c.get(f"/api/project/Box/host/{h1}").json()
    assert [n["title"] for n in d1["notes"]] == ["gobuster-Notiz"]
    assert [l["label"] for l in d1["loot"]] == ["admin:pw"]
    d2 = c.get(f"/api/project/Box/host/{h2}").json()
    # h2 hat sein eigenes Finding, aber keine Notizen/Loot von h1.
    assert [f["title"] for f in d2["findings"]] == ["Anderer Host"]
    assert d2["notes"] == [] and d2["loot"] == []


def test_host_detail_404():
    c, _h1, _h2 = _client_with_host_detail_data()
    assert c.get("/api/project/Box/host/999").status_code == 404


# ── 2.27.0: KI-Endpoints ─────────────────────────────────────────────────
def test_ai_config_get_defaults():
    c = _client_with_data()
    cfg = c.get("/api/ai/config").json()
    assert "language" in cfg and "auto_model" in cfg and "temperature" in cfg


def test_ai_config_post_updates():
    c = _client_with_data()
    r = c.post("/api/ai/config",
               json={"language": "en", "verbosity": "concise", "temperature": 0.7,
                     "auto_model": True, "persona": "OSCP mentor"},
               headers={"origin": "http://127.0.0.1:8787"})
    assert r.status_code == 200
    cfg = c.get("/api/ai/config").json()
    assert cfg["language"] == "en"
    assert cfg["verbosity"] == "concise"
    assert cfg["temperature"] == 0.7
    assert cfg["auto_model"] is True
    assert cfg["persona"] == "OSCP mentor"


def test_ai_config_temperature_validation():
    c = _client_with_data()
    r = c.post("/api/ai/config", json={"temperature": "abc"},
               headers={"origin": "http://127.0.0.1:8787"})
    assert r.status_code == 422


def test_ai_ask_requires_question():
    c = _client_with_data()
    r = c.post("/api/project/Box/ai/ask", json={"question": "  "},
               headers={"origin": "http://127.0.0.1:8787"})
    assert r.status_code == 422


def test_ai_ask_no_backend():
    # _client_with_data setzt provider=none -> Ask muss 400 liefern
    c = _client_with_data()
    r = c.post("/api/project/Box/ai/ask", json={"question": "Was läuft?"},
               headers={"origin": "http://127.0.0.1:8787"})
    assert r.status_code == 400
