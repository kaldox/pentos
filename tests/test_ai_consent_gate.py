"""Regression: 'ai explain-finding' und 'ai enum' müssen wie alle anderen
KI-Befehle über _confirm_ai_send laufen (Cloud-Zustimmungsabfrage), statt
das KI-Backend direkt und ungefragt aufzurufen.
"""
import os
import tempfile

from typer.testing import CliRunner


def _project_with_finding_and_service():
    cfg = tempfile.mkdtemp()
    os.environ["PENTOS_CONFIG"] = os.path.join(cfg, "config.yaml")
    open(os.environ["PENTOS_CONFIG"], "w").write(
        f"projects_dir: {cfg}/projects\nlanguage: de\n"
        'ai: {provider: none, base_url: "", model: "", embed_model: x, api_key_env: X, timeout: 5}\n'
    )
    import importlib
    from pentos import config
    importlib.reload(config)
    from pentos import db as db_mod
    from pentos.repository import Repository
    from pentos.models import Host, Service, Finding, Severity, FindingCategory, FindingStatus
    config.project_path("k").mkdir(parents=True, exist_ok=True)
    db_mod.init_db(config.db_path("k"))
    repo = Repository(config.db_path("k"))
    h = repo.add_host(Host(address="10.10.10.5"))
    svc = repo.add_service(Service(host_id=h.id, port=80, protocol="tcp", name="http"))
    f = repo.add_finding(Finding(title="Test-Finding", severity=Severity.LOW,
                                 category=FindingCategory.OTHER, status=FindingStatus.UNVERIFIED,
                                 host_id=h.id))
    repo.close()
    config.set_active_project("k")
    import importlib as il
    from pentos.cli import app as app_mod
    il.reload(app_mod)
    return app_mod.app, f.id, svc.id


def _use_provider(provider):
    from pentos import config
    cfg = config.load_config()
    cfg["ai"]["provider"] = provider
    config.save_config(cfg)


def test_explain_finding_and_enum_ask_before_sending(monkeypatch):
    app, fid, sid = _project_with_finding_and_service()
    _use_provider("openai")
    from pentos import ai

    def must_not_send(*_a, **_k):
        raise AssertionError("ohne Zustimmung gesendet")
    monkeypatch.setattr(ai.requests, "post", must_not_send)
    for args in (["ai", "explain-finding", str(fid)], ["ai", "enum", str(sid)]):
        r = CliRunner().invoke(app, args, input="n\n")
        assert r.exit_code == 0, r.output
        assert "externen Anbieter" in r.output
        assert "Abgebrochen" in r.output


def test_explain_finding_and_enum_answer_offline_without_backend():
    # Provider "none": Es geht nichts hinaus, also gibt es auch nichts zu fragen.
    app, fid, sid = _project_with_finding_and_service()
    for args in (["ai", "explain-finding", str(fid)], ["ai", "enum", str(sid)]):
        r = CliRunner().invoke(app, args)
        assert r.exit_code == 0, r.output
        assert "[Offline-Modus]" in r.output
        assert "Abgebrochen" not in r.output
