"""Tests für den nmap-XML-Importer (pentos.importers.nmap).

Bisher ohne eigene Testdatei -- ergänzt hier im Zuge der defusedxml-
Migration (SECURITY.md): ein Regressionstest für den Normalfall plus einen
für die eigentliche Sicherheitseigenschaft (Entity-Expansion-DoS wird
abgelehnt statt stillschweigend expandiert).
"""
import defusedxml.common
import pytest

from pentos.importers.nmap import parse_nmap_xml

_BASIC_NMAP_XML = """<?xml version="1.0"?>
<nmaprun>
  <host>
    <status state="up"/>
    <address addr="10.0.0.5" addrtype="ipv4"/>
    <hostnames><hostname name="target.local"/></hostnames>
    <ports>
      <port protocol="tcp" portid="22">
        <state state="open"/>
        <service name="ssh" product="OpenSSH" version="9.6"/>
      </port>
    </ports>
  </host>
</nmaprun>"""

_BILLION_LAUGHS = """<?xml version="1.0"?>
<!DOCTYPE lolz [
 <!ENTITY lol "lol">
 <!ENTITY lol1 "&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;">
]>
<nmaprun>&lol1;</nmaprun>"""


def test_parse_nmap_xml_extracts_host_and_service(tmp_path):
    p = tmp_path / "scan.xml"
    p.write_text(_BASIC_NMAP_XML, encoding="utf-8")
    result = parse_nmap_xml(p)
    assert len(result) == 1
    host, services = result[0]
    assert host.address == "10.0.0.5"
    assert host.hostname == "target.local"
    assert len(services) == 1
    assert services[0].port == 22
    assert services[0].product == "OpenSSH"


def test_parse_nmap_xml_rejects_entity_expansion(tmp_path):
    """Eine praeparierte 'nmap-XML'-Datei (z.B. aus einer geteilten Scan-
    Ergebnisdatei) darf nicht stillschweigend expandiert werden -- ein
    klarer Fehler ist hier das gewuenschte Verhalten (siehe defusedxml-
    Migration, SECURITY.md)."""
    p = tmp_path / "evil.xml"
    p.write_text(_BILLION_LAUGHS, encoding="utf-8")
    with pytest.raises(defusedxml.common.EntitiesForbidden):
        parse_nmap_xml(p)


# Aufbau wie in docs/nmap.dtd: Host-Skripte stehen unter <hostscript>, nicht beim Port.
def _smb_scan(tmp_path, output, ports=(445, 139)):
    p = tmp_path / "smb.xml"
    port_xml = "".join(f'<port protocol="tcp" portid="{n}"><state state="open"/></port>' for n in ports)
    p.write_text(f"""<?xml version="1.0"?><nmaprun><host><status state="up"/>
<address addr="10.0.0.7" addrtype="ipv4"/><ports>{port_xml}</ports>
<hostscript><script id="clock-skew" output="mean: 2s"/>
<script id="smb2-security-mode" output="&#xa;  3:1:1: &#xa;    {output}"/></hostscript></host></nmaprun>""",
                 encoding="utf-8")
    return {s.port: s for s in parse_nmap_xml(p)[0][1]}


def test_smb_host_script_reaches_the_signing_rule(tmp_path):
    from pentos.findings_rules import detect_for_service
    services = _smb_scan(tmp_path, "Message signing enabled but not required")
    assert [f.title for f in detect_for_service(services[445])] == ["SMB Signing Disabled"]
    assert services[139].extra is None and "clock-skew" not in services[445].extra
    assert _smb_scan(tmp_path, "Message signing enabled but not required", ports=(139,))[139].extra
    assert not detect_for_service(_smb_scan(tmp_path, "Message signing enabled and required")[445])


def test_host_scripts_without_smb_port_are_ignored(tmp_path):
    assert _smb_scan(tmp_path, "Message signing enabled but not required", ports=(80,))[80].extra is None
