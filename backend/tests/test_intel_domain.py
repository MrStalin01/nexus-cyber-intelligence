import asyncio
import datetime as dt
import ssl

import httpx
import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from nexus.intel import domain as dom


def test_normalize_domain():
    assert dom.normalize_domain("https://WWW.Ejemplo.com/ruta") == "www.ejemplo.com"
    assert dom.normalize_domain("münchen.de") == "xn--mnchen-3ya.de"
    for bad in ("localhost", "-a.com", "a..com", "1.2.3.4", "ejemplo.com;rm", ""):
        with pytest.raises(ValueError):
            dom.normalize_domain(bad)


def test_email_security_findings():
    e = dom.email_security({"TXT": ["v=spf1 include:_spf.google.com ~all"], "CAA": ['0 issue "letsencrypt.org"']}, ["v=DMARC1; p=none; rua=mailto:x@y"])
    assert e["spf"].startswith("v=spf1") and e["dmarc_policy"] == "none"
    assert any("p=none" in n for n in e["notes"]) and not any("CAA" in n for n in e["notes"])
    e2 = dom.email_security({"TXT": []}, [])
    assert e2["spf"] is None and len(e2["notes"]) == 3


class FakeAnswer(list):
    def __init__(self, items, ttl=300):
        super().__init__(items)
        self.rrset = type("R", (), {"ttl": ttl})()


class FakeTxt:
    def __init__(self, s):
        self.strings = [s.encode()]


class FakeResolver:
    nameservers = ["192.0.2.53"]

    async def resolve(self, name, rtype):
        import dns.resolver
        if name == "ejemplo.com" and rtype == "A":
            return FakeAnswer([type("A", (), {"to_text": lambda self: "93.184.216.34"})()])
        if name == "ejemplo.com" and rtype == "TXT":
            return FakeAnswer([FakeTxt("v=spf1 -all")])
        if name == "_dmarc.ejemplo.com":
            return FakeAnswer([FakeTxt("v=DMARC1; p=reject")])
        raise dns.resolver.NoAnswer()


async def test_dns_lookup_with_resolver():
    d = await dom.dns_lookup("ejemplo.com", FakeResolver())
    assert d["records"]["A"] == ["93.184.216.34"] and d["email"]["dmarc_policy"] == "reject" and d["dnssec"] is False
    assert d["records"]["MX"] == []


def test_parse_rdap_domain_and_crtsh():
    r = dom.parse_rdap_domain({"ldhName": "EJEMPLO.COM", "status": ["active"], "nameservers": [{"ldhName": "NS1.EJEMPLO.COM"}],
                               "events": [{"eventAction": "registration", "eventDate": "1995-08-14T04:00:00Z"},
                                          {"eventAction": "expiration", "eventDate": "2027-08-13T04:00:00Z"}],
                               "entities": [{"roles": ["registrar"], "vcardArray": ["vcard", [["fn", {}, "text", "Registrador SA"]]],
                                             "entities": [{"roles": ["abuse"], "vcardArray": ["vcard", [["email", {}, "text", "abuse@reg.test"]]]}]}]})
    assert r["registrar"] == "Registrador SA" and r["registrar_abuse"] == "abuse@reg.test" and r["nameservers"] == ["ns1.ejemplo.com"]
    c = dom.parse_crtsh([{"name_value": "*.ejemplo.com\nwww.ejemplo.com", "issuer_name": "C=US, O=Let's Encrypt, CN=R3", "not_before": "2026-01-01T00:00:00"},
                         {"name_value": "mail.ejemplo.com\notro.com", "issuer_name": "C=US, O=Let's Encrypt, CN=R10", "not_before": "2026-06-01T00:00:00"}], "ejemplo.com")
    assert c["names"] == ["ejemplo.com", "mail.ejemplo.com", "www.ejemplo.com"] and c["issuers"] == {"Let's Encrypt": 2}


def _self_signed(tmp_path):
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "localhost")])
    now = dt.datetime.now(dt.timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key()).serial_number(1234)
            .not_valid_before(now - dt.timedelta(days=1)).not_valid_after(now + dt.timedelta(days=30))
            .add_extension(x509.SubjectAlternativeName([x509.DNSName("localhost")]), critical=False).sign(key, hashes.SHA256()))
    (tmp_path / "c.pem").write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    (tmp_path / "k.pem").write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    return tmp_path / "c.pem", tmp_path / "k.pem"


async def test_tls_info_real_handshake_with_untrusted_cert(tmp_path):
    """Handshake TLS real contra un servidor local con certificado autofirmado."""
    c, k = _self_signed(tmp_path)
    ctx = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH)
    ctx.load_cert_chain(c, k)

    async def handle(r, w):
        w.close()

    server = await asyncio.start_server(handle, "127.0.0.1", 0, ssl=ctx)
    port = server.sockets[0].getsockname()[1]
    try:
        info = await dom.tls_info("localhost", port)
    finally:
        server.close()
    assert info["valid"] is False and "self" in (info["verify_error"] or "").lower()
    assert info["subject"] == "localhost" and info["san"] == ["localhost"] and 28 <= info["days_left"] <= 30
    assert info["protocol"].startswith("TLS")


async def test_domain_api(app, admin_client):
    def handler(req: httpx.Request):
        if req.url.host == "rdap.org":
            return httpx.Response(200, json={"ldhName": "ejemplo.com", "events": [{"eventAction": "expiration", "eventDate": "2027-01-01T00:00:00Z"}]})
        if req.url.host == "crt.sh":
            return httpx.Response(200, json=[{"name_value": "www.ejemplo.com", "issuer_name": "O=X", "not_before": "2026-01-01"}])
        return httpx.Response(500)

    app.state.intel_transport = httpx.MockTransport(handler)
    try:
        r = await admin_client.post("/api/intel/domain", json={"domain": "Ejemplo.com", "sources": ["rdap", "crtsh"]})
        assert r.status_code == 200, r.text
        d = r.json()
        assert d["domain"] == "ejemplo.com" and d["summary"]["registration"]["expires"].startswith("2027") and d["summary"]["subdomains"] == 1
        r = await admin_client.post("/api/intel/domain", json={"domain": "nas.local", "sources": ["rdap", "crtsh"]})
        assert {s["status"] for s in r.json()["sources"]} == {"skipped"}
        assert (await admin_client.post("/api/intel/domain", json={"domain": "a;b"})).status_code == 422
        assert (await admin_client.get("/api/intel/domain/history")).json()[0]["domain"] in ("ejemplo.com", "nas.local")
        assert (await admin_client.get("/api/intel/domain/ejemplo.com")).status_code == 200
    finally:
        app.state.intel_transport = None


def test_subfinder_parse_and_command(tmp_path, settings):
    from nexus.tools.adapters.subfinder.adapter import Adapter, SubfinderParams, parse_subfinder_jsonl
    from nexus.tools.base import JobContext

    out = '{"host":"www.ejemplo.com","input":"ejemplo.com","source":"crtsh"}\n{"host":"WWW.ejemplo.com.","source":"alienvault"}\n' \
          '{"host":"otro.com","source":"x"}\nbasura\n'
    r = parse_subfinder_jsonl(out, "ejemplo.com")
    assert r["total"] == 1 and r["subdomains"][0] == {"host": "www.ejemplo.com", "sources": ["alienvault", "crtsh"]}
    ad = Adapter.__new__(Adapter)
    argv = ad.build_command(ad.actions["passive"], SubfinderParams(domain="Ejemplo.com"), JobContext("x", tmp_path, "/usr/bin/subfinder", settings))
    assert argv[1:3] == ["-d", "ejemplo.com"] and "-oJ" in argv and ad.actions["passive"].active is False
    with pytest.raises(ValueError):
        SubfinderParams(domain="-oX /etc/passwd")
