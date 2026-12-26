"""Unit tests for Nmap XML, DNS, JSONL, ARP, Web, and SSL parsers."""
from __future__ import annotations

from parsers.common import parse_csv_safe, parse_json_safe, parse_jsonl_safe
from parsers.dns_parser import (
    parse_arp_table,
    parse_dnsrecon_json,
    parse_fping_output,
    parse_nslookup_output,
    parse_ping_output,
    parse_subfinder_jsonl,
)
from parsers.nmap_parser import parse_nmap_xml
from parsers.web_ssl_parser import (
    parse_httpx_jsonl,
    parse_sslscan_xml,
    parse_wafw00f_json,
    parse_whatweb_json,
)


def test_nmap_xml_parser():
    sample = """<?xml version="1.0"?>
    <nmaprun>
      <host>
        <status state="up"/>
        <address addr="192.0.2.5" addrtype="ipv4"/>
        <hostnames><hostname name="lab.example.test"/></hostnames>
        <ports>
          <port protocol="tcp" portid="80">
            <state state="open"/>
            <service name="http" product="nginx" version="1.24"/>
          </port>
          <port protocol="tcp" portid="22">
            <state state="closed"/>
            <service name="ssh"/>
          </port>
        </ports>
      </host>
    </nmaprun>"""
    res = parse_nmap_xml(sample, project="Test", target="192.0.2.5")
    types = [f["finding_type"] for f in res]
    assert "discovered_host" in types
    assert "open_service" in types
    assert len([f for f in res if f["finding_type"] == "open_service"]) == 1


def test_dns_and_subfinder_parsers():
    ns_out = "Non-authoritative answer:\nName: example.test\nAddress:  93.184.216.34\n"
    assert any(f["finding_type"] == "dns_record" for f in parse_nslookup_output(ns_out, project="P", target="example.test", record_type="A"))

    dr_json = '[{"type":"ScanInfo"},{"type":"A","name":"example.test","address":"192.0.2.10"}]'
    assert len(parse_dnsrecon_json(dr_json, project="P", target="example.test")) == 2

    sf_jsonl = '{"host":"api.example.test","source":"crtsh"}\n{"host":"dev.example.test","source":"otx"}'
    sf = parse_subfinder_jsonl(sf_jsonl, project="P", target="example.test")
    assert len(sf) == 2
    assert sf[0]["scope_status"] == "unverified"


def test_arp_ping_fping_parsers():
    arp = "  192.168.1.1           aa-bb-cc-dd-ee-ff     dynamic"
    assert len(parse_arp_table(arp, project="P")) == 1
    assert len(parse_ping_output("Reply from 127.0.0.1: bytes=32 time<1ms TTL=128", project="P", target="127.0.0.1")) == 1
    assert len(parse_fping_output("192.0.2.10 is alive", project="P", target="192.0.2.0/24")) == 1


def test_web_ssl_and_common_parsers():
    assert parse_json_safe('{"a": 1}') == {"a": 1}
    assert len(parse_jsonl_safe('{"a":1}\nbad\n{"a":2}')) == 2
    assert parse_csv_safe("h1,h2\nv1,v2")[0]["h1"] == "v1"

    hx = '{"url":"https://example.test","webserver":"nginx","tech":["React"],"status_code":200}'
    assert len(parse_httpx_jsonl(hx, project="P", target="example.test")) == 2

    ww = '[{"target":"https://example.test","plugins":{"WordPress":{"version":["6.4"]}}}]'
    assert parse_whatweb_json(ww, project="P", target="example.test")[0]["value"] == "WordPress 6.4"

    wf = '[{"url":"https://example.test","detected":true,"firewall":"Cloudflare"}]'
    assert parse_wafw00f_json(wf, project="P", target="example.test")[0]["value"] == "Cloudflare"

    ss = '<?xml version="1.0"?><document><ssltest><protocol type="tls" version="1.3" enabled="1"/></ssltest></document>'
    assert parse_sslscan_xml(ss, project="P", target="example.test")[0]["value"] == "Enabled protocol: TLS 1.3"
