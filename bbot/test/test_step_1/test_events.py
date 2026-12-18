import random
import hashlib
import ipaddress

import blasthttp

from ..bbot_fixtures import *
from bbot.scanner import Scanner
from bbot.core.helpers.regexes import event_uuid_regex


@pytest.mark.asyncio
async def test_events(events, helpers):
    scan = Scanner()
    await scan._prep()

    assert events.ipv4.type == "IP_ADDRESS"
    assert events.ipv4.netloc == "8.8.8.8"
    assert events.ipv4.port is None
    assert events.ipv6.type == "IP_ADDRESS"
    assert events.ipv6.netloc == "[2001:4860:4860::8888]"
    assert events.ipv6.port is None
    assert events.ipv6_open_port.netloc == "[2001:4860:4860::8888]:443"
    assert events.netv4.type == "IP_RANGE"
    assert events.netv4.netloc is None
    assert "netloc" not in events.netv4.json()
    assert events.netv6.type == "IP_RANGE"
    assert events.domain.type == "DNS_NAME"
    assert events.domain.netloc == "publicapis.org"
    assert events.domain.port is None
    assert "domain" in events.domain.tags
    assert events.subdomain.type == "DNS_NAME"
    assert "subdomain" in events.subdomain.tags
    assert events.open_port.type == "OPEN_TCP_PORT"
    assert events.url_unverified.type == "URL_UNVERIFIED"
    assert events.ipv4_url_unverified.type == "URL_UNVERIFIED"
    assert events.ipv6_url_unverified.type == "URL_UNVERIFIED"
    assert "" not in events.ipv4
    assert None not in events.ipv4
    assert 1 not in events.ipv4
    assert False not in events.ipv4

    # ip tests
    assert events.ipv4 == scan.make_event("8.8.8.8", dummy=True)
    assert "8.8.8.8" in events.ipv4
    assert events.ipv4.host_filterable == "8.8.8.8"
    assert events.ipv4.data == "8.8.8.8"
    assert "8.8.8.8" in events.netv4
    assert "8.8.8.9" not in events.ipv4
    assert "8.8.9.8" not in events.netv4
    assert "8.8.8.8/31" in events.netv4
    assert "8.8.8.8/30" in events.netv4
    assert "8.8.8.8/29" not in events.netv4
    assert "2001:4860:4860::8888" in events.ipv6
    assert "2001:4860:4860::8888" in events.netv6
    assert "2001:4860:4860::8889" not in events.ipv6
    assert "2002:4860:4860::8888" not in events.netv6
    assert "2001:4860:4860::8888/127" in events.netv6
    assert "2001:4860:4860::8888/126" in events.netv6
    assert "2001:4860:4860::8888/125" not in events.netv6
    assert events.emoji not in events.ipv4
    assert events.emoji not in events.netv6
    assert events.netv6 not in events.emoji
    ipv6_event = scan.make_event(" [DEaD::c0De]:88", "DNS_NAME", dummy=True)
    assert ipv6_event.data == "dead::c0de"
    assert ipv6_event.host_filterable == "dead::c0de"
    range_to_ip = scan.make_event("1.2.3.4/32", dummy=True)
    assert range_to_ip.type == "IP_ADDRESS"
    range_to_ip = scan.make_event("dead::beef/128", dummy=True)
    assert range_to_ip.type == "IP_ADDRESS"

    # hostname tests
    assert events.domain.host == "publicapis.org"
    assert events.domain.host_filterable == "publicapis.org"
    assert events.subdomain.host == "api.publicapis.org"
    assert events.subdomain.host_filterable == "api.publicapis.org"
    assert events.domain.host_stem == "publicapis"
    assert events.subdomain.host_stem == "api.publicapis"
    assert "api.publicapis.org" in events.domain
    assert "api.publicapis.org" in events.subdomain
    assert "fsocie.ty" not in events.domain
    assert "fsocie.ty" not in events.subdomain
    assert events.subdomain in events.domain
    assert events.domain not in events.subdomain
    assert events.ipv4 not in events.domain
    assert events.netv6 not in events.domain
    assert events.emoji not in events.domain
    assert events.domain not in events.emoji
    open_port_event = scan.make_event(" eViLcorp.COM.:88", "DNS_NAME", dummy=True)
    dns_event = scan.make_event("evilcorp.com.", "DNS_NAME", dummy=True)
    for e in (open_port_event, dns_event):
        assert e.data == "evilcorp.com"
        assert e.netloc == "evilcorp.com"
        assert e.json()["netloc"] == "evilcorp.com"
        assert e.port is None
        assert "port" not in e.json()

    # url tests
    url_no_trailing_slash = scan.make_event("http://evilcorp.com", dummy=True)
    url_trailing_slash = scan.make_event("http://evilcorp.com/", dummy=True)
    assert url_no_trailing_slash == url_trailing_slash
    assert url_no_trailing_slash.host_filterable == "http://evilcorp.com/"
    assert url_trailing_slash.host_filterable == "http://evilcorp.com/"
    assert events.url_unverified.host == "api.publicapis.org"
    assert events.url_unverified in events.domain
    assert events.url_unverified in events.subdomain
    assert "api.publicapis.org:443" in events.url_unverified
    assert "publicapis.org" not in events.url_unverified
    assert events.ipv4_url_unverified in events.ipv4
    assert events.ipv4_url_unverified.netloc == "8.8.8.8:443"
    assert events.ipv4_url_unverified.port == 443
    assert events.ipv4_url_unverified.json()["port"] == 443
    assert events.ipv4_url_unverified in events.netv4
    assert events.ipv6_url_unverified in events.ipv6
    assert events.ipv6_url_unverified.netloc == "[2001:4860:4860::8888]:443"
    assert events.ipv6_url_unverified.port == 443
    assert events.ipv6_url_unverified.json()["port"] == 443
    assert events.ipv6_url_unverified in events.netv6
    assert events.emoji not in events.url_unverified
    assert events.emoji not in events.ipv6_url_unverified
    assert events.url_unverified not in events.emoji

    # URL normalization tests – compare against normalized event.url / .with_port().geturl()
    assert scan.make_event("https://evilcorp.com:443", dummy=True).url == "https://evilcorp.com/"
    assert scan.make_event("http://evilcorp.com:80", dummy=True).url == "http://evilcorp.com/"
    assert "http://evilcorp.com:80/asdf.js" in scan.make_event("http://evilcorp.com/asdf.js", dummy=True)
    assert "http://evilcorp.com/asdf.js" in scan.make_event("http://evilcorp.com:80/asdf.js", dummy=True)
    assert scan.make_event("https://evilcorp.com", dummy=True).url == "https://evilcorp.com/"
    assert scan.make_event("http://evilcorp.com", dummy=True).url == "http://evilcorp.com/"
    assert scan.make_event("https://evilcorp.com:80", dummy=True).url == "https://evilcorp.com:80/"
    assert scan.make_event("http://evilcorp.com:443", dummy=True).url == "http://evilcorp.com:443/"
    assert scan.make_event("https://evilcorp.com", dummy=True).with_port().geturl() == "https://evilcorp.com:443/"
    assert scan.make_event("https://evilcorp.com:666", dummy=True).with_port().geturl() == "https://evilcorp.com:666/"
    assert scan.make_event("https://evilcorp.com.:666", dummy=True).url == "https://evilcorp.com:666/"
    assert scan.make_event("https://[bad::c0de]", dummy=True).with_port().geturl() == "https://[bad::c0de]:443/"
    assert scan.make_event("https://[bad::c0de]:666", dummy=True).with_port().geturl() == "https://[bad::c0de]:666/"
    url_event = scan.make_event("https://evilcorp.com", "URL", events.ipv4_url, tags=["status-200"])
    assert "status-200" in url_event.tags
    assert url_event.http_status == 200
    with pytest.raises(ValidationError, match=".*status tag.*"):
        scan.make_event("https://evilcorp.com", "URL", events.ipv4_url)

    # url_extension: URL events
    css_url = scan.make_event("https://evilcorp.com/style.css?v=1", dummy=True)
    assert getattr(css_url, "url_extension", "") == "css"
    assert "extension-css" in css_url.tags
    js_url = scan.make_event("https://evilcorp.com/app.js", dummy=True)
    assert getattr(js_url, "url_extension", "") == "js"
    no_ext_url = scan.make_event("https://evilcorp.com/search", dummy=True)
    assert getattr(no_ext_url, "url_extension", "NOT_SET") == "NOT_SET"
    # a dot in a path that isn't a file extension, like a payload's, gives no extension or tag
    payload_url = scan.make_event(
        "https://evilcorp.com/[[$eval([].join().constructor.fromCharCode(120,61,123,39,121,39,58))]]", dummy=True
    )
    assert getattr(payload_url, "url_extension", "NOT_SET") == "NOT_SET"
    assert not [tag for tag in payload_url.tags if tag.startswith("extension-")]

    # url_extension: WEB_PARAMETER events (dict events with URLs)
    wp_css = scan.make_event(
        {
            "host": "evilcorp.com",
            "type": "GETPARAM",
            "name": "v",
            "original_value": "1",
            "url": "https://evilcorp.com/style.css?v=1",
            "description": "test",
        },
        "WEB_PARAMETER",
        dummy=True,
    )
    assert getattr(wp_css, "url_extension", "") == "css"
    assert "extension-css" in wp_css.tags
    wp_no_ext = scan.make_event(
        {
            "host": "evilcorp.com",
            "type": "GETPARAM",
            "name": "q",
            "original_value": "test",
            "url": "https://evilcorp.com/search?q=test",
            "description": "test",
        },
        "WEB_PARAMETER",
        dummy=True,
    )
    assert getattr(wp_no_ext, "url_extension", "NOT_SET") == "NOT_SET"

    # url_extension: HTTP_RESPONSE events
    # modules that filter on url_extension (e.g. paramminer, lightfuzz) rely on this being set
    def _http_response(url):
        return scan.make_event(
            {"url": url, "raw_header": "HTTP/1.1 200 OK\r\n\r\n"},
            "HTTP_RESPONSE",
            dummy=True,
        )

    hr_pdf = _http_response("https://evilcorp.com/files/document.pdf?foo=bar")
    assert getattr(hr_pdf, "url_extension", "") == "pdf"
    assert "extension-pdf" in hr_pdf.tags
    hr_no_ext = _http_response("https://evilcorp.com/search")
    assert getattr(hr_no_ext, "url_extension", "NOT_SET") == "NOT_SET"

    # special extensions (.js) must still reach modules that don't opt in to special URLs,
    # since the response body has already been retrieved. the distribution behavior
    # itself is pinned in test_modules_basic.py
    hr_js = _http_response("https://evilcorp.com/app.js")
    assert getattr(hr_js, "url_extension", "") == "js"

    # http response
    assert events.http_response.host == "example.com"
    assert events.http_response.port == 80
    assert events.http_response.parsed_url.scheme == "http"
    assert events.http_response.with_port().geturl() == "http://example.com:80/"
    assert events.http_response.host_filterable == "http://example.com/"

    http_response = scan.make_event(
        {
            "port": "80",
            "title": "HTTP%20RESPONSE",
            "url": "http://www.evilcorp.com:80",
            "input": "http://www.evilcorp.com:80",
            "raw_header": "HTTP/1.1 301 Moved Permanently\r\nLocation: http://www.evilcorp.com/asdf\r\n\r\n",
            "location": "/asdf",
            "status_code": 301,
        },
        "HTTP_RESPONSE",
        dummy=True,
    )
    assert http_response.http_status == 301
    assert http_response.http_title == "HTTP RESPONSE"
    assert http_response.redirect_location == "http://www.evilcorp.com/asdf"

    # http response url validation
    http_response_2 = scan.make_event(
        {
            "port": "80",
            "url": "http://evilcorp.com:80/asdf",
            "raw_header": "HTTP/1.1 301 Moved Permanently\r\nLocation: http://www.evilcorp.com/asdf\r\n\r\n",
        },
        "HTTP_RESPONSE",
        dummy=True,
    )
    assert http_response_2.data["url"] == "http://evilcorp.com/asdf"

    # open port tests
    assert events.open_port in events.domain
    assert "api.publicapis.org:443" in events.open_port
    assert "bad.publicapis.org:443" not in events.open_port
    assert "publicapis.org:443" not in events.open_port
    assert events.ipv4_open_port in events.ipv4
    assert events.ipv4_open_port in events.netv4
    assert "8.8.8.9" not in events.ipv4_open_port
    assert events.ipv6_open_port in events.ipv6
    assert events.ipv6_open_port in events.netv6
    assert "2002:4860:4860::8888" not in events.ipv6_open_port
    assert events.emoji not in events.ipv6_open_port
    assert events.ipv6_open_port not in events.emoji

    # attribute tests
    assert events.ipv4.host == ipaddress.ip_address("8.8.8.8")
    assert events.ipv4.port is None
    assert events.ipv6.host == ipaddress.ip_address("2001:4860:4860::8888")
    assert events.ipv6.port is None
    assert events.domain.port is None
    assert events.subdomain.port is None
    assert events.open_port.host == "api.publicapis.org"
    assert events.open_port.port == 443
    assert events.ipv4_open_port.host == ipaddress.ip_address("8.8.8.8")
    assert events.ipv4_open_port.port == 443
    assert events.ipv6_open_port.host == ipaddress.ip_address("2001:4860:4860::8888")
    assert events.ipv6_open_port.port == 443
    assert events.url_unverified.host == "api.publicapis.org"
    assert events.url_unverified.port == 443
    assert events.ipv4_url_unverified.host == ipaddress.ip_address("8.8.8.8")
    assert events.ipv4_url_unverified.port == 443
    assert events.ipv6_url_unverified.host == ipaddress.ip_address("2001:4860:4860::8888")
    assert events.ipv6_url_unverified.port == 443

    javascript_event = scan.make_event("http://evilcorp.com/asdf/a.js?b=c#d", "URL_UNVERIFIED", parent=scan.root_event)
    assert "extension-js" in javascript_event.tags
    await scan.ingress_module.handle_event(javascript_event)

    # scope distance
    event1 = scan.make_event("1.2.3.4", dummy=True)
    assert event1._scope_distance is None
    event1.scope_distance = 0
    assert event1._scope_distance == 0
    event2 = scan.make_event("2.3.4.5", parent=event1)
    assert event2._scope_distance == 1
    event3 = scan.make_event("3.4.5.6", parent=event2)
    assert event3._scope_distance == 2
    event4 = scan.make_event("3.4.5.6", parent=event3)
    assert event4._scope_distance == 2
    event5 = scan.make_event("4.5.6.7", parent=event4)
    assert event5._scope_distance == 3

    url_1 = scan.make_event("https://127.0.0.1/asdf", "URL_UNVERIFIED", parent=scan.root_event)
    assert url_1.scope_distance == 1
    url_2 = scan.make_event("https://127.0.0.1/test", "URL_UNVERIFIED", parent=url_1)
    assert url_2.scope_distance == 1
    url_3 = scan.make_event("https://127.0.0.2/asdf", "URL_UNVERIFIED", parent=url_1)
    assert url_3.scope_distance == 2

    org_stub_1 = scan.make_event("STUB1", "ORG_STUB", parent=scan.root_event)
    org_stub_1.scope_distance == 1
    assert org_stub_1.netloc is None
    assert "netloc" not in org_stub_1.json()
    org_stub_2 = scan.make_event("STUB2", "ORG_STUB", parent=org_stub_1)
    org_stub_2.scope_distance == 2

    # internal event tracking
    root_event = scan.make_event("0.0.0.0", dummy=True)
    root_event.scope_distance = 0
    internal_event1 = scan.make_event("1.2.3.4", parent=root_event, internal=True)
    assert internal_event1._internal is True
    assert "internal" in internal_event1.tags

    # tag inheritance
    for tag in ("affiliate", "mutation-1"):
        affiliate_event = scan.make_event("1.2.3.4", parent=root_event, tags=tag)
        assert tag in affiliate_event.tags
        affiliate_event2 = scan.make_event("1.2.3.4:88", parent=affiliate_event)
        affiliate_event3 = scan.make_event("4.3.2.1:88", parent=affiliate_event)
        assert tag in affiliate_event2.tags
        assert tag not in affiliate_event3.tags

    # an in-scope event is never an affiliate, whether tagged directly or inheriting it
    in_scope_parent = scan.make_event("https://evilcorp.com/", "URL", parent=root_event, tags=["status-200"])
    in_scope_parent.scope_distance = 0
    tagged_in_scope = scan.make_event(
        "https://evilcorp.com/a", "URL_UNVERIFIED", parent=in_scope_parent, tags="affiliate"
    )
    assert tagged_in_scope.scope_distance == 0
    assert "affiliate" not in tagged_in_scope.tags
    out_of_scope_affiliate = scan.make_event(
        "https://evilcorp.net/", "URL_UNVERIFIED", parent=in_scope_parent, tags="affiliate"
    )
    assert out_of_scope_affiliate.scope_distance == 1
    assert "affiliate" in out_of_scope_affiliate.tags
    in_scope_child = scan.make_event("https://evilcorp.net/b", "URL_UNVERIFIED", parent=out_of_scope_affiliate)
    assert "affiliate" in in_scope_child.tags
    in_scope_child.scope_distance = 0
    assert "affiliate" not in in_scope_child.tags

    # discovery context
    event = scan.make_event(
        "127.0.0.1", parent=scan.root_event, context="something discovered {event.type}: {event.data}"
    )
    assert event.discovery_context == "something discovered IP_ADDRESS: 127.0.0.1"

    # updating an already-created event with update_event()
    # updating tags
    event1 = scan.make_event("127.0.0.1", parent=scan.root_event)
    updated_event = scan.update_event(event1, tags="asdf")
    # assert "asdf" not in event1.tags # why was this test added? why is it important the original event stays untouched? 🤔
    assert "asdf" in updated_event.tags
    # updating parent
    event2 = scan.make_event("127.0.0.1", parent=scan.root_event)
    updated_event = scan.update_event(event2, parent=event1)
    # assert event2.parent == scan.root_event
    assert updated_event.parent == event1
    # updating module/internal flag
    event3 = scan.make_event("127.0.0.1", parent=scan.root_event)
    updated_event = scan.update_event(event3, internal=True)
    # assert event3.internal is False
    assert updated_event.internal is True

    # event sorting
    parent1 = scan.make_event("127.0.0.1", parent=scan.root_event)
    parent2 = scan.make_event("127.0.0.1", parent=scan.root_event)
    parent2_child1 = scan.make_event("127.0.0.1", parent=parent2)
    parent1_child1 = scan.make_event("127.0.0.1", parent=parent1)
    parent1_child2 = scan.make_event("127.0.0.1", parent=parent1)
    parent1_child2_child1 = scan.make_event("127.0.0.1", parent=parent1_child2)
    parent1_child2_child2 = scan.make_event("127.0.0.1", parent=parent1_child2)
    parent1_child1_child1 = scan.make_event("127.0.0.1", parent=parent1_child1)
    parent2_child2 = scan.make_event("127.0.0.1", parent=parent2)
    parent1_child2_child1_child1 = scan.make_event("127.0.0.1", parent=parent1_child2_child1)

    sortable_events = {
        "parent1": parent1,
        "parent2": parent2,
        "parent2_child1": parent2_child1,
        "parent1_child1": parent1_child1,
        "parent1_child2": parent1_child2,
        "parent1_child2_child1": parent1_child2_child1,
        "parent1_child2_child2": parent1_child2_child2,
        "parent1_child1_child1": parent1_child1_child1,
        "parent2_child2": parent2_child2,
        "parent1_child2_child1_child1": parent1_child2_child1_child1,
    }

    ordered_list = [
        parent1,
        parent1_child1,
        parent1_child1_child1,
        parent1_child2,
        parent1_child2_child1,
        parent1_child2_child1_child1,
        parent1_child2_child2,
        parent2,
        parent2_child1,
        parent2_child2,
    ]

    shuffled_list = list(sortable_events.values())
    random.shuffle(shuffled_list)

    sorted_events = sorted(shuffled_list)
    assert sorted_events == ordered_list

    # test validation
    corrected_event1 = scan.make_event("asdf@asdf.com", "DNS_NAME", dummy=True)
    assert corrected_event1.type == "EMAIL_ADDRESS"
    corrected_event2 = scan.make_event("127.0.0.1", "DNS_NAME", dummy=True)
    assert corrected_event2.type == "IP_ADDRESS"
    corrected_event3 = scan.make_event("wat.asdf.com", "IP_ADDRESS", dummy=True)
    assert corrected_event3.type == "DNS_NAME"

    corrected_event4 = scan.make_event("bob@evilcorp.com", "USERNAME", dummy=True)
    assert corrected_event4.type == "EMAIL_ADDRESS"
    assert "affiliate" in corrected_event4.tags

    test_vuln = scan.make_event(
        {
            "host": "EVILcorp.com",
            "severity": "iNfo ",
            "confidence": "HIGH",
            "description": "asdf",
            "name": "Test Finding",
        },
        "FINDING",
        dummy=True,
    )
    assert test_vuln.data["host"] == "evilcorp.com"
    assert test_vuln.data["severity"] == "INFO"
    test_vuln2 = scan.make_event(
        {
            "host": "192.168.1.1",
            "severity": "INFO",
            "confidence": "HIGH",
            "description": "asdf",
            "name": "Vulnerability",
        },
        "FINDING",
        dummy=True,
    )
    assert test_vuln2.data_human == "Severity: [INFO] Confidence: [HIGH] asdf Host: [192.168.1.1]"
    assert test_vuln2.host.is_private
    # host is not repeated when the description already contains it
    test_vuln3 = scan.make_event(
        {
            "host": "www.evilcorp.com",
            "severity": "INFO",
            "confidence": "HIGH",
            "description": "Something found on www.evilcorp.com",
            "name": "Test Finding",
        },
        "FINDING",
        dummy=True,
    )
    assert test_vuln3.data_human == "Severity: [INFO] Confidence: [HIGH] Something found on www.evilcorp.com"
    # url takes the place of host when present
    test_vuln4 = scan.make_event(
        {
            "host": "www.evilcorp.com",
            "url": "http://www.evilcorp.com/admin",
            "severity": "INFO",
            "confidence": "HIGH",
            "description": "asdf",
            "name": "Test Finding",
        },
        "FINDING",
        dummy=True,
    )
    assert test_vuln4.data_human == "Severity: [INFO] Confidence: [HIGH] asdf (http://www.evilcorp.com/admin)"
    # a finding that isn't on a URL can carry its own port, which is part of its identity
    port_finding = {
        "host": "evilcorp.com",
        "severity": "HIGH",
        "confidence": "HIGH",
        "description": "asdf",
        "name": "Test",
    }
    test_vuln5 = scan.make_event({**port_finding, "port": "6379"}, "FINDING", parent=scan.root_event)
    test_vuln6 = scan.make_event({**port_finding, "port": 6380}, "FINDING", parent=scan.root_event)
    assert test_vuln5.data["port"] == 6379
    assert (test_vuln5.port, test_vuln5.netloc) == (6379, "evilcorp.com:6379")
    assert test_vuln5.data_human == "Severity: [HIGH] Confidence: [HIGH] asdf Host: [evilcorp.com:6379]"
    assert test_vuln5.id != test_vuln6.id
    from bbot.core.event import event_from_json

    assert event_from_json(test_vuln5.json()).port == 6379
    with pytest.raises(ValidationError, match=".*port.*"):
        scan.make_event({**port_finding, "port": "ssh"}, "FINDING", dummy=True)
    # must have severity
    with pytest.raises(ValidationError, match=".*validation error.*\nseverity\n.*Field required.*"):
        test_vuln = scan.make_event({"host": "evilcorp.com", "description": "asdf"}, "FINDING", dummy=True)
    with pytest.raises(ValidationError, match=".*host.*\n.*Invalid host.*"):
        test_vuln = scan.make_event(
            {"host": "!@#$", "severity": "INFO", "confidence": "HIGH", "description": "asdf"},
            "FINDING",
            dummy=True,
        )
    # invalid severity
    with pytest.raises(ValidationError, match=".*severity.*\n.*Invalid severity.*"):
        test_vuln = scan.make_event(
            {"host": "evilcorp.com", "severity": "WACK", "confidence": "HIGH", "description": "asdf"},
            "FINDING",
            dummy=True,
        )
    # invalid confidence
    with pytest.raises(ValidationError, match=".*confidence.*\n.*Invalid confidence.*"):
        test_vuln = scan.make_event(
            {
                "host": "evilcorp.com",
                "severity": "HIGH",
                "confidence": "INVALID",
                "description": "asdf",
                "name": "Test",
            },
            "FINDING",
            dummy=True,
        )
    # must have confidence
    with pytest.raises(ValidationError, match=".*confidence.*\n.*Field required.*"):
        test_vuln = scan.make_event(
            {"host": "evilcorp.com", "severity": "HIGH", "description": "asdf", "name": "Test"},
            "FINDING",
            dummy=True,
        )

    # test the standardized finding color palette
    from bbot.core.event.base import FINDING

    assert FINDING.confidence_colors_emoji == {
        "CONFIRMED": "🟣",
        "HIGH": "🔴",
        "MEDIUM": "🟠",
        "LOW": "🟡",
        "UNKNOWN": "⚪",
    }
    assert FINDING.severity_colors_emoji == {
        "INFO": "🟦",
        "LOW": "🟨",
        "MEDIUM": "🟧",
        "HIGH": "🟥",
        "CRITICAL": "🟪",
    }
    assert FINDING.severity_colors_rgb["INFO"] == (113, 161, 255)
    assert FINDING.severity_colors_rgb["CRITICAL"] == (207, 0, 255)
    assert set(FINDING.confidence_brightness) == {"CONFIRMED", "HIGH", "MEDIUM", "LOW", "UNKNOWN"}
    assert FINDING.severity_card_colors["CRITICAL"] == "Attention"

    # test CONFIRMED gets bold formatting
    confirmed_finding = scan.make_event(
        {
            "host": "test.com",
            "name": "Test",
            "description": "Test",
            "severity": "HIGH",
            "confidence": "CONFIRMED",
            "url": "http://test.com",
        },
        "FINDING",
        dummy=True,
    )
    assert confirmed_finding.host == "test.com"
    assert confirmed_finding.port == 80
    assert confirmed_finding.netloc == "test.com:80"
    assert confirmed_finding.parsed_url.geturl() == "http://test.com/"
    pretty_string = confirmed_finding._pretty_string()
    assert "[\033[1mCONFIRMED\033[0m]" in pretty_string
    assert f"confidence-{confirmed_finding.data['confidence'].lower()}" in confirmed_finding.tags

    # must have name
    with pytest.raises(ValidationError, match=".*name.*\n.*Field required.*"):
        test_vuln = scan.make_event(
            {"host": "evilcorp.com", "severity": "INFO", "description": "asdf", "confidence": "HIGH"},
            "FINDING",
            dummy=True,
        )

    # technology should be lowercased
    tech_event = scan.make_event(
        {"host": "evilcorp.com", "technology": "HTTP", "url": "http://evilcorp.com/test"},
        "TECHNOLOGY",
        dummy=True,
    )
    assert tech_event.data["technology"] == "http"
    assert tech_event.port == 80

    # test tagging
    ip_event_1 = scan.make_event("8.8.8.8", dummy=True)
    assert "private-ip" not in ip_event_1.tags
    ip_event_2 = scan.make_event("192.168.0.1", dummy=True)
    assert "private-ip" in ip_event_2.tags
    dns_event_1 = scan.make_event("evilcorp.com", dummy=True)
    assert "domain" in dns_event_1.tags
    dns_event_2 = scan.make_event("www.evilcorp.com", dummy=True)
    assert "subdomain" in dns_event_2.tags

    # punycode - event type detection

    # japanese
    assert scan.make_event("ドメイン.テスト", dummy=True).type == "DNS_NAME"
    assert scan.make_event("bob@ドメイン.テスト", dummy=True).type == "EMAIL_ADDRESS"
    assert scan.make_event("テスト@ドメイン.テスト", dummy=True).type == "EMAIL_ADDRESS"
    assert scan.make_event("ドメイン.テスト:80", dummy=True).type == "OPEN_TCP_PORT"
    assert scan.make_event("http://ドメイン.テスト:80", dummy=True).type == "URL_UNVERIFIED"
    assert scan.make_event("http://ドメイン.テスト:80/テスト", dummy=True).type == "URL_UNVERIFIED"

    assert scan.make_event("xn--eckwd4c7c.xn--zckzah", dummy=True).type == "DNS_NAME"
    assert scan.make_event("bob@xn--eckwd4c7c.xn--zckzah", dummy=True).type == "EMAIL_ADDRESS"
    assert scan.make_event("テスト@xn--eckwd4c7c.xn--zckzah", dummy=True).type == "EMAIL_ADDRESS"
    assert scan.make_event("xn--eckwd4c7c.xn--zckzah:80", dummy=True).type == "OPEN_TCP_PORT"
    assert scan.make_event("http://xn--eckwd4c7c.xn--zckzah:80", dummy=True).type == "URL_UNVERIFIED"
    assert scan.make_event("http://xn--eckwd4c7c.xn--zckzah:80/テスト", dummy=True).type == "URL_UNVERIFIED"

    # thai
    assert scan.make_event("เราเที่ยวด้วยกัน.com", dummy=True).type == "DNS_NAME"
    assert scan.make_event("bob@เราเที่ยวด้วยกัน.com", dummy=True).type == "EMAIL_ADDRESS"
    assert scan.make_event("ทดสอบ@เราเที่ยวด้วยกัน.com", dummy=True).type == "EMAIL_ADDRESS"
    assert scan.make_event("เราเที่ยวด้วยกัน.com:80", dummy=True).type == "OPEN_TCP_PORT"
    assert scan.make_event("http://เราเที่ยวด้วยกัน.com:80", dummy=True).type == "URL_UNVERIFIED"
    assert scan.make_event("http://เราเที่ยวด้วยกัน.com:80/ทดสอบ", dummy=True).type == "URL_UNVERIFIED"

    assert scan.make_event("xn--12c1bik6bbd8ab6hd1b5jc6jta.com", dummy=True).type == "DNS_NAME"
    assert scan.make_event("bob@xn--12c1bik6bbd8ab6hd1b5jc6jta.com", dummy=True).type == "EMAIL_ADDRESS"
    assert scan.make_event("ทดสอบ@xn--12c1bik6bbd8ab6hd1b5jc6jta.com", dummy=True).type == "EMAIL_ADDRESS"
    assert scan.make_event("xn--12c1bik6bbd8ab6hd1b5jc6jta.com:80", dummy=True).type == "OPEN_TCP_PORT"
    assert scan.make_event("http://xn--12c1bik6bbd8ab6hd1b5jc6jta.com:80", dummy=True).type == "URL_UNVERIFIED"
    assert scan.make_event("http://xn--12c1bik6bbd8ab6hd1b5jc6jta.com:80/ทดสอบ", dummy=True).type == "URL_UNVERIFIED"

    # punycode - encoding / decoding tests

    # japanese
    assert scan.make_event("xn--eckwd4c7c.xn--zckzah", dummy=True).data == "xn--eckwd4c7c.xn--zckzah"
    assert scan.make_event("bob@xn--eckwd4c7c.xn--zckzah", dummy=True).data == "bob@xn--eckwd4c7c.xn--zckzah"
    assert scan.make_event("テスト@xn--eckwd4c7c.xn--zckzah", dummy=True).data == "テスト@xn--eckwd4c7c.xn--zckzah"
    assert scan.make_event("xn--eckwd4c7c.xn--zckzah:80", dummy=True).data == "xn--eckwd4c7c.xn--zckzah:80"
    assert scan.make_event("http://xn--eckwd4c7c.xn--zckzah:80", dummy=True).url == "http://xn--eckwd4c7c.xn--zckzah/"
    assert (
        scan.make_event("http://xn--eckwd4c7c.xn--zckzah:80/テスト", dummy=True).url
        == "http://xn--eckwd4c7c.xn--zckzah/テスト"
    )

    assert scan.make_event("ドメイン.テスト", dummy=True).data == "xn--eckwd4c7c.xn--zckzah"
    assert scan.make_event("bob@ドメイン.テスト", dummy=True).data == "bob@xn--eckwd4c7c.xn--zckzah"
    assert scan.make_event("テスト@ドメイン.テスト", dummy=True).data == "テスト@xn--eckwd4c7c.xn--zckzah"
    assert scan.make_event("ドメイン.テスト:80", dummy=True).data == "xn--eckwd4c7c.xn--zckzah:80"
    assert scan.make_event("http://ドメイン.テスト:80", dummy=True).url == "http://xn--eckwd4c7c.xn--zckzah/"
    assert (
        scan.make_event("http://ドメイン.テスト:80/テスト", dummy=True).url == "http://xn--eckwd4c7c.xn--zckzah/テスト"
    )
    # thai
    assert (
        scan.make_event("xn--12c1bik6bbd8ab6hd1b5jc6jta.com", dummy=True).data == "xn--12c1bik6bbd8ab6hd1b5jc6jta.com"
    )
    assert (
        scan.make_event("bob@xn--12c1bik6bbd8ab6hd1b5jc6jta.com", dummy=True).data
        == "bob@xn--12c1bik6bbd8ab6hd1b5jc6jta.com"
    )
    assert (
        scan.make_event("ทดสอบ@xn--12c1bik6bbd8ab6hd1b5jc6jta.com", dummy=True).data
        == "ทดสอบ@xn--12c1bik6bbd8ab6hd1b5jc6jta.com"
    )
    assert (
        scan.make_event("xn--12c1bik6bbd8ab6hd1b5jc6jta.com:80", dummy=True).data
        == "xn--12c1bik6bbd8ab6hd1b5jc6jta.com:80"
    )
    assert (
        scan.make_event("http://xn--12c1bik6bbd8ab6hd1b5jc6jta.com:80", dummy=True).url
        == "http://xn--12c1bik6bbd8ab6hd1b5jc6jta.com/"
    )
    assert (
        scan.make_event("http://xn--12c1bik6bbd8ab6hd1b5jc6jta.com:80/ทดสอบ", dummy=True).url
        == "http://xn--12c1bik6bbd8ab6hd1b5jc6jta.com/ทดสอบ"
    )

    assert scan.make_event("เราเที่ยวด้วยกัน.com", dummy=True).data == "xn--12c1bik6bbd8ab6hd1b5jc6jta.com"
    assert scan.make_event("bob@เราเที่ยวด้วยกัน.com", dummy=True).data == "bob@xn--12c1bik6bbd8ab6hd1b5jc6jta.com"
    assert scan.make_event("ทดสอบ@เราเที่ยวด้วยกัน.com", dummy=True).data == "ทดสอบ@xn--12c1bik6bbd8ab6hd1b5jc6jta.com"
    assert scan.make_event("เราเที่ยวด้วยกัน.com:80", dummy=True).data == "xn--12c1bik6bbd8ab6hd1b5jc6jta.com:80"
    assert (
        scan.make_event("http://เราเที่ยวด้วยกัน.com:80", dummy=True).url == "http://xn--12c1bik6bbd8ab6hd1b5jc6jta.com/"
    )
    assert (
        scan.make_event("http://เราเที่ยวด้วยกัน.com:80/ทดสอบ", dummy=True).url
        == "http://xn--12c1bik6bbd8ab6hd1b5jc6jta.com/ทดสอบ"
    )

    # test event uuid
    import uuid

    parent_event1 = scan.make_event("evilcorp.com", parent=scan.root_event, context="test context")
    parent_event2 = scan.make_event("evilcorp.com", parent=scan.root_event, context="test context")

    event1 = scan.make_event("evilcorp.com:80", parent=parent_event1, context="test context")
    assert hasattr(event1, "_uuid")
    assert hasattr(event1, "uuid")
    assert isinstance(event1._uuid, uuid.UUID)
    assert isinstance(event1.uuid, str)
    assert event1.uuid == f"{event1.type}:{event1._uuid}"
    event2 = scan.make_event("evilcorp.com:80", parent=parent_event2, context="test context")
    assert hasattr(event2, "_uuid")
    assert hasattr(event2, "uuid")
    assert isinstance(event2._uuid, uuid.UUID)
    assert isinstance(event2.uuid, str)
    assert event2.uuid == f"{event2.type}:{event2._uuid}"
    # ids should match because the event type + data is the same
    assert event1.id == event2.id
    # but uuids should be unique!
    assert event1.uuid != event2.uuid
    # parent ids should match
    assert event1.parent_id == event2.parent_id == parent_event1.id == parent_event2.id
    # uuids should not
    assert event1.parent_uuid == parent_event1.uuid
    assert event2.parent_uuid == parent_event2.uuid
    assert event1.parent_uuid != event2.parent_uuid

    # test event serialization
    from bbot.core.event import event_from_json

    db_event = scan.make_event("evilcorp.com:80", parent=scan.root_event, context="test context")
    assert db_event.parent == scan.root_event
    assert db_event.parent is scan.root_event
    db_event.resolved_hosts = ("127.0.0.1",)
    db_event.scope_distance = 1
    assert db_event.discovery_context == "test context"
    assert db_event.discovery_path == ["test context"]
    assert len(db_event.parent_chain) == 1
    assert all(event_uuid_regex.match(u) for u in db_event.parent_chain)
    assert db_event.parent_chain[0] == str(db_event.uuid)
    assert db_event.parent.uuid == scan.root_event.uuid
    assert db_event.parent_uuid == scan.root_event.uuid
    timestamp = db_event.timestamp.timestamp()
    json_event = db_event.json()
    assert isinstance(json_event["uuid"], str)
    assert json_event["uuid"] == str(db_event.uuid)
    assert json_event["parent_uuid"] == str(scan.root_event.uuid)
    assert json_event["scope_distance"] == 1
    assert json_event["data"] == "evilcorp.com:80"
    assert json_event["type"] == "OPEN_TCP_PORT"
    assert json_event["host"] == "evilcorp.com"
    assert json_event["timestamp"] == timestamp
    assert json_event["discovery_context"] == "test context"
    assert json_event["discovery_path"] == ["test context"]
    assert json_event["parent_chain"] == db_event.parent_chain
    assert json_event["parent_chain"][0] == str(db_event.uuid)
    reconstituted_event = event_from_json(json_event)
    assert isinstance(reconstituted_event._uuid, uuid.UUID)
    assert str(reconstituted_event.uuid) == json_event["uuid"]
    assert str(reconstituted_event.parent_uuid) == json_event["parent_uuid"]
    assert reconstituted_event.uuid == db_event.uuid
    assert reconstituted_event.parent_uuid == scan.root_event.uuid
    assert reconstituted_event.scope_distance == 1
    assert reconstituted_event.timestamp.timestamp() == timestamp
    assert reconstituted_event.data == "evilcorp.com:80"
    assert reconstituted_event.type == "OPEN_TCP_PORT"
    assert reconstituted_event.host == "evilcorp.com"
    assert reconstituted_event.discovery_context == "test context"
    assert reconstituted_event.discovery_path == ["test context"]
    assert reconstituted_event.parent_chain == db_event.parent_chain
    assert "127.0.0.1" in reconstituted_event.resolved_hosts
    hostless_event = scan.make_event("asdf", "ASDF", dummy=True)
    hostless_event_json = hostless_event.json()
    assert hostless_event_json["type"] == "ASDF"
    assert hostless_event_json["data"] == "asdf"
    assert "host" not in hostless_event_json

    http_response = scan.make_event(blasthttp_response, "HTTP_RESPONSE", parent=scan.root_event)
    assert http_response.parent_id == scan.root_event.id
    assert http_response.data["input"] == "http://example.com:80"
    assert (
        http_response.raw_response
        == 'HTTP/1.1 200 OK\r\nConnection: close\r\nAge: 526111\r\nCache-Control: max-age=604800\r\nContent-Type: text/html; charset=UTF-8\r\nDate: Mon, 14 Nov 2022 17:14:27 GMT\r\nEtag: "3147526947+ident+gzip"\r\nExpires: Mon, 21 Nov 2022 17:14:27 GMT\r\nLast-Modified: Thu, 17 Oct 2019 07:18:26 GMT\r\nServer: ECS (agb/A445)\r\nVary: Accept-Encoding\r\nX-Cache: HIT\r\n\r\n<!doctype html>\n<html>\n<head>\n    <title>Example Domain</title>\n\n    <meta charset="utf-8" />\n    <meta http-equiv="Content-type" content="text/html; charset=utf-8" />\n    <meta name="viewport" content="width=device-width, initial-scale=1" />\n    <style type="text/css">\n    body {\n        background-color: #f0f0f2;\n        margin: 0;\n        padding: 0;\n        font-family: -apple-system, system-ui, BlinkMacSystemFont, "Segoe UI", "Open Sans", "Helvetica Neue", Helvetica, Arial, sans-serif;\n        \n    }\n    div {\n        width: 600px;\n        margin: 5em auto;\n        padding: 2em;\n        background-color: #fdfdff;\n        border-radius: 0.5em;\n        box-shadow: 2px 3px 7px 2px rgba(0,0,0,0.02);\n    }\n    a:link, a:visited {\n        color: #38488f;\n        text-decoration: none;\n    }\n    @media (max-width: 700px) {\n        div {\n            margin: 0 auto;\n            width: auto;\n        }\n    }\n    </style>    \n</head>\n\n<body>\n<div>\n    <h1>Example Domain</h1>\n    <p>This domain is for use in illustrative examples in documents. You may use this\n    domain in literature without prior coordination or asking for permission.</p>\n    <p><a href="https://www.iana.org/domains/example">More information...</a></p>\n</div>\n</body>\n</html>\n'
    )
    json_event = http_response.json(mode="graph")
    assert "data" in json_event
    assert "data_json" not in json_event
    assert isinstance(json_event["data"], str)
    json_event = http_response.json()
    assert "data" not in json_event
    assert "data_json" in json_event
    assert isinstance(json_event["data_json"], dict)
    assert json_event["type"] == "HTTP_RESPONSE"
    assert json_event["host"] == "example.com"
    assert json_event["parent"] == scan.root_event.id
    reconstituted_event = event_from_json(json_event)
    assert isinstance(reconstituted_event.data, dict)
    assert reconstituted_event.data["input"] == "http://example.com:80"
    assert reconstituted_event.host == "example.com"
    assert reconstituted_event.type == "HTTP_RESPONSE"
    assert reconstituted_event.parent_id == scan.root_event.id

    # a re-emitted response is distinguished by a marker on the event rather than in its data,
    # and has to keep that distinct id across a json round trip
    assert "reemit_source" not in http_response.json()
    unpacked_response = scan.make_event(blasthttp_response, "HTTP_RESPONSE", parent=scan.root_event)
    assert unpacked_response.id == http_response.id
    unpacked_response.reemit_source = "js_unpacker"
    assert unpacked_response.id != http_response.id
    assert "_reemit_source" not in unpacked_response.data
    unpacked_json = unpacked_response.json()
    assert unpacked_json["reemit_source"] == "js_unpacker"
    assert "_reemit_source" not in unpacked_json["data_json"]
    reconstituted_unpacked = event_from_json(unpacked_json)
    assert reconstituted_unpacked.reemit_source == "js_unpacker"
    assert reconstituted_unpacked.id == unpacked_response.id

    event_1 = scan.make_event("127.0.0.1", parent=scan.root_event)
    event_2 = scan.make_event("127.0.0.2", parent=event_1)
    event_3 = scan.make_event("127.0.0.3", parent=event_2)
    event_3._omit = True
    event_4 = scan.make_event("127.0.0.4", parent=event_3)
    event_5 = scan.make_event("127.0.0.5", parent=event_4)
    assert event_5.get_parents() == [event_4, event_3, event_2, event_1, scan.root_event]
    assert event_5.get_parents(omit=True) == [event_4, event_2, event_1, scan.root_event]
    assert event_5.get_parents(include_self=True) == [event_5, event_4, event_3, event_2, event_1, scan.root_event]

    # test host backup
    host_event = scan.make_event("asdf.evilcorp.com", "DNS_NAME", parent=scan.root_event)
    assert host_event.host_original == "asdf.evilcorp.com"
    host_event.host = "_wildcard.evilcorp.com"
    assert host_event.host == "_wildcard.evilcorp.com"
    assert host_event.host_original == "asdf.evilcorp.com"

    # test storage bucket validation
    bucket_event = scan.make_event(
        {"name": "ASDF.s3.amazonaws.com", "url": "https://ASDF.s3.amazonaws.com"},
        "STORAGE_BUCKET",
        parent=scan.root_event,
    )
    assert bucket_event.data["name"] == "asdf.s3.amazonaws.com"
    assert bucket_event.data["url"] == "https://asdf.s3.amazonaws.com/"

    # test module sequence
    module = scan._make_dummy_module("mymodule")
    parent_event_1 = scan.make_event("127.0.0.1", module=module, parent=scan.root_event)
    assert str(parent_event_1.module) == "mymodule"
    assert str(parent_event_1.module_sequence) == "mymodule"
    parent_event_2 = scan.make_event("127.0.0.2", module=module, parent=parent_event_1)
    assert str(parent_event_2.module) == "mymodule"
    assert str(parent_event_2.module_sequence) == "mymodule"
    parent_event_3 = scan.make_event("127.0.0.3", module=module, parent=parent_event_2)
    assert str(parent_event_3.module) == "mymodule"
    assert str(parent_event_3.module_sequence) == "mymodule"

    module = scan._make_dummy_module("mymodule")
    parent_event_1 = scan.make_event("127.0.0.1", module=module, parent=scan.root_event)
    parent_event_1._omit = True
    assert str(parent_event_1.module) == "mymodule"
    assert str(parent_event_1.module_sequence) == "mymodule"
    parent_event_2 = scan.make_event("127.0.0.2", module=module, parent=parent_event_1)
    parent_event_2._omit = True
    assert str(parent_event_2.module) == "mymodule"
    assert str(parent_event_2.module_sequence) == "mymodule->mymodule"
    parent_event_3 = scan.make_event("127.0.0.3", module=module, parent=parent_event_2)
    assert str(parent_event_3.module) == "mymodule"
    assert str(parent_event_3.module_sequence) == "mymodule->mymodule->mymodule"

    # event with no data
    with pytest.raises(ValidationError):
        event = scan.make_event(None, "DNS_NAME", parent=scan.root_event)

    await scan._cleanup()


@pytest.mark.asyncio
async def test_event_discovery_context():
    from bbot.modules.base import BaseModule

    scan = Scanner("evilcorp.com")
    await scan._prep()
    await scan.helpers.dns._mock_dns(
        {
            "evilcorp.com": {"A": ["1.2.3.4"]},
            "one.evilcorp.com": {"A": ["1.2.3.4"]},
            "two.evilcorp.com": {"A": ["1.2.3.4"]},
            "three.evilcorp.com": {"A": ["1.2.3.4"]},
            "four.evilcorp.com": {"A": ["1.2.3.4"]},
        }
    )

    dummy_module_1 = scan._make_dummy_module("module_1")
    dummy_module_2 = scan._make_dummy_module("module_2")

    class DummyModule(BaseModule):
        watched_events = ["DNS_NAME"]
        _name = "dummy_module"

        async def handle_event(self, event):
            new_event = None
            if event.data == "evilcorp.com":
                new_event = scan.make_event(
                    "one.evilcorp.com",
                    "DNS_NAME",
                    event,
                    context="{module} invoked forbidden magick to discover {event.type} {event.data}",
                    module=dummy_module_1,
                )
            elif event.data == "one.evilcorp.com":
                new_event = scan.make_event(
                    "two.evilcorp.com",
                    "DNS_NAME",
                    event,
                    context="{module} pledged its allegiance to cthulu and was awarded {event.type} {event.data}",
                    module=dummy_module_1,
                )
            elif event.data == "two.evilcorp.com":
                new_event = scan.make_event(
                    "three.evilcorp.com",
                    "DNS_NAME",
                    event,
                    context="{module} asked nicely and was given {event.type} {event.data}",
                    module=dummy_module_2,
                )
            elif event.data == "three.evilcorp.com":
                new_event = scan.make_event(
                    "four.evilcorp.com",
                    "DNS_NAME",
                    event,
                    context="{module} used brute force to obtain {event.type} {event.data}",
                    module=dummy_module_2,
                )
            if new_event is not None:
                await self.emit_event(new_event)

    dummy_module = DummyModule(scan)

    scan.modules["dummy_module"] = dummy_module

    # test discovery context
    test_event = dummy_module.make_event("evilcorp.com", "DNS_NAME", parent=scan.root_event)
    assert test_event.discovery_context == "dummy_module discovered DNS_NAME: evilcorp.com"

    test_event2 = dummy_module.make_event(
        "evilcorp.com", "DNS_NAME", parent=scan.root_event, context="{module} {found} {event.host}"
    )
    assert test_event2.discovery_context == "dummy_module {found} evilcorp.com"
    # jank input
    test_event3 = dummy_module.make_event(
        "http://evilcorp.com/{http://evilcorp.org!@#%@#$:,,,}", "URL_UNVERIFIED", parent=scan.root_event
    )
    assert (
        test_event3.discovery_context
        == "dummy_module discovered URL_UNVERIFIED: http://evilcorp.com/{http:/evilcorp.org!@"
    )

    events = [e async for e in scan.async_start()]
    assert len(events) == 7

    assert 1 == len(
        [
            e
            for e in events
            if e.type == "DNS_NAME"
            and e.data == "evilcorp.com"
            and e.discovery_context == f"Scan {scan.name} seeded with DNS_NAME: evilcorp.com"
            and e.discovery_path == [f"Scan {scan.name} seeded with DNS_NAME: evilcorp.com"]
        ]
    )
    assert 1 == len(
        [
            e
            for e in events
            if e.type == "DNS_NAME"
            and e.data == "one.evilcorp.com"
            and e.discovery_context == "module_1 invoked forbidden magick to discover DNS_NAME one.evilcorp.com"
            and e.discovery_path
            == [
                f"Scan {scan.name} seeded with DNS_NAME: evilcorp.com",
                "module_1 invoked forbidden magick to discover DNS_NAME one.evilcorp.com",
            ]
        ]
    )
    assert 1 == len(
        [
            e
            for e in events
            if e.type == "DNS_NAME"
            and e.data == "two.evilcorp.com"
            and e.discovery_context
            == "module_1 pledged its allegiance to cthulu and was awarded DNS_NAME two.evilcorp.com"
            and e.discovery_path
            == [
                f"Scan {scan.name} seeded with DNS_NAME: evilcorp.com",
                "module_1 invoked forbidden magick to discover DNS_NAME one.evilcorp.com",
                "module_1 pledged its allegiance to cthulu and was awarded DNS_NAME two.evilcorp.com",
            ]
        ]
    )
    assert 1 == len(
        [
            e
            for e in events
            if e.type == "DNS_NAME"
            and e.data == "three.evilcorp.com"
            and e.discovery_context == "module_2 asked nicely and was given DNS_NAME three.evilcorp.com"
            and e.discovery_path
            == [
                f"Scan {scan.name} seeded with DNS_NAME: evilcorp.com",
                "module_1 invoked forbidden magick to discover DNS_NAME one.evilcorp.com",
                "module_1 pledged its allegiance to cthulu and was awarded DNS_NAME two.evilcorp.com",
                "module_2 asked nicely and was given DNS_NAME three.evilcorp.com",
            ]
        ]
    )
    final_path = [
        f"Scan {scan.name} seeded with DNS_NAME: evilcorp.com",
        "module_1 invoked forbidden magick to discover DNS_NAME one.evilcorp.com",
        "module_1 pledged its allegiance to cthulu and was awarded DNS_NAME two.evilcorp.com",
        "module_2 asked nicely and was given DNS_NAME three.evilcorp.com",
        "module_2 used brute force to obtain DNS_NAME four.evilcorp.com",
    ]
    final_event = [
        e
        for e in events
        if e.type == "DNS_NAME"
        and e.data == "four.evilcorp.com"
        and e.discovery_context == "module_2 used brute force to obtain DNS_NAME four.evilcorp.com"
        and e.discovery_path == final_path
    ]
    assert 1 == len(final_event)
    j = final_event[0].json()
    assert j["discovery_path"] == final_path

    await scan._cleanup()

    # test to make sure this doesn't come back
    #  https://github.com/blacklanternsecurity/bbot/issues/1498
    scan = Scanner("http://blacklanternsecurity.com", config={"dns": {"minimal": False}})
    await scan._prep()
    await scan.helpers.dns._mock_dns(
        {"blacklanternsecurity.com": {"TXT": ["blsops.com"], "A": ["127.0.0.1"]}, "blsops.com": {"A": ["127.0.0.1"]}}
    )
    events = [e async for e in scan.async_start()]
    blsops_event = [e for e in events if e.type == "DNS_NAME" and e.data == "blsops.com"]
    assert len(blsops_event) == 1
    assert blsops_event[0].discovery_path[1] == "URL_UNVERIFIED has host DNS_NAME: blacklanternsecurity.com"

    await scan._cleanup()


@pytest.mark.asyncio
async def test_event_discovery_context_placeholders():
    """
    A discovery context placeholder reads the fields an event offers and the keys of its data. Any other
    placeholder is left as written, so target data that looks like one can't read anything from the scan.
    """
    scan = Scanner("evilcorp.com")
    await scan._prep()
    dummy_module = scan._make_dummy_module("dummy_module")

    ip_event = dummy_module.make_event("1.2.3.4", "IP_ADDRESS", parent=scan.root_event)
    url_event = dummy_module.make_event(
        "http://evilcorp.com/",
        "URL",
        parent=ip_event,
        tags=["status-200"],
        context="{module} asked {event.parent.host} and got {event.http_status} from {event.data[url]}",
    )
    assert url_event.discovery_context == "dummy_module asked 1.2.3.4 and got 200 from http://evilcorp.com/"

    # the scan event's data is the whole preset, and it offers none of it
    ip_event.discovery_context = "{module} found {event.type} under {event.parent.type}: {event.parent.data}"
    assert ip_event.discovery_context == "dummy_module found IP_ADDRESS under SCAN: {event.parent.data}"

    for placeholder in (
        "{module.scan.config}",
        "{module.scan.config[modules]}",
        "{event.scan.config}",
        "{event.module.scan.config}",
        "{event.__init__.__globals__}",
        "{event.host.__class__}",
        "{event.data.__class__}",
        "{event.type[0]}",
        "{event.type:>50}",
        "{event.type!r}",
    ):
        # the way a module's f-string puts a URL or a header value into its context
        event = dummy_module.make_event(
            "evilcorp.com",
            "DNS_NAME",
            parent=scan.root_event,
            context=f"{{module}} found {{event.type}} at http://evilcorp.com/{placeholder}",
        )
        assert event.discovery_context == f"dummy_module found DNS_NAME at http://evilcorp.com/{placeholder}"

    # a context that isn't a string is stored as given
    event = dummy_module.make_event("evilcorp.com", "DNS_NAME", parent=scan.root_event, context=123)
    assert event.discovery_context == 123

    await scan._cleanup()


def test_event_discovery_context_placeholders_in_use():
    """
    Every placeholder BBOT's own code writes into a discovery context reads only fields that some event offers.
    """
    import re
    import ast
    from bbot.core.event.base import BaseEvent

    def event_classes(cls=BaseEvent):
        yield cls
        for subclass in cls.__subclasses__():
            yield from event_classes(subclass)

    offered = set().union(*(cls._discovery_context_fields for cls in event_classes()))

    package_dir = Path(__file__).parents[2]
    unreadable = set()
    for path in package_dir.rglob("*.py"):
        if "test" in path.relative_to(package_dir).parts:
            continue
        tree = ast.parse(path.read_text())
        # docstrings aren't contexts, and an f-string is read whole instead of piece by piece
        skipped = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.JoinedStr):
                skipped.update(id(value) for value in node.values)
            elif isinstance(node, (ast.Module, ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)):
                if ast.get_docstring(node, clean=False) is not None:
                    skipped.add(id(node.body[0].value))
        for node in ast.walk(tree):
            if id(node) in skipped:
                continue
            if isinstance(node, ast.JoinedStr):
                # the literal parts arrive unescaped; an interpolated value is unknown until runtime
                text = "".join(v.value if isinstance(v, ast.Constant) else "\0" for v in node.values)
            elif isinstance(node, ast.Constant) and isinstance(node.value, str):
                text = node.value
            else:
                continue
            for placeholder in BaseEvent._discovery_context_regex.findall(text):
                # {module}, or {event} followed by attributes and then keys
                attributes = re.fullmatch(r"\{event((?:\.\w+)*)(?:\[\w+\])*\}", placeholder)
                if placeholder != "{module}" and not (attributes and set(attributes[1].split(".")[1:]) <= offered):
                    unreadable.add(f"{path.relative_to(package_dir)}:{node.lineno} {placeholder}")

    assert not unreadable, f"Placeholders no event offers the fields for: {sorted(unreadable)}"


@pytest.mark.asyncio
async def test_url_template_segment(bbot_scanner):
    # a URL with an unfilled {placeholder} path segment is never visited, and neither is anything found under it
    scan = bbot_scanner(config={"url_querystring_remove": False})
    await scan._prep()
    for url in (
        "http://www.evilcorp.com/search/{search_term_string}",
        "http://www.evilcorp.com/search/%7Bsearch_term_string%7D/jobs/",
        "http://www.evilcorp.com/users/%7buser_id%7d/entitlements",
    ):
        event = scan.make_event(url, "URL_UNVERIFIED", parent=scan.root_event)
        assert "spider-max" in event.tags, url
    child = scan.make_event("http://www.evilcorp.com/search/", "URL_UNVERIFIED", parent=event)
    assert "spider-max" in child.tags

    # braces inside a segment or in the query string are not a template segment
    for url in (
        "http://www.evilcorp.com/a%7Bb%7Dc/",
        "http://www.evilcorp.com/{a}b",
        "http://www.evilcorp.com/search?q={search_term_string}",
    ):
        event = scan.make_event(url, "URL_UNVERIFIED", parent=scan.root_event)
        assert "spider-max" not in event.tags, url

    await scan._cleanup()


@pytest.mark.asyncio
async def test_event_web_spider_distance(bbot_scanner):
    # make sure web spider distance inheritance works as intended
    # and we don't have any runaway situations with SOCIAL events + URLs

    # URL_UNVERIFIED events should not increment web spider distance
    scan = bbot_scanner(config={"web": {"spider_distance": 1}})
    await scan._prep()
    url_event_1 = scan.make_event("http://www.evilcorp.com/test1", "URL_UNVERIFIED", parent=scan.root_event)
    assert url_event_1.web_spider_distance == 0
    url_event_2 = scan.make_event("http://www.evilcorp.com/test2", "URL_UNVERIFIED", parent=url_event_1)
    assert url_event_2.web_spider_distance == 0
    url_event_3 = scan.make_event(
        "http://www.evilcorp.com/test3", "URL_UNVERIFIED", parent=url_event_2, tags=["spider-danger"]
    )
    assert url_event_3.web_spider_distance == 0
    assert "spider-danger" in url_event_3.tags
    assert "spider-max" not in url_event_3.tags

    # URL events should increment web spider distance
    scan = bbot_scanner(config={"web": {"spider_distance": 1}})
    await scan._prep()
    url_event_1 = scan.make_event("http://www.evilcorp.com/test1", "URL", parent=scan.root_event, tags="status-200")
    assert url_event_1.web_spider_distance == 0
    url_event_2 = scan.make_event("http://www.evilcorp.com/test2", "URL", parent=url_event_1, tags="status-200")
    assert url_event_2.web_spider_distance == 0
    url_event_3 = scan.make_event(
        "http://www.evilcorp.com/test3", "URL_UNVERIFIED", parent=url_event_2, tags=["spider-danger"]
    )
    assert url_event_3.web_spider_distance == 1
    assert "spider-danger" in url_event_3.tags
    assert "spider-max" not in url_event_3.tags

    # SOCIAL events should inherit spider distance
    social_event = scan.make_event(
        {"platform": "github", "url": "http://www.evilcorp.com/test4"}, "SOCIAL", parent=url_event_3
    )
    assert social_event.web_spider_distance == 1
    assert "spider-danger" in social_event.tags
    url_event_4 = scan.make_event("http://www.evilcorp.com/test4", "URL_UNVERIFIED", parent=social_event)
    assert url_event_4.web_spider_distance == 2
    assert "spider-danger" in url_event_4.tags
    assert "spider-max" in url_event_4.tags
    social_event_2 = scan.make_event(
        {"platform": "github", "url": "http://www.evilcorp.com/test5"}, "SOCIAL", parent=url_event_4
    )
    assert social_event_2.web_spider_distance == 2
    assert "spider-danger" in social_event_2.tags
    assert "spider-max" in social_event_2.tags
    url_event_5 = scan.make_event("http://www.evilcorp.com/test5", "URL_UNVERIFIED", parent=social_event_2)
    assert url_event_5.web_spider_distance == 3
    assert "spider-danger" in url_event_5.tags
    assert "spider-max" in url_event_5.tags

    url_event = scan.make_event("http://www.evilcorp.com", "URL_UNVERIFIED", parent=scan.root_event)
    assert url_event.web_spider_distance == 0
    assert "spider-danger" not in url_event.tags
    assert "spider-max" not in url_event.tags
    url_event_2 = scan.make_event(
        "http://www.evilcorp.com", "URL_UNVERIFIED", parent=scan.root_event, tags="spider-danger"
    )
    url_event_2b = scan.make_event("http://www.evilcorp.com", "URL", parent=url_event_2, tags="status-200")
    assert url_event_2b.web_spider_distance == 0
    assert "spider-danger" in url_event_2b.tags
    assert "spider-max" not in url_event_2b.tags
    url_event_3 = scan.make_event(
        "http://www.evilcorp.com/3", "URL_UNVERIFIED", parent=url_event_2b, tags="spider-danger"
    )
    assert url_event_3.web_spider_distance == 1
    assert "spider-danger" in url_event_3.tags
    assert "spider-max" not in url_event_3.tags
    url_event_4 = scan.make_event("http://evilcorp.com", "URL", parent=url_event_3, tags="status-200")
    assert url_event_4.web_spider_distance == 0
    assert "spider-danger" not in url_event_4.tags
    assert "spider-max" not in url_event_4.tags
    url_event_4.add_tag("spider-danger")
    assert url_event_4.web_spider_distance == 0
    assert "spider-danger" in url_event_4.tags
    assert "spider-max" not in url_event_4.tags
    url_event_4.remove_tag("spider-danger")
    assert url_event_4.web_spider_distance == 0
    assert "spider-danger" not in url_event_4.tags
    assert "spider-max" not in url_event_4.tags
    url_event_5 = scan.make_event("http://evilcorp.com/5", "URL_UNVERIFIED", parent=url_event_4)
    assert url_event_5.web_spider_distance == 0
    assert "spider-danger" not in url_event_5.tags
    assert "spider-max" not in url_event_5.tags
    url_event_5.add_tag("spider-danger")
    # if host is the same as parent, web spider distance should auto-increment after adding spider-danger tag
    assert url_event_5.web_spider_distance == 1
    assert "spider-danger" in url_event_5.tags
    assert "spider-max" not in url_event_5.tags


@pytest.mark.asyncio
async def test_event_archived_provenance():
    """A finding whose evidence is an archived snapshot renders with an [ARCHIVED] marker, so the
    severity is never read as a claim about the live host."""
    scan = Scanner()
    await scan._prep()
    archived_response = scan.make_event(
        {
            "method": "GET",
            "url": "http://www.evilcorp.com/asdf",
            "hash": {"header_mmh3": "1", "body_mmh3": "2"},
            "raw_header": "HTTP/1.1 200 OK\r\n\r\n",
            "archive_url": "http://web.archive.org/web/20190101000000/http://www.evilcorp.com/asdf",
        },
        "HTTP_RESPONSE",
        parent=scan.root_event,
        tags=["from-wayback", "archived"],
    )

    finding = scan.make_event(
        {
            "host": "www.evilcorp.com",
            "description": "test",
            "severity": "HIGH",
            "confidence": "HIGH",
            "name": "Test Finding",
        },
        "FINDING",
        parent=archived_response,
    )
    archive_url = "http://web.archive.org/web/20190101000000/http://www.evilcorp.com/asdf"
    assert finding.archive_url == archive_url
    assert finding.pretty_string.startswith("[ARCHIVED] Severity: [HIGH]")
    # output.txt / stdout render data_human, which carries the snapshot URL itself
    assert finding.data_human.startswith("Severity: [HIGH]")
    assert finding.data_human.endswith(f"(archived: {archive_url})")
    # output.json serializes json(), and the snapshot URL must not become part of the finding's identity
    assert finding.json()["archive_url"] == archive_url
    assert "archive_url" not in finding.json()["data_json"]

    live_response = scan.make_event(
        {
            "method": "GET",
            "url": "http://www.evilcorp.com/qwerty",
            "hash": {"header_mmh3": "3", "body_mmh3": "4"},
            "raw_header": "HTTP/1.1 200 OK\r\n\r\n",
        },
        "HTTP_RESPONSE",
        parent=scan.root_event,
    )
    live_finding = scan.make_event(
        {
            "host": "www.evilcorp.com",
            "description": "test",
            "severity": "HIGH",
            "confidence": "HIGH",
            "name": "Live Finding",
        },
        "FINDING",
        parent=live_response,
    )
    assert live_finding.archive_url is None
    assert live_finding.pretty_string.startswith("Severity: [HIGH]")
    assert live_finding.data_human.startswith("Severity: [HIGH]")
    assert "archive_url" not in live_finding.json()

    await scan._cleanup()


@pytest.mark.asyncio
async def test_event_closest_host():
    scan = Scanner()
    await scan._prep()
    # first event has a host
    event1 = scan.make_event("evilcorp.com", "DNS_NAME", parent=scan.root_event)
    assert event1.host == "evilcorp.com"
    # second event has a host + url
    event2 = scan.make_event(
        {
            "method": "GET",
            "url": "http://www.evilcorp.com/asdf",
            "hash": {"header_mmh3": "1", "body_mmh3": "2"},
            "raw_header": "HTTP/1.1 301 Moved Permanently\r\nLocation: http://www.evilcorp.com/asdf\r\n\r\n",
        },
        "HTTP_RESPONSE",
        parent=event1,
    )
    assert event2.host == "www.evilcorp.com"
    # third event has a path
    event3 = scan.make_event({"path": "/tmp/asdf.txt"}, "FILESYSTEM", parent=event2)
    assert not event3.host
    # finding automatically uses the host from the second event
    finding = scan.make_event(
        {"description": "test", "severity": "LOW", "confidence": "MEDIUM", "name": "Test Finding"},
        "FINDING",
        parent=event3,
    )
    assert finding.data["host"] == "www.evilcorp.com"
    assert finding.data["url"] == "http://www.evilcorp.com/asdf"
    assert finding.data["path"] == "/tmp/asdf.txt"
    assert finding.host == "www.evilcorp.com"
    # same with vuln
    vuln = scan.make_event(
        {"description": "test", "severity": "HIGH", "confidence": "HIGH", "name": "Test Finding"},
        "FINDING",
        parent=event3,
    )
    assert vuln.data["host"] == "www.evilcorp.com"
    assert vuln.data["url"] == "http://www.evilcorp.com/asdf"
    assert vuln.data["path"] == "/tmp/asdf.txt"
    assert vuln.host == "www.evilcorp.com"

    # finding inherits the port from its parent, and keeps it across a json round trip
    from bbot.core.event import event_from_json

    open_port = scan.make_event("8.8.8.8:53", "OPEN_TCP_PORT", parent=scan.root_event)
    port_finding = scan.make_event(
        {"description": "test", "severity": "LOW", "confidence": "MEDIUM", "name": "Test Finding"},
        "FINDING",
        parent=open_port,
    )
    assert port_finding.host == ipaddress.ip_address("8.8.8.8")
    assert port_finding.port == 53
    assert port_finding.json()["port"] == 53
    reconstituted_finding = event_from_json(port_finding.json())
    assert reconstituted_finding.port == 53
    assert reconstituted_finding.id == port_finding.id
    # a finding with its own host doesn't inherit anything
    own_host_finding = scan.make_event(
        {"host": "1.2.3.4", "description": "test", "severity": "LOW", "confidence": "MEDIUM", "name": "Test Finding"},
        "FINDING",
        parent=open_port,
    )
    assert own_host_finding.port is None
    assert "port" not in own_host_finding.json()
    assert event_from_json(own_host_finding.json()).port is None

    # no host and no path == not allowed
    event3 = scan.make_event("wat", "ASDF", parent=scan.root_event)
    assert not event3.host
    with pytest.raises(ValueError):
        finding = scan.make_event(
            {"description": "test", "severity": "LOW", "confidence": "MEDIUM", "name": "Test Finding"},
            "FINDING",
            parent=event3,
        )
    finding = scan.make_event(
        {
            "path": "/tmp/asdf.txt",
            "description": "test",
            "severity": "LOW",
            "confidence": "MEDIUM",
            "name": "Test Finding",
        },
        "FINDING",
        parent=event3,
    )
    assert finding is not None
    finding = scan.make_event(
        {
            "host": "evilcorp.com",
            "description": "test",
            "severity": "LOW",
            "confidence": "MEDIUM",
            "name": "Test Finding",
        },
        "FINDING",
        parent=event3,
    )
    assert finding is not None
    with pytest.raises(ValueError):
        vuln = scan.make_event(
            {"description": "test", "severity": "HIGH", "confidence": "CONFIRMED", "name": "Test Finding"},
            "FINDING",
            parent=event3,
        )
    vuln = scan.make_event(
        {
            "path": "/tmp/asdf.txt",
            "description": "test",
            "severity": "HIGH",
            "confidence": "CONFIRMED",
            "name": "Test Finding",
        },
        "FINDING",
        parent=event3,
    )
    assert vuln is not None
    vuln = scan.make_event(
        {
            "host": "evilcorp.com",
            "description": "test",
            "severity": "HIGH",
            "confidence": "CONFIRMED",
            "name": "Test Finding",
        },
        "FINDING",
        parent=event3,
    )
    assert vuln is not None


@pytest.mark.asyncio
async def test_event_magic():
    from bbot.core.helpers.libmagic import get_magic_info, get_compression

    import base64

    zip_base64 = "UEsDBAoDAAAAAOMmZ1lR4FaHBQAAAAUAAAAIAAAAYXNkZi50eHRhc2RmClBLAQI/AwoDAAAAAOMmZ1lR4FaHBQAAAAUAAAAIACQAAAAAAAAAIICkgQAAAABhc2RmLnR4dAoAIAAAAAAAAQAYAICi2B77MNsBgKLYHvsw2wGAotge+zDbAVBLBQYAAAAAAQABAFoAAAArAAAAAAA="
    zip_bytes = base64.b64decode(zip_base64)
    zip_file = Path("/tmp/.bbottestzipasdkfjalsdf.zip")
    with open(zip_file, "wb") as f:
        f.write(zip_bytes)

    # test magic helpers
    extension, mime_type, description, confidence = get_magic_info(zip_file)
    assert extension == ".zip"
    assert mime_type == "application/zip"
    assert description == "PKZIP Archive file"
    assert confidence > 0
    assert get_compression(mime_type) == "zip"

    # test filesystem event - file
    scan = Scanner()
    await scan._prep()
    event = scan.make_event({"path": zip_file}, "FILESYSTEM", parent=scan.root_event)
    assert event.data == {
        "path": "/tmp/.bbottestzipasdkfjalsdf.zip",
        # files are identified by content, so they can be stored and deduplicated wherever they end up
        "sha256": hashlib.sha256(zip_bytes).hexdigest(),
        "size": len(zip_bytes),
        "magic_extension": ".zip",
        "magic_mime_type": "application/zip",
        "magic_description": "PKZIP Archive file",
        "magic_confidence": 0.9,
        "compression": "zip",
    }
    assert event.tags == {"file", "zip-archive", "compressed"}
    # a hash that's already there (e.g. an event read back from JSON) is kept
    event = scan.make_event({"path": zip_file, "sha256": "precomputed"}, "FILESYSTEM", parent=scan.root_event)
    assert event.data["sha256"] == "precomputed"

    # test filesystem event - folder
    scan = Scanner()
    await scan._prep()
    event = scan.make_event({"path": "/tmp"}, "FILESYSTEM", parent=scan.root_event)
    assert event.data == {"path": "/tmp"}
    assert event.tags == {"folder"}

    zip_file.unlink()


@pytest.mark.asyncio
async def test_mobile_app():
    scan = Scanner()
    await scan._prep()
    with pytest.raises(ValidationError):
        scan.make_event("com.evilcorp.app", "MOBILE_APP", parent=scan.root_event)
    with pytest.raises(ValidationError):
        scan.make_event({"id": "com.evilcorp.app"}, "MOBILE_APP", parent=scan.root_event)
    with pytest.raises(ValidationError):
        scan.make_event({"url": "https://play.google.com/store/apps/details"}, "MOBILE_APP", parent=scan.root_event)
    mobile_app = scan.make_event(
        {"url": "https://play.google.com/store/apps/details?id=com.evilcorp.app"}, "MOBILE_APP", parent=scan.root_event
    )
    assert sorted(mobile_app.data.items()) == [
        ("id", "com.evilcorp.app"),
        ("url", "https://play.google.com/store/apps/details?id=com.evilcorp.app"),
    ]

    scan = Scanner("MOBILE_APP:https://play.google.com/store/apps/details?id=com.evilcorp.app")
    events = [e async for e in scan.async_start()]
    assert len(events) == 3
    mobile_app_event = [e for e in events if e.type == "MOBILE_APP"][0]
    assert mobile_app_event.type == "MOBILE_APP"
    assert sorted(mobile_app_event.data.items()) == [
        ("id", "com.evilcorp.app"),
        ("url", "https://play.google.com/store/apps/details?id=com.evilcorp.app"),
    ]


@pytest.mark.asyncio
async def test_filesystem():
    scan = Scanner("FILESYSTEM:/tmp/asdfasdgasdfasdfddsdf")
    await scan._prep()
    events = [e async for e in scan.async_start()]
    assert len(events) == 3
    filesystem_events = [e for e in events if e.type == "FILESYSTEM"]
    assert len(filesystem_events) == 1
    assert filesystem_events[0].type == "FILESYSTEM"
    assert filesystem_events[0].data == {"path": "/tmp/asdfasdgasdfasdfddsdf"}


@pytest.mark.asyncio
async def test_event_hashing():
    scan = Scanner("example.com")
    await scan._prep()
    url_event = scan.make_event("https://api.example.com/", "URL_UNVERIFIED", parent=scan.root_event)
    host_event_1 = scan.make_event("www.example.com", "DNS_NAME", parent=url_event)
    host_event_2 = scan.make_event("test.example.com", "DNS_NAME", parent=url_event)
    finding_data = {
        "description": "Custom Yara Rule [find_string] Matched via identifier [str1]",
        "severity": "MEDIUM",
        "confidence": "HIGH",
        "name": "Finding",
    }
    finding1 = scan.make_event(finding_data, "FINDING", parent=host_event_1)
    finding2 = scan.make_event(finding_data, "FINDING", parent=host_event_2)
    finding3 = scan.make_event(finding_data, "FINDING", parent=host_event_2)

    assert finding1.data == {
        "description": "Custom Yara Rule [find_string] Matched via identifier [str1]",
        "name": "Finding",
        "severity": "MEDIUM",
        "confidence": "HIGH",
        "host": "www.example.com",
    }
    assert finding2.data == {
        "description": "Custom Yara Rule [find_string] Matched via identifier [str1]",
        "name": "Finding",
        "severity": "MEDIUM",
        "confidence": "HIGH",
        "host": "test.example.com",
    }
    assert finding3.data == {
        "description": "Custom Yara Rule [find_string] Matched via identifier [str1]",
        "name": "Finding",
        "severity": "MEDIUM",
        "confidence": "HIGH",
        "host": "test.example.com",
    }
    assert finding1.id != finding2.id
    assert finding2.id == finding3.id
    assert finding1.data_id != finding2.data_id
    assert finding2.data_id == finding3.data_id
    assert finding1.data_hash != finding2.data_hash
    assert finding2.data_hash == finding3.data_hash
    assert hash(finding1) != hash(finding2)
    assert hash(finding2) == hash(finding3)


@pytest.mark.asyncio
async def test_host_metadata():
    scan = Scanner("example.com")
    await scan._prep()

    # host_metadata should be lazy-initialized as empty dict
    dns_event = scan.make_event("example.com", "DNS_NAME", parent=scan.root_event)
    assert dns_event.host_metadata == {}

    # set host_metadata
    dns_event.host_metadata = {
        "example.com": {
            "cloud_providers": {
                "cloudflare": {"types": ["waf"], "match": "domain"},
            }
        },
        "104.18.26.217": {
            "cloud_providers": {
                "cloudflare": {"types": ["waf"], "match": "ip"},
                "amazon": {"types": ["cloud"], "match": "ip"},
            }
        },
    }

    # verify access
    assert "cloudflare" in dns_event.host_metadata["example.com"]["cloud_providers"]
    assert dns_event.host_metadata["104.18.26.217"]["cloud_providers"]["amazon"]["match"] == "ip"

    # verify JSON serialization
    j = dns_event.json()
    assert "host_metadata" in j
    assert j["host_metadata"]["example.com"]["cloud_providers"]["cloudflare"]["types"] == ["waf"]
    assert j["host_metadata"]["104.18.26.217"]["cloud_providers"]["amazon"]["match"] == "ip"

    # verify host_metadata is NOT serialized when empty
    dns_event2 = scan.make_event("test.example.com", "DNS_NAME", parent=scan.root_event)
    j2 = dns_event2.json()
    assert "host_metadata" not in j2

    # URL events also have host_metadata
    url_event = scan.make_event("https://example.com/", "URL_UNVERIFIED", parent=scan.root_event)
    assert url_event.host_metadata == {}
    url_event.host_metadata["example.com"] = {"cloud_providers": {"google": {"types": ["cloud"], "match": "domain"}}}
    j3 = url_event.json()
    assert j3["host_metadata"]["example.com"]["cloud_providers"]["google"]["types"] == ["cloud"]

    # URL event data dict should contain url, and optionally http_title/status_code
    assert url_event.data["url"] == "https://example.com/"
    url_event.http_title = "Example Domain"
    url_event.data["status_code"] = 200
    assert url_event.data["http_title"] == "Example Domain"
    assert url_event.http_status == 200
    j4 = url_event.json()
    assert j4["data_json"]["http_title"] == "Example Domain"
    assert j4["data_json"]["status_code"] == 200

    await scan._cleanup()


@pytest.mark.asyncio
async def test_web_parameter_minimize_sentinel():
    """Regression: forward_event distributes events via sequential awaits.
    A fast module can finish and _minimize() (dropping _module_consumers
    to 0, stripping original_value) before slower modules are queued.
    The sentinel hold in forward_event prevents this.

    We reproduce the race deterministically by patching queue_event to
    call _minimize() immediately after queueing (simulating the worker
    finishing before the next module is queued).
    """
    scan = Scanner("http://example.com", modules=["hunt"])
    await scan._prep()

    data = {
        "host": "example.com",
        "type": "COOKIE",
        "name": "session",
        "original_value": "abc123",
        "url": "https://example.com/",
        "description": "Set-Cookie Assigned Cookie [session]",
        "additional_params": {},
    }
    event = scan.make_event(data, "WEB_PARAMETER", parent=scan.root_event)

    # Patch every non-intercept module EXCEPT hunt: after queueing,
    # immediately _minimize() as if the worker finished instantly.
    # hunt is left un-patched -- it represents the slow module that
    # still needs original_value when it eventually processes.
    for module in scan.modules.values():
        if module._intercept or module.name == "hunt":
            continue
        orig_queue = module.queue_event

        async def _instant_finish(ev, _orig=orig_queue):
            before = ev._module_consumers
            await _orig(ev)
            if ev._module_consumers > before:
                ev._minimize()

        module.queue_event = _instant_finish

    # Reorder modules so fast (patched) output modules are iterated
    # before hunt.  This guarantees the race: a fast module finishes
    # and _minimize()s before hunt has been queued.
    hunt_mod = scan.modules.pop("hunt")
    scan.modules["hunt"] = hunt_mod

    await scan.egress_module.forward_event(event, {})

    # hunt must have accepted the event and still be holding it
    assert event._module_consumers >= 1, "no module accepted the event"
    # The sentinel must have prevented premature stripping
    assert "original_value" in event.data, "original_value stripped during distribution -- sentinel missing"

    await scan._cleanup()


@pytest.mark.asyncio
async def test_prefetched_response_released():
    """A URL's prefetched response stays until every module is done with the event, then is released."""
    scan = Scanner("http://example.com")
    await scan._prep()
    event = scan.make_event("http://example.com/app.js", "URL_UNVERIFIED", parent=scan.root_event)
    assert event.prefetched_response is None
    response = blasthttp.Response("http://example.com/app.js", 200, headers=[], body=b"var a = 1;")
    event.prefetched_response = response

    # two modules take the event; the first finishing doesn't release it
    event._module_consumers = 2
    event._minimize()
    assert event.prefetched_response is response
    event._minimize()
    assert event.prefetched_response is None

    await scan._cleanup()


@pytest.mark.asyncio
async def test_web_parameter_querystring_dedup():
    """A parameter is identified by its name and type on a page, not by the query string of
    the request that revealed it. url_querystring_collapse=False opts back in to treating
    sibling parameter values as significant, so those scans fuzz each variant separately."""

    def make_param(scan, url, name="message", param_type="POSTPARAM"):
        return scan.make_event(
            {
                "host": "example.com",
                "type": param_type,
                "name": name,
                "original_value": "",
                "url": url,
                "description": f"{param_type} [{name}]",
            },
            "WEB_PARAMETER",
            parent=scan.root_event,
        )

    base = "https://example.com/contact"
    rotating_value = f"{base}?csrf=a08157098935259&id=6"
    rotating_name = f"{base}?csrf=c19ae748d80ed939&id=6&aYBNT794ROfpo=0978126345"

    # collapse=True (the default, and what lightfuzz/lightfuzz-light inherit): a page that
    # reissues a token on every load is still one work item
    scan = Scanner("example.com", config={"url_querystring_remove": False, "url_querystring_collapse": True})
    await scan._prep()
    a = make_param(scan, f"{base}?csrf=7f01d97aec3100c7&id=6")
    e = make_param(scan, rotating_value)
    assert a.data_id == e.data_id, "rotating parameter values must collapse"
    assert hash(a) == hash(e)
    assert a._outgoing_dedup_hash(a) == e._outgoing_dedup_hash(e)
    # ...and ordering is not identity either
    assert make_param(scan, f"{base}?id=6&csrf=7f01d97aec3100c7").data_id == a.data_id

    # a page that invents a new parameter NAME on every load does not collapse here. dedup
    # structurally cannot fold those together, so lightfuzz's max_baseline_generations is
    # what bounds that loop
    assert make_param(scan, rotating_name).data_id != a.data_id

    # parameter names are part of the page's identity, so a front controller's pages stay
    # separate work items while their values do not
    assert make_param(scan, f"{base}?page=admin").data_id != make_param(scan, f"{base}?action=delete").data_id
    assert make_param(scan, f"{base}?page=admin").data_id == make_param(scan, f"{base}?page=login").data_id

    # a blank value is still a parameter
    assert make_param(scan, f"{base}?debug=&id=6").data_id != make_param(scan, f"{base}?id=6").data_id

    # a different parameter, page, or parameter type is still its own work item
    assert make_param(scan, base, name="subject").data_id != a.data_id
    assert make_param(scan, "https://example.com/other").data_id != a.data_id
    assert make_param(scan, base, param_type="GETPARAM").data_id != a.data_id
    await scan._cleanup()

    # collapse=False (lightfuzz-max, lightfuzz-xss): sibling values are significant again
    scan = Scanner("example.com", config={"url_querystring_remove": False, "url_querystring_collapse": False})
    await scan._prep()
    c = make_param(scan, f"{base}?csrf=7f01d97aec3100c7&id=6")
    assert make_param(scan, rotating_value).data_id != c.data_id
    assert make_param(scan, rotating_name).data_id != c.data_id
    assert make_param(scan, base).data_id != c.data_id
    # ...but the key still does not depend on parameter ordering
    assert make_param(scan, f"{base}?id=6&csrf=7f01d97aec3100c7").data_id == c.data_id
    # a blank value is significant in the mode whose whole point is that values are
    assert make_param(scan, f"{base}?debug=&id=6").data_id != make_param(scan, f"{base}?id=6").data_id
    await scan._cleanup()
