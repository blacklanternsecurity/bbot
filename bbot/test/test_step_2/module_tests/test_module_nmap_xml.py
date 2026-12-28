import sys
import xml.etree.ElementTree as ET

from bbot.modules.base import BaseModule
from bbot.test.worker import HTTPSERVER_PORT, HTTPSERVER_URL
from .base import ModuleTestBase


class TestNmap_XML(ModuleTestBase):
    modules_overrides = ["nmap_xml", "speculate"]
    targets = ["blacklanternsecurity.com", "127.0.0.3"]
    config_overrides = {"dns": {"minimal": False}}

    class DummyModule(BaseModule):
        watched_events = ["OPEN_TCP_PORT"]
        _name = "dummy_module"

        async def handle_event(self, event):
            if event.port == 80:
                await self.emit_event(
                    {"host": str(event.host), "port": event.port, "protocol": "http", "banner": "Apache"},
                    "PROTOCOL",
                    parent=event,
                )
            elif event.port == 443:
                await self.emit_event(
                    {"host": str(event.host), "port": event.port, "protocol": "https"}, "PROTOCOL", parent=event
                )

    async def setup_after_prep(self, module_test):
        self.dummy_module = self.DummyModule(module_test.scan)
        module_test.scan.modules["dummy_module"] = self.dummy_module
        await self.dummy_module.setup()

        # Manually update speculate module's open_port_consumers setting
        speculate_module = module_test.scan.modules.get("speculate")
        if speculate_module:
            speculate_module.open_port_consumers = True
            speculate_module._always_emit_open_ports = True

        await module_test.mock_dns(
            {
                "blacklanternsecurity.com": {"A": ["127.0.0.1", "127.0.0.2"]},
                "3.0.0.127.in-addr.arpa": {"PTR": ["www.blacklanternsecurity.com"]},
                "www.blacklanternsecurity.com": {"A": ["127.0.0.1"]},
            }
        )

    def check(self, module_test, events):
        nmap_xml_file = module_test.scan.modules["nmap_xml"].output_file
        nmap_xml = open(nmap_xml_file).read()

        # Parse the XML
        root = ET.fromstring(nmap_xml)

        # Expected IP addresses
        expected_ips = {"127.0.0.1", "127.0.0.2", "127.0.0.3"}
        found_ips = set()

        # Iterate over each host in the XML
        for host in root.findall("host"):
            # Get the IP address
            address = host.find("address").get("addr")
            found_ips.add(address)

            # Get hostnames if available
            hostnames = sorted([hostname.get("name") for hostname in host.findall(".//hostname")])

            # Get open ports and services
            ports = []
            for port in host.findall(".//port"):
                port_id = port.get("portid")
                state = port.find("state").get("state")
                if state == "open":
                    service_name = port.find("service").get("name")
                    service_product = port.find("service").get("product", "")
                    service_extrainfo = port.find("service").get("extrainfo", "")
                    ports.append((port_id, service_name, service_product, service_extrainfo))

            # Sort ports for consistency
            ports.sort()

            # Assertions
            if address == "127.0.0.1":
                assert hostnames == ["blacklanternsecurity.com", "www.blacklanternsecurity.com"]
                assert ports == sorted([("80", "http", "Apache", "Apache"), ("443", "https", "", "")])
            elif address == "127.0.0.2":
                assert hostnames == sorted(["blacklanternsecurity.com"])
                assert ports == sorted([("80", "http", "Apache", "Apache"), ("443", "https", "", "")])
            elif address == "127.0.0.3":
                assert hostnames == []  # No hostnames for this IP
                assert ports == sorted([("80", "http", "Apache", "Apache"), ("443", "https", "", "")])

        # Assert that all expected IPs were found
        assert found_ips == expected_ips


class TestNmap_XMLRedactsSecrets(TestNmap_XML):
    """output.nmap.xml records BBOT's command line with the values of sensitive config fields masked."""

    secret = "SECRET-NMAP-XML-TOKEN-1234"
    config_overrides = {"dns": {"minimal": False}, "modules": {"trajan": {"github_token": secret}}}

    async def setup_after_prep(self, module_test):
        await super().setup_after_prep(module_test)
        module_test.monkeypatch.setattr(
            sys, "argv", ["bbot", "-t", "blacklanternsecurity.com", "-c", f"modules.trajan.github_token={self.secret}"]
        )

    def check(self, module_test, events):
        super().check(module_test, events)
        nmap_xml = open(module_test.scan.modules["nmap_xml"].output_file).read()
        assert self.secret not in nmap_xml
        args = ET.fromstring(nmap_xml).get("args")
        assert args == "bbot -t blacklanternsecurity.com -c modules.trajan.github_token=[REDACTED]"


class TestNmap_XMLInvalidChars(ModuleTestBase):
    """A page title with characters that XML doesn't allow must not cost the whole report."""

    targets = [HTTPSERVER_URL]
    modules_overrides = ["nmap_xml", "http"]

    async def setup_after_prep(self, module_test):
        # http_title decodes backslash escapes: "\\b" becomes a backspace and "\\uffff" a noncharacter
        title = "Index of C:\\backup \x1b[0m \\uffff"
        module_test.set_expect_requests(respond_args={"response_data": f"<title>{title}</title>"})

    def check(self, module_test, events):
        nmap_xml = open(module_test.scan.modules["nmap_xml"].output_file).read()
        port = ET.fromstring(nmap_xml).find(f".//port[@portid='{HTTPSERVER_PORT}']")
        assert port.find("service").get("product") == r"Index of C:\x08ackup \x1b[0m \xffff"
