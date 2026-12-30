import ipaddress

from .base import ModuleTestBase


class TestPortscan(ModuleTestBase):
    targets = [
        "www.evilcorp.com",
        "evilcorp.com",
        "8.8.8.8/32",
        "8.8.8.8/24",
        "8.8.4.4",
        "asdf.evilcorp.net",
        "8.8.4.4/24",
    ]
    scan_name = "test_portscan"
    config_overrides = {"modules": {"portscan": {"ports": "443", "wait": 1}}, "dns": {"minimal": False}}

    masscan_output_1 = """{   "ip": "8.8.8.8",   "timestamp": "1680197558", "ports": [ {"port": 443, "proto": "tcp", "status": "open", "reason": "syn-ack", "ttl": 54} ] }"""
    masscan_output_2 = """{   "ip": "8.8.4.5",   "timestamp": "1680197558", "ports": [ {"port": 80, "proto": "tcp", "status": "open", "reason": "syn-ack", "ttl": 54} ] }"""
    masscan_output_3 = """{   "ip": "8.8.4.6",   "timestamp": "1680197558", "ports": [ {"port": 631, "proto": "tcp", "status": "open", "reason": "syn-ack", "ttl": 54} ] }"""

    expected_results = {
        ("DNS_NAME", "evilcorp.com"),
        ("DNS_NAME", "www.evilcorp.com"),
        ("DNS_NAME", "asdf.evilcorp.net"),
        ("DNS_NAME", "dummy.evilcorp.com"),
        ("DNS_NAME", "dummy.www.evilcorp.com"),
        ("DNS_NAME", "dummy.asdf.evilcorp.net"),
        ("IP_RANGE", "8.8.8.0/24"),
        ("IP_RANGE", "8.8.4.0/24"),
        ("IP_ADDRESS", "8.8.8.8"),
        ("IP_ADDRESS", "8.8.4.4"),
        ("IP_ADDRESS", "8.8.4.5"),
        ("IP_ADDRESS", "8.8.4.6"),
        ("OPEN_TCP_PORT", "8.8.8.8:443"),
        ("OPEN_TCP_PORT", "8.8.4.5:80"),
        ("OPEN_TCP_PORT", "8.8.4.6:631"),
        ("OPEN_TCP_PORT", "evilcorp.com:443"),
        ("OPEN_TCP_PORT", "www.evilcorp.com:443"),
        ("OPEN_TCP_PORT", "asdf.evilcorp.net:80"),
        ("OPEN_TCP_PORT", "dummy.asdf.evilcorp.net:80"),
        ("OPEN_TCP_PORT", "dummy.evilcorp.com:631"),
    }

    masscan_output_ping = """{   "ip": "8.8.8.8",   "timestamp": "1719862594", "ports": [ {"port": 0, "proto": "icmp", "status": "open", "reason": "none", "ttl": 54} ] }"""

    async def setup_after_prep(self, module_test):
        from bbot.modules.base import BaseModule

        class DummyModule(BaseModule):
            _name = "dummy_module"
            watched_events = ["*"]

            async def handle_event(self, event):
                if event.type == "DNS_NAME":
                    if "dummy" not in event.host:
                        await self.emit_event(f"dummy.{event.data}", "DNS_NAME", parent=event)

        module_test.scan.modules["dummy_module"] = DummyModule(module_test.scan)

        await module_test.mock_dns(
            {
                "www.evilcorp.com": {"A": ["8.8.8.8"]},
                "evilcorp.com": {"A": ["8.8.8.8"]},
                "asdf.evilcorp.net": {"A": ["8.8.4.5"]},
                "dummy.asdf.evilcorp.net": {"A": ["8.8.4.5"]},
                "dummy.evilcorp.com": {"A": ["8.8.4.6"]},
                "dummy.www.evilcorp.com": {"A": ["8.8.4.4"]},
            }
        )

        self.syn_scanned = []
        self.ping_scanned = []
        self.syn_runs = 0
        self.ping_runs = 0

        async def run_masscan(command, *args, **kwargs):
            if "masscan" in command[:2]:
                targets = open(command[11]).read().splitlines()
                yield "["
                if "--ping" in command:
                    self.ping_runs += 1
                    self.ping_scanned += targets
                    yield self.masscan_output_ping
                else:
                    self.syn_runs += 1
                    self.syn_scanned += targets
                    # like real masscan, report an open port whenever its IP is covered by this run's targets
                    networks = [ipaddress.ip_network(t) for t in targets]
                    for ip, output in (
                        ("8.8.8.8", self.masscan_output_1),
                        ("8.8.4.5", self.masscan_output_2),
                        ("8.8.4.6", self.masscan_output_3),
                    ):
                        if any(ipaddress.ip_address(ip) in n for n in networks):
                            yield output
                yield "]"
            else:
                async for l in module_test.scan.helpers.run_live(command, *args, **kwargs):
                    yield l

        module_test.monkeypatch.setattr(module_test.scan.helpers, "run_live", run_masscan)

    def check(self, module_test, events):
        # The /24 ranges must always be syn-scanned; individual /32s may also appear
        # if async event delivery splits targets across multiple batches (observed on Python 3.13+)
        assert {"8.8.8.0/24", "8.8.4.0/24"}.issubset(set(self.syn_scanned))
        assert set(self.ping_scanned) == set()
        assert self.syn_runs >= 1
        assert self.ping_runs == 0
        assert 1 == len(
            [e for e in events if e.type == "DNS_NAME" and e.data == "evilcorp.com" and str(e.module) == "SEED"]
        )
        assert 1 == len(
            [e for e in events if e.type == "DNS_NAME" and e.data == "www.evilcorp.com" and str(e.module) == "SEED"]
        )
        assert 1 == len(
            [e for e in events if e.type == "DNS_NAME" and e.data == "asdf.evilcorp.net" and str(e.module) == "SEED"]
        )
        assert 1 == len(
            [
                e
                for e in events
                if e.type == "DNS_NAME" and e.data == "dummy.evilcorp.com" and str(e.module) == "dummy_module"
            ]
        )
        assert 1 == len(
            [
                e
                for e in events
                if e.type == "DNS_NAME" and e.data == "dummy.www.evilcorp.com" and str(e.module) == "dummy_module"
            ]
        )
        assert 1 == len(
            [
                e
                for e in events
                if e.type == "DNS_NAME" and e.data == "dummy.asdf.evilcorp.net" and str(e.module) == "dummy_module"
            ]
        )
        # how many IP_ADDRESS events there are depends on which parent an open port is first emitted under (a range,
        # or an IP that arrived first), but the distinct results don't
        assert 1 <= len([e for e in events if e.type == "IP_ADDRESS" and e.data == "8.8.8.8"]) <= 4
        assert 1 <= len([e for e in events if e.type == "IP_ADDRESS" and e.data == "8.8.4.4"]) <= 4
        assert 1 <= len([e for e in events if e.type == "IP_ADDRESS" and e.data == "8.8.4.5"]) <= 4
        assert 1 <= len([e for e in events if e.type == "IP_ADDRESS" and e.data == "8.8.4.6"]) <= 4
        assert {(e.type, e.data) for e in events if e.type != "SCAN"} == self.expected_results
        assert 1 == len([e for e in events if e.type == "OPEN_TCP_PORT" and e.data == "8.8.8.8:443"])
        assert 1 == len([e for e in events if e.type == "OPEN_TCP_PORT" and e.data == "8.8.4.5:80"])
        assert 1 == len([e for e in events if e.type == "OPEN_TCP_PORT" and e.data == "8.8.4.6:631"])
        assert 1 == len([e for e in events if e.type == "OPEN_TCP_PORT" and e.data == "evilcorp.com:443"])
        assert 1 == len([e for e in events if e.type == "OPEN_TCP_PORT" and e.data == "www.evilcorp.com:443"])
        assert 1 == len([e for e in events if e.type == "OPEN_TCP_PORT" and e.data == "asdf.evilcorp.net:80"])
        assert 1 == len([e for e in events if e.type == "OPEN_TCP_PORT" and e.data == "dummy.asdf.evilcorp.net:80"])
        assert 1 == len([e for e in events if e.type == "OPEN_TCP_PORT" and e.data == "dummy.evilcorp.com:631"])
        assert not any(e for e in events if e.type == "OPEN_TCP_PORT" and e.host == "dummy.www.evilcorp.com")


class TestPortscanPingFirst(TestPortscan):
    modules_overrides = {"portscan"}
    config_overrides = {"modules": {"portscan": {"ports": "443", "wait": 1, "ping_first": True}}}

    def check(self, module_test, events):
        assert set(self.syn_scanned) == {"8.8.8.8/32"}
        # The /24 ranges must always be ping-scanned; individual /32s may also appear
        # if async event delivery splits targets across multiple batches (observed on Python 3.14+)
        assert {"8.8.8.0/24", "8.8.4.0/24"}.issubset(set(self.ping_scanned))
        assert self.syn_runs == 1
        assert self.ping_runs >= 1
        open_port_events = [e for e in events if e.type == "OPEN_TCP_PORT"]
        assert len(open_port_events) == 3
        assert {e.data for e in open_port_events} == {"8.8.8.8:443", "evilcorp.com:443", "www.evilcorp.com:443"}


class TestPortscanPingOnly(TestPortscan):
    modules_overrides = {"portscan"}
    config_overrides = {"modules": {"portscan": {"ports": "443", "wait": 1, "ping_only": True}}}

    targets = ["8.8.8.8/24", "8.8.4.4/24"]

    def check(self, module_test, events):
        assert set(self.syn_scanned) == set()
        assert set(self.ping_scanned) == {"8.8.8.0/24", "8.8.4.0/24"}
        assert self.syn_runs == 0
        assert self.ping_runs >= 1
        open_port_events = [e for e in events if e.type == "OPEN_TCP_PORT"]
        assert len(open_port_events) == 0
        ip_events = [e for e in events if e.type == "IP_ADDRESS"]
        assert len(ip_events) == 1
        assert {e.data for e in ip_events} == {"8.8.8.8"}


class TestPortscanSkipTags(ModuleTestBase):
    targets = ["cloudflare-host.com", "regular-host.com"]
    modules_overrides = ["portscan", "speculate", "cloudcheck"]
    config_overrides = {
        "modules": {"portscan": {"ports": "443", "wait": 1, "skip_tags": "cdn,waf"}},
        "dns": {"minimal": False},
    }

    masscan_output = """{   "ip": "8.8.8.8",   "timestamp": "1680197558", "ports": [ {"port": 443, "proto": "tcp", "status": "open", "reason": "syn-ack", "ttl": 54} ] }"""

    async def setup_after_prep(self, module_test):
        from bbot.modules.base import BaseModule

        class DummyOpenPortConsumer(BaseModule):
            _name = "dummy_open_port_consumer"
            watched_events = ["OPEN_TCP_PORT"]
            scope_distance_modifier = 10
            accept_dupes = True

            async def setup(self):
                self.events = []
                return True

            async def handle_event(self, event):
                self.events.append(event)

        consumer = DummyOpenPortConsumer(module_test.scan)
        await consumer.setup()
        module_test.scan.modules["dummy_open_port_consumer"] = consumer

        # speculate's open_port_consumers is decided during its own setup, before
        # we attach the dummy here. Flip it now so the per-event fallback path
        # actually runs.
        module_test.scan.modules["speculate"].open_port_consumers = True

        # Cloudflare-resolving hostname will get tagged 'waf' (and 'cloudflare') by cloudcheck;
        # the other points at a Google IP which is tagged 'cloud' only -> not in skip_tags.
        await module_test.mock_dns(
            {
                "cloudflare-host.com": {"A": ["1.1.1.1"]},
                "regular-host.com": {"A": ["8.8.8.8"]},
            }
        )

        self.syn_scanned = []
        self.syn_runs = 0

        async def run_masscan(command, *args, **kwargs):
            if "masscan" in command[:2]:
                targets = open(command[11]).read().splitlines()
                yield "["
                self.syn_runs += 1
                self.syn_scanned += targets
                yield self.masscan_output
                yield "]"
            else:
                async for line in module_test.scan.helpers.run_live(command, *args, **kwargs):
                    yield line

        module_test.monkeypatch.setattr(module_test.scan.helpers, "run_live", run_masscan)

    def check(self, module_test, events):
        # cloudflare IP was NOT submitted to masscan
        assert not any("1.1.1.1" in t for t in self.syn_scanned), (
            f"cloudflare IP leaked into masscan targets: {self.syn_scanned}"
        )
        # google IP (non-skip-tagged) WAS submitted to masscan
        assert any("8.8.8.8" in t for t in self.syn_scanned), (
            f"non-cdn IP missing from masscan targets: {self.syn_scanned}"
        )
        assert self.syn_runs >= 1

        # speculate emits its OPEN_TCP_PORT fillers as internal events, which don't
        # reach output modules. Inspect them directly via the dummy consumer.
        consumer_seen = {(str(e.host), e.port) for e in module_test.scan.modules["dummy_open_port_consumer"].events}
        assert ("cloudflare-host.com", 80) in consumer_seen
        assert ("cloudflare-host.com", 443) in consumer_seen
        # the non-skipped host: portscan emitted 443 (real, non-internal), no speculated 80
        assert ("regular-host.com", 443) in consumer_seen
        assert ("regular-host.com", 80) not in consumer_seen


class TestPortscanRangeLast(TestPortscan):
    """The results are the same when a range is scanned after a hostname inside it."""

    module_name = "portscan"

    async def setup_after_prep(self, module_test):
        await super().setup_after_prep(module_test)
        portscan = module_test.scan.modules["portscan"]
        handle_batch = portscan.handle_batch
        held_ranges = []
        asdf_scanned = False

        # hold back 8.8.4.0/24 until asdf.evilcorp.net (8.8.4.5) has been scanned on its own
        async def handle_batch_range_last(*events):
            nonlocal asdf_scanned
            held_ranges.extend(e for e in events if e.type == "IP_RANGE" and e.data == "8.8.4.0/24")
            events = [e for e in events if e not in held_ranges]
            if events:
                await handle_batch(*events)
            if any(e.type == "DNS_NAME" and e.data == "asdf.evilcorp.net" for e in events):
                asdf_scanned = True
            if asdf_scanned and held_ranges:
                ranges = list(held_ranges)
                held_ranges.clear()
                await handle_batch(*ranges)

        portscan.handle_batch = handle_batch_range_last

    def check(self, module_test, events):
        assert "8.8.4.5/32" in self.syn_scanned
        super().check(module_test, events)


def test_portscan_needs_root(monkeypatch):
    """masscan always runs with sudo on Linux. On macOS, it only needs root when it can't open the BPF devices."""
    from types import SimpleNamespace
    from bbot.modules import portscan as portscan_module

    module = SimpleNamespace(helpers=SimpleNamespace(), macos_bpf_device=portscan_module.portscan.macos_bpf_device)
    needs_root = portscan_module.portscan.needs_root
    accessible = set()
    monkeypatch.setattr(portscan_module.os, "access", lambda path, mode: path in accessible)

    module.helpers.os_platform = lambda: "linux"
    assert needs_root(module) is True
    accessible.add("/dev/bpf0")
    assert needs_root(module) is True

    module.helpers.os_platform = lambda: "darwin"
    assert needs_root(module) is False
    accessible.clear()
    assert needs_root(module) is True
