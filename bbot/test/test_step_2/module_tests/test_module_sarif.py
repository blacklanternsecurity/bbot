import json
from pathlib import Path

import pytest

from bbot import __version__
from bbot.modules.base import BaseModule
from bbot.scanner import Scanner
from bbot.test.worker import BBOT_TEST_DIR
from .base import ModuleTestBase


def _assert_valid_sarif_envelope(sarif: dict, *, expected_success: bool = True):
    assert sarif["$schema"] == "https://json.schemastore.org/sarif-2.1.0.json"
    assert sarif["version"] == "2.1.0"
    assert isinstance(sarif["runs"], list) and len(sarif["runs"]) == 1

    run = sarif["runs"][0]
    driver = run["tool"]["driver"]
    assert driver["name"] == "BBOT"
    assert driver["version"] == str(__version__)
    assert driver["informationUri"] == "https://github.com/blacklanternsecurity/bbot"
    assert isinstance(driver["rules"], list)

    rule_ids = [r["id"] for r in driver["rules"]]
    assert rule_ids == sorted(rule_ids), "rules should be sorted deterministically by id"
    assert len(rule_ids) == len(set(rule_ids)), "rule ids must be unique"

    assert isinstance(run["invocations"], list) and len(run["invocations"]) == 1
    invocation = run["invocations"][0]
    assert invocation["executionSuccessful"] is expected_success
    assert invocation["endTimeUtc"].endswith("Z")
    if "startTimeUtc" in invocation:
        assert invocation["startTimeUtc"].endswith("Z")

    assert isinstance(run["results"], list)
    for result in run["results"]:
        assert result["level"] in ("error", "warning", "note", "none")
        assert isinstance(result["message"]["text"], str) and result["message"]["text"]
        rule_idx = result["ruleIndex"]
        assert 0 <= rule_idx < len(driver["rules"])
        assert driver["rules"][rule_idx]["id"] == result["ruleId"]
        assert "bbotEventId" in result["partialFingerprints"]
        assert result["partialFingerprints"]["bbotEventId"].startswith("FINDING:")
        props = result["properties"]
        for required_key in ("severity", "confidence", "tags", "discovery_context", "scope_description", "module"):
            assert required_key in props


class TestSARIF(ModuleTestBase):
    modules_overrides = ["sarif"]
    targets = ["blacklanternsecurity.com"]

    class DummyFindingModule(BaseModule):
        watched_events = ["DNS_NAME"]
        _name = "dummy_finder"
        meta = {
            "description": "Dummy finding emitter for SARIF tests",
            "created_date": "2027-01-01",
            "author": "@M47E1",
        }

        async def handle_event(self, event):
            if str(event.data) != "blacklanternsecurity.com":
                return

            findings = [
                # CRITICAL with URL + CVEs + custom tags
                {
                    "data": {
                        "host": "blacklanternsecurity.com",
                        "url": "https://blacklanternsecurity.com/admin",
                        "name": "Exposed Admin Panel",
                        "description": "Unauthenticated admin panel accessible over HTTPS",
                        "severity": "CRITICAL",
                        "confidence": "CONFIRMED",
                        "cves": ["CVE-2026-0001"],
                    },
                    "tags": ["exposed-panel"],
                },
                # Duplicate of the CRITICAL finding (same data -> same event.id)
                {
                    "data": {
                        "host": "blacklanternsecurity.com",
                        "url": "https://blacklanternsecurity.com/admin",
                        "name": "Exposed Admin Panel",
                        "description": "Unauthenticated admin panel accessible over HTTPS",
                        "severity": "CRITICAL",
                        "confidence": "CONFIRMED",
                        "cves": ["CVE-2026-0001"],
                    },
                    "tags": ["exposed-panel"],
                },
                # HIGH with full_url preferred over url
                {
                    "data": {
                        "host": "blacklanternsecurity.com",
                        "url": "https://blacklanternsecurity.com/search",
                        "full_url": "https://blacklanternsecurity.com/search?q=1",
                        "name": "Reflected XSS (1)",
                        "description": 'XSS via "q" parameter\nLine 2',
                        "severity": "HIGH",
                        "confidence": "HIGH",
                    },
                    "tags": ["xss"],
                },
                # MEDIUM with host + port only (logicalLocations) AND slug collision with "Reflected XSS (1)"
                {
                    "data": {
                        "host": "blacklanternsecurity.com",
                        "port": 8443,
                        "name": "Reflected XSS: 1",
                        "description": "Weak TLS cipher suite on port 8443",
                        "severity": "MEDIUM",
                        "confidence": "MEDIUM",
                    },
                    "tags": [],
                },
                # LOW sharing the same rule name as another finding emitted at HIGH below
                {
                    "data": {
                        "host": "127.0.0.88",
                        "name": "Shared Rule Finding",
                        "description": "Low severity instance",
                        "severity": "LOW",
                        "confidence": "LOW",
                    },
                    "tags": [],
                },
                # HIGH sharing the same rule name -> rule defaultConfiguration upgrades to error
                {
                    "data": {
                        "host": "127.0.0.88",
                        "port": 443,
                        "name": "Shared Rule Finding",
                        "description": "High severity instance",
                        "severity": "HIGH",
                        "confidence": "CONFIRMED",
                    },
                    "tags": [],
                },
                # INFO with non-ASCII name and local path (no URL)
                {
                    "data": {
                        "path": "/var/tmp/leaked_secret.txt",
                        "name": "高危信息泄露",
                        "description": "Non-ASCII finding name with unicode — résumé",
                        "severity": "INFO",
                        "confidence": "UNKNOWN",
                    },
                    "tags": [],
                },
            ]

            for item in findings:
                await self.emit_event(
                    item["data"],
                    "FINDING",
                    parent=event,
                    tags=item["tags"] or None,
                )

    async def setup_after_prep(self, module_test):
        dummy = self.DummyFindingModule(module_test.scan)
        module_test.scan.modules[dummy._name] = dummy
        await dummy.setup()

    def check(self, module_test, events):
        sarif_file = module_test.scan.home / "output.sarif"
        assert sarif_file.is_file(), "output.sarif was not written"

        sarif = json.loads(sarif_file.read_text(encoding="utf-8"))
        _assert_valid_sarif_envelope(sarif)

        run = sarif["runs"][0]
        results = run["results"]
        rules_by_id = {r["id"]: r for r in run["tool"]["driver"]["rules"]}

        # 7 emitted, 1 exact duplicate -> 6 unique findings
        assert len(results) == 6
        fingerprints = [r["partialFingerprints"]["bbotEventId"] for r in results]
        assert len(fingerprints) == len(set(fingerprints)), "duplicate finding was not deduplicated"

        by_desc = {r["message"]["text"]: r for r in results}

        # Severity -> SARIF level mapping across all 5 BBOT severities
        assert by_desc["Unauthenticated admin panel accessible over HTTPS"]["level"] == "error"
        assert by_desc['XSS via "q" parameter\nLine 2']["level"] == "error"
        assert by_desc["Weak TLS cipher suite on port 8443"]["level"] == "warning"
        assert by_desc["Low severity instance"]["level"] == "note"
        assert by_desc["High severity instance"]["level"] == "error"
        assert by_desc["Non-ASCII finding name with unicode — résumé"]["level"] == "note"

        # Properties preservation on CRITICAL finding
        crit = by_desc["Unauthenticated admin panel accessible over HTTPS"]
        assert crit["properties"]["severity"] == "CRITICAL"
        assert crit["properties"]["confidence"] == "CONFIRMED"
        assert crit["properties"]["module"] == "dummy_finder"
        assert crit["properties"]["scope_description"] == "in-scope"
        assert "exposed-panel" in crit["properties"]["tags"]
        assert "severity-critical" in crit["properties"]["tags"]
        assert "confidence-confirmed" in crit["properties"]["tags"]
        assert crit["properties"]["cves"] == ["CVE-2026-0001"]
        assert crit["properties"]["discovery_context"]
        assert crit["locations"] == [
            {"physicalLocation": {"artifactLocation": {"uri": "https://blacklanternsecurity.com/admin"}}}
        ]

        # full_url preferred over url when present
        xss = by_desc['XSS via "q" parameter\nLine 2']
        assert xss["locations"] == [
            {"physicalLocation": {"artifactLocation": {"uri": "https://blacklanternsecurity.com/search?q=1"}}}
        ]

        # Host+port only -> logicalLocations
        tls = by_desc["Weak TLS cipher suite on port 8443"]
        assert tls["locations"] == [
            {
                "logicalLocations": [
                    {
                        "name": "blacklanternsecurity.com:8443",
                        "fullyQualifiedName": "blacklanternsecurity.com:8443",
                        "kind": "host",
                    }
                ]
            }
        ]
        # Slug collision ("Reflected XSS (1)" vs "Reflected XSS: 1") yields two distinct rule IDs
        assert xss["ruleId"] != tls["ruleId"]

        # Shared rule keeps highest severity as rule defaultConfiguration while results keep individual levels
        shared_low = by_desc["Low severity instance"]
        shared_high = by_desc["High severity instance"]
        assert shared_low["ruleId"] == shared_high["ruleId"]
        assert shared_low["ruleIndex"] == shared_high["ruleIndex"]
        shared_rule = rules_by_id[shared_low["ruleId"]]
        assert shared_rule["defaultConfiguration"]["level"] == "error"
        assert shared_rule["properties"]["severity"] == "HIGH"
        assert shared_rule["fullDescription"]["text"] == "Dummy finding emitter for SARIF tests"

        # Non-ASCII rule name gets deterministic hashed slug and path maps to physicalLocation
        unicode_res = by_desc["Non-ASCII finding name with unicode — résumé"]
        assert unicode_res["ruleId"].startswith("bbot/dummy-finder/")
        assert unicode_res["locations"] == [
            {"physicalLocation": {"artifactLocation": {"uri": "/var/tmp/leaked_secret.txt"}}}
        ]


class TestSARIFEmpty(ModuleTestBase):
    modules_overrides = ["sarif"]
    targets = ["blacklanternsecurity.com"]

    def check(self, module_test, events):
        sarif_file = module_test.scan.home / "output.sarif"
        assert sarif_file.is_file(), "output.sarif should still be created when there are no findings"
        sarif = json.loads(sarif_file.read_text(encoding="utf-8"))
        _assert_valid_sarif_envelope(sarif)
        assert sarif["runs"][0]["tool"]["driver"]["rules"] == []
        assert sarif["runs"][0]["results"] == []


class TestSARIFThresholdsAndOutputFile(ModuleTestBase):
    modules_overrides = ["sarif"]
    targets = ["blacklanternsecurity.com"]
    custom_output = BBOT_TEST_DIR / "sarif_custom" / "nested" / "custom-findings.sarif"
    config_overrides = {
        "modules": {
            "sarif": {
                "output_file": str(custom_output),
                "min_severity": "medium",
                "min_confidence": "high",
            }
        }
    }

    class ThresholdEmitter(BaseModule):
        watched_events = ["DNS_NAME"]
        _name = "threshold_emitter"

        async def handle_event(self, event):
            if str(event.data) != "blacklanternsecurity.com":
                return
            cases = [
                # Excluded: severity too low
                ("Low High", "LOW", "HIGH"),
                # Excluded: confidence too low
                ("High Medium", "HIGH", "MEDIUM"),
                # Included: exact boundary (MEDIUM + HIGH)
                ("Medium High", "MEDIUM", "HIGH"),
                # Included: above boundary (CRITICAL + CONFIRMED)
                ("Critical Confirmed", "CRITICAL", "CONFIRMED"),
            ]
            for name, sev, conf in cases:
                await self.emit_event(
                    {
                        "host": "blacklanternsecurity.com",
                        "name": name,
                        "description": f"Finding {name}",
                        "severity": sev,
                        "confidence": conf,
                    },
                    "FINDING",
                    parent=event,
                )

    async def setup_after_prep(self, module_test):
        emitter = self.ThresholdEmitter(module_test.scan)
        module_test.scan.modules[emitter._name] = emitter
        await emitter.setup()

    def check(self, module_test, events):
        assert self.custom_output.is_file(), "custom output_file was not created"
        assert not (module_test.scan.home / "output.sarif").exists(), "default output.sarif should not be created"

        sarif = json.loads(self.custom_output.read_text(encoding="utf-8"))
        _assert_valid_sarif_envelope(sarif)
        results = sarif["runs"][0]["results"]
        names = {r["properties"]["name"] for r in results}
        assert names == {"Medium High", "Critical Confirmed"}


@pytest.mark.asyncio
async def test_sarif_invalid_thresholds_and_backup(tmp_path):
    from bbot.errors import ValidationError

    # Preset validation rejects invalid min_severity / min_confidence up front
    with pytest.raises(ValidationError, match="min_severity"):
        Scanner(
            "blacklanternsecurity.com",
            output_modules=["sarif"],
            exclude_output_modules=["csv", "json", "txt"],
            config={"home": str(tmp_path / "home1"), "modules": {"sarif": {"min_severity": "INVALID"}}},
            force_start=True,
        )

    with pytest.raises(ValidationError, match="min_confidence"):
        Scanner(
            "blacklanternsecurity.com",
            output_modules=["sarif"],
            exclude_output_modules=["csv", "json", "txt"],
            config={"home": str(tmp_path / "home2"), "modules": {"sarif": {"min_confidence": "BOGUS"}}},
            force_start=True,
        )

    # Defensive setup() guard also rejects unvalidated programmatic config overrides
    target_file = Path(tmp_path) / "existing.sarif"
    target_file.write_text('{"old": true}\n', encoding="utf-8")
    scan = Scanner(
        "blacklanternsecurity.com",
        output_modules=["sarif"],
        exclude_output_modules=["csv", "json", "txt"],
        config={"home": str(tmp_path / "home3"), "modules": {"sarif": {"output_file": str(target_file)}}},
        force_start=True,
    )
    await scan.load_modules()
    sarif_mod = scan.modules["sarif"]

    sarif_mod.config["min_severity"] = "INVALID"
    status, reason = await sarif_mod.setup()
    assert status is False
    assert "Invalid min_severity" in reason

    sarif_mod.config["min_severity"] = "INFO"
    sarif_mod.config["min_confidence"] = "BOGUS"
    status, reason = await sarif_mod.setup()
    assert status is False
    assert "Invalid min_confidence" in reason

    # Existing output_file is backed up before overwriting, and direct handle_event deduplicates by event.id
    sarif_mod.config["min_confidence"] = "UNKNOWN"
    assert await sarif_mod.setup() is True
    finding = scan.make_event(
        {
            "path": r"C:\secrets\leaked.env",
            "name": "Leaked Env",
            "description": "Leaked environment file",
            "severity": "HIGH",
            "confidence": "HIGH",
        },
        "FINDING",
        parent=scan.root_event,
    )
    await sarif_mod.handle_event(finding)
    await sarif_mod.handle_event(finding)
    await sarif_mod.report()
    sarif = json.loads(target_file.read_text(encoding="utf-8"))
    _assert_valid_sarif_envelope(sarif, expected_success=False)
    assert len(sarif["runs"][0]["results"]) == 1
    assert sarif["runs"][0]["results"][0]["locations"] == [
        {"physicalLocation": {"artifactLocation": {"uri": "file:///C:/secrets/leaked.env"}}}
    ]
    backups = list(tmp_path.glob("existing.*.sarif"))
    assert len(backups) == 1
    assert json.loads(backups[0].read_text(encoding="utf-8")) == {"old": True}

    # Verify URI percent-encoding for spaces/#/non-ASCII paths and order-independent rule IDs
    from bbot.modules.output.sarif import _to_sarif_uri

    assert _to_sarif_uri(r"C:\my secrets\file #1?.env", is_path=True) == "file:///C:/my%20secrets/file%20%231%3F.env"
    assert _to_sarif_uri("/var/tmp/my file #1?v=2.txt", is_path=True) == "/var/tmp/my%20file%20%231%3Fv=2.txt"
    assert _to_sarif_uri("https://example.com/a b", is_path=False) == "https://example.com/a%20b"

    # Emitting colliding names in opposite orders must yield identical ruleId mappings
    assert await sarif_mod.setup() is True
    id_a_first = sarif_mod._get_or_create_rule_id("dummy_finder", "Reflected XSS (1)", "HIGH")
    id_b_second = sarif_mod._get_or_create_rule_id("dummy_finder", "Reflected XSS: 1", "HIGH")
    assert id_a_first != id_b_second

    assert await sarif_mod.setup() is True
    id_b_first = sarif_mod._get_or_create_rule_id("dummy_finder", "Reflected XSS: 1", "HIGH")
    id_a_second = sarif_mod._get_or_create_rule_id("dummy_finder", "Reflected XSS (1)", "HIGH")
    assert id_a_first == id_a_second
    assert id_b_first == id_b_second
    await scan._cleanup()
