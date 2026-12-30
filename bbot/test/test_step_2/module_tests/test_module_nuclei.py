from ...bbot_fixtures import *
from .base import ModuleTestBase
from bbot.test.worker import HTTPSERVER_URL, BBOT_TEST_DIR, BBOT_TEST_TOOLS_DIR

import copy
import json
import stat
import yaml
import fcntl
from types import SimpleNamespace
from unittest.mock import patch


class TestNucleiManual(ModuleTestBase):
    targets = [HTTPSERVER_URL]
    modules_overrides = ["http", "excavate", "nuclei"]
    config_overrides = {
        "web": {
            "spider_distance": 1,
            "spider_depth": 1,
        },
        "interactsh_disable": True,
        "modules": {
            "nuclei": {
                "mode": "manual",
                "concurrency": 2,
                "templates": f"{BBOT_TEST_TOOLS_DIR}/nuclei-state/templates/http/miscellaneous/",
                "directory_only": False,
            }
        },
    }

    test_html = f"""
    html>
 <head>
  <title>Index of /test</title>
 </head>
 <body>
<h1>Index of /test</h1>
  <table>
   <tr><th><a href="?C=N;O=D">Name</a></th><th><a href="?C=M;O=A">Last modified</a></th><th><a href="?C=S;O=A">Size</a></th></tr>
   <tr><th colspan="3"><hr></th></tr>
<tr><td><a href="/">Parent Directory</a></td><td>&nbsp;</td><td align="right">  - </td></tr>
</table>
<address>Apache/2.4.38 (Debian) Server at {HTTPSERVER_URL}/testmultipleruns.html</address>
</body></html>
"""

    async def setup_after_prep(self, module_test):
        expect_args = {"method": "GET", "uri": "/"}
        respond_args = {"response_data": self.test_html}
        module_test.set_expect_requests(expect_args=expect_args, respond_args=respond_args)
        expect_args = {"method": "GET", "uri": "/testmultipleruns.html"}
        respond_args = {"response_data": "<html>Copyright 1984</html>"}
        module_test.set_expect_requests(expect_args=expect_args, respond_args=respond_args)

    def check(self, module_test, events):
        first_run_detect = False
        second_run_detect = False
        for e in events:
            if e.type == "FINDING":
                if "Directory listing enabled" in e.data["description"]:
                    first_run_detect = True
                    # Nuclei emits HIGH confidence for most findings
                    assert e.data["confidence"] == "HIGH"
                elif "Copyright" in e.data["description"]:
                    second_run_detect = True
                    assert e.data["confidence"] == "HIGH"
        assert first_run_detect
        assert second_run_detect


class TestNucleiSevere(TestNucleiManual):
    modules_overrides = ["http", "nuclei"]
    config_overrides = {
        "modules": {
            "nuclei": {
                "mode": "severe",
                "concurrency": 1,
                "templates": f"{BBOT_TEST_TOOLS_DIR}/nuclei-state/templates/http/vulnerabilities/generic/generic-env.yaml",
            }
        },
        "interactsh_disable": True,
    }

    async def setup_after_prep(self, module_test):
        expect_args = {"method": "GET", "uri": "/.env"}
        respond_args = {"response_data": "AAAKEYBBB="}
        module_test.set_expect_requests(expect_args=expect_args, respond_args=respond_args)

        expect_args = {"method": "GET", "uri": "/"}
        respond_args = {"response_data": "<html>alive</html>"}
        module_test.set_expect_requests(expect_args=expect_args, respond_args=respond_args)

    def check(self, module_test, events):
        assert any(e.type == "FINDING" and "Generic Env File Disclosure" in e.data["description"] for e in events)


class TestNucleiTechnology(TestNucleiManual):
    # etypes tcp: the fixture is a single HTTP port, so tcp-protocol templates
    # (cassandra 9042, kafka 9092, ajp 8009) can only ever dial a closed port and
    # wait out nuclei's fixed 5s read timeout. They match nothing here.
    config_overrides = {
        "web": {"http_timeout": 7},
        "interactsh_disable": True,
        "modules": {"nuclei": {"mode": "technology", "concurrency": 2, "tags": "apache", "etypes": "tcp"}},
    }

    async def setup_before_prep(self, module_test):
        expect_args = {"method": "GET", "uri": "/"}
        respond_args = {
            "response_data": "<html><Directory></Directory></html>",
            "headers": {"Server": "Apache/2.4.52 (Ubuntu)"},
        }
        module_test.set_expect_requests(expect_args=expect_args, respond_args=respond_args)

    async def setup_after_prep(self, module_test):
        self.commands = []
        module = module_test.scan.modules["nuclei"]
        original = module.run_process_live

        def capture(*args, **kwargs):
            command = args[0] if args and isinstance(args[0], (list, tuple)) else args
            self.commands.append([str(c) for c in command])
            return original(*args, **kwargs)

        module.run_process_live = capture

    def check(self, module_test, events):
        assert any(e.type == "TECHNOLOGY" and "apache" in e.data["technology"].lower() for e in events)
        assert "Using Interactsh Server" not in open(module_test.scan.home / "debug.log").read()

        assert self.commands, "nuclei was never executed"
        for command in self.commands:
            assert "-exclude-type" in command, f"-exclude-type missing from {command}"
            assert command[command.index("-exclude-type") + 1] == "tcp"
            # nuclei silently defaults to its own 10s, so an unpassed -timeout
            # means web.http_timeout is ignored by this module alone
            assert "-timeout" in command, f"-timeout missing from {command}"
            assert command[command.index("-timeout") + 1] == "7"


class TestNucleiBudget(TestNucleiManual):
    config_overrides = {
        "interactsh_disable": True,
        "modules": {
            "nuclei": {
                "mode": "budget",
                "concurrency": 1,
                "tags": "spiderfoot",
                "templates": f"{BBOT_TEST_TOOLS_DIR}/nuclei-state/templates/exposed-panels/spiderfoot.yaml",
            }
        },
    }

    async def setup_before_prep(self, module_test):
        expect_args = {"method": "GET", "uri": "/"}
        respond_args = {"response_data": "<html><title>SpiderFoot</title><p>support@spiderfoot.net</p></html>"}
        module_test.set_expect_requests(expect_args=expect_args, respond_args=respond_args)

    def check(self, module_test, events):
        assert any(e.type == "TECHNOLOGY" and "spider" in e.data["technology"] for e in events)


class TestNucleiRetries(TestNucleiManual):
    config_overrides = {
        "interactsh_disable": True,
        "modules": {"nuclei": {"tags": "musictraveler"}},
    }

    async def setup_before_prep(self, module_test):
        expect_args = {"method": "GET", "uri": "/"}
        respond_args = {
            "response_data": "content",
        }
        module_test.set_expect_requests(expect_args=expect_args, respond_args=respond_args)

    def check(self, module_test, events):
        assert "-retries 0" in open(module_test.scan.home / "debug.log").read()


class TestNucleiRetriesCustom(TestNucleiRetries):
    config_overrides = {
        "interactsh_disable": True,
        "modules": {"nuclei": {"tags": "musictraveler", "retries": 1}},
    }

    def check(self, module_test, events):
        assert "-retries 1" in open(module_test.scan.home / "debug.log").read()


class TestNucleiEnvIsolation(TestNucleiManual):
    """Set hostile env vars before the scan and verify _nuclei_env() filters them out.

    The base TestNucleiManual assertions double as a regression check: nuclei must
    still find and run templates even when the user's env has DISABLE_*_DOWNLOAD,
    XDG_CONFIG_HOME, etc. set.
    """

    leaky_env = {
        "PDCP_API_KEY": "user-pdcp-key-must-not-leak",
        "PDCP_TEAM_ID": "user-team",
        "XDG_CONFIG_HOME": f"{BBOT_TEST_DIR}/xdg-leak-config",
        "XDG_CACHE_HOME": f"{BBOT_TEST_DIR}/xdg-leak-cache",
        "GITHUB_TOKEN": "ghp_usertoken",
        "GITHUB_TEMPLATE_REPO": "attacker/private-templates",
        "GITLAB_TOKEN": "glpat-usertoken",
        "AWS_ACCESS_KEY": "AKIA-user",
        "AWS_SECRET_KEY": "user-aws-secret",
        "AZURE_CLIENT_SECRET": "azure-secret",
        "NUCLEI_SIGNATURE_PUBLIC_KEY": "user-pubkey",
        "DISABLE_NUCLEI_TEMPLATES_PUBLIC_DOWNLOAD": "true",
    }

    async def setup_before_prep(self, module_test):
        await super().setup_before_prep(module_test)
        for k, v in self.leaky_env.items():
            # set in check() instead: here it would reach the template install below, which GitHub
            # rejects, and the unauthenticated retry is the rate-limited call CI's real token avoids
            if k != "GITHUB_TOKEN":
                module_test.monkeypatch.setenv(k, v)

    # XDG_{CONFIG,CACHE}_HOME are set by _nuclei_env() itself to our paths,
    # so they appear in env but must override (not echo back) the user's values.
    _xdg_overridden = {"XDG_CONFIG_HOME", "XDG_CACHE_HOME"}

    def check(self, module_test, events):
        super().check(module_test, events)
        module_test.monkeypatch.setenv("GITHUB_TOKEN", self.leaky_env["GITHUB_TOKEN"])
        nuclei = module_test.scan.modules["nuclei"]
        env = nuclei._nuclei_env()
        for k, v in self.leaky_env.items():
            if k in self._xdg_overridden:
                assert env.get(k) != v, f"{k} leaked user value into nuclei env"
            else:
                assert k not in env, f"{k} leaked into nuclei subprocess env"
        assert env["XDG_CONFIG_HOME"] == str(nuclei.nuclei_config_dir)
        assert env["XDG_CACHE_HOME"] == str(nuclei.nuclei_cache_dir)
        # The user's HOME is intentionally NOT forwarded — nuclei must rely on the XDG
        # vars we set, not on the user's home dir. On macOS, where Go ignores XDG, its
        # HOME is nuclei's own state dir.
        expected_home = str(nuclei.nuclei_state_dir) if nuclei.helpers.os_platform() == "darwin" else None
        assert env.get("HOME") == expected_home
        # The template update is the one call that gets GITHUB_TOKEN, and only that.
        update_env = nuclei._nuclei_update_env()
        assert update_env["GITHUB_TOKEN"] == self.leaky_env["GITHUB_TOKEN"]
        for k, v in self.leaky_env.items():
            if k == "GITHUB_TOKEN":
                continue
            if k in self._xdg_overridden:
                assert update_env.get(k) != v, f"{k} leaked user value into the template update env"
            else:
                assert k not in update_env, f"{k} leaked into the template update env"
        assert update_env.get("HOME") == env.get("HOME")


def test_nuclei_classify_update_stderr():
    """Regression: nuclei's success line has changed wording across releases
    ("downloaded" → "installed" → "updated"). All three must classify as
    success so a fresh install isn't mis-logged as a failure.
    """
    from bbot.modules.nuclei import nuclei

    c = nuclei._classify_update_stderr
    # First-time install (what nuclei v3.8 prints on a clean state dir).
    assert (
        c(
            "[INF] nuclei-templates are not installed, installing...\n[INF] Successfully installed nuclei-templates at /tmp/x"
        )
        == "updated"
    )
    # Version bump (newer phrasing).
    assert c("[INF] Successfully updated nuclei-templates (v10.4.3) to /tmp/x. GoodLuck!") == "updated"
    # Legacy phrasing — kept for older nuclei builds.
    assert c("[INF] Successfully downloaded nuclei-templates") == "updated"
    # Already up-to-date.
    assert c("[INF] No new updates found for nuclei templates") == "up-to-date"
    # Benign first-run noise must NOT trick us into reporting success.
    assert c("[ERR] Could not copy nuclei ignore file ...: source file doesn't exist") == "failure"
    # Empty / None stderr → failure (process produced nothing).
    assert c("") == "failure"
    assert c(None) == "failure"


@pytest.mark.asyncio
async def test_nuclei_repair_wipe_holds_the_lock(tmp_path):
    """Regression: the corruption repair wipes the whole nuclei state dir. If it
    runs outside the template lock, a worker that wipes while another is
    mid-extract destroys the other's output, so both fail and every nuclei test
    on every xdist worker hard-fails with "Failed to install nuclei templates
    after retry". Pin that the wipe only happens while the lock is held.
    """
    from bbot.modules.nuclei import nuclei

    tools_dir = tmp_path / "tools"
    tools_dir.mkdir()
    state_dir = tools_dir / "nuclei-state"
    templates_dir = state_dir / "templates"

    mod = nuclei.__new__(nuclei)
    mod.nuclei_state_dir = state_dir
    mod.nuclei_config_dir = state_dir / "config"
    mod.nuclei_cache_dir = state_dir / "cache"
    mod.nuclei_templates_dir = templates_dir
    mod.nuclei_config_dir.mkdir(parents=True, exist_ok=True)
    mod.nuclei_cache_dir.mkdir(parents=True, exist_ok=True)

    helpers = SimpleNamespace(
        tools_dir=tools_dir,
        run_in_executor_io=lambda fn, *a: asyncio.get_running_loop().run_in_executor(None, fn, *a),
    )
    for name in ("info", "warning", "success", "debug"):
        setattr(mod, name, lambda *a, **kw: None)

    held_during_wipe = []
    original_rmtree = shutil.rmtree

    def probe_rmtree(path, *args, **kwargs):
        # a second process must not be able to take the lock while we wipe
        probe = open(tools_dir / "nuclei-templates.lock", "w")
        try:
            try:
                fcntl.flock(probe, fcntl.LOCK_EX | fcntl.LOCK_NB)
                held_during_wipe.append(False)
                fcntl.flock(probe, fcntl.LOCK_UN)
            except OSError:
                held_during_wipe.append(True)
        finally:
            probe.close()
        return original_rmtree(path, *args, **kwargs)

    # first update produces nothing (simulates the killed/incomplete extract),
    # second one populates the tree so the repair path is exercised end to end
    calls = []

    async def fake_update():
        calls.append(1)
        if len(calls) > 1:
            (templates_dir / "http").mkdir(parents=True, exist_ok=True)
            (templates_dir / "http" / "t.yaml").write_text("id: t")
        # claimed success but produced nothing: the stale-marker corruption the
        # wipe exists to repair
        return "updated"

    mod._run_template_update = fake_update

    with patch.object(shutil, "rmtree", probe_rmtree), patch.object(nuclei, "helpers", helpers):
        installed = await mod._ensure_templates()

    assert installed, "repair path should report success once templates land"
    assert calls == [1, 1], "repair should run exactly one retry update"
    assert held_during_wipe == [True], "state dir was wiped without holding the template lock"
    # lock must be released afterwards so the next worker can proceed
    after = open(tools_dir / "nuclei-templates.lock", "w")
    try:
        fcntl.flock(after, fcntl.LOCK_EX | fcntl.LOCK_NB)
        fcntl.flock(after, fcntl.LOCK_UN)
    finally:
        after.close()


@pytest.mark.asyncio
async def test_nuclei_failed_download_does_not_wipe_and_refetch(tmp_path):
    """Regression: when the template download itself fails, nuclei produced no
    files, so there is no stale-marker corruption to repair. Wiping and
    re-downloading doubles the requests against an already-failing source. In CI
    this turned one bad fetch into 66 downloads and 33 hard failures across every
    xdist worker. A "failure" outcome must fail fast without a second fetch.
    """
    from bbot.modules.nuclei import nuclei

    tools_dir = tmp_path / "tools"
    tools_dir.mkdir()
    state_dir = tools_dir / "nuclei-state"

    mod = nuclei.__new__(nuclei)
    mod.nuclei_state_dir = state_dir
    mod.nuclei_config_dir = state_dir / "config"
    mod.nuclei_cache_dir = state_dir / "cache"
    mod.nuclei_templates_dir = state_dir / "templates"
    mod.nuclei_config_dir.mkdir(parents=True, exist_ok=True)
    mod.nuclei_cache_dir.mkdir(parents=True, exist_ok=True)

    helpers = SimpleNamespace(
        tools_dir=tools_dir,
        run_in_executor_io=lambda fn, *a: asyncio.get_running_loop().run_in_executor(None, fn, *a),
    )
    for name in ("info", "warning", "success", "debug"):
        setattr(mod, name, lambda *a, **kw: None)

    calls = []
    wiped = []

    async def failing_update():
        calls.append(1)
        return "failure"

    mod._run_template_update = failing_update

    with patch.object(shutil, "rmtree", lambda *a, **kw: wiped.append(1)), patch.object(nuclei, "helpers", helpers):
        installed = await mod._ensure_templates()

    assert installed is False, "a failed download must not report success"
    assert calls == [1], "a failed download must not trigger a second fetch"
    assert wiped == [], "a failed download must not wipe state that holds no corruption"


TEMPLATES_INSTALLED = "[INF] Successfully installed nuclei-templates at /tmp/x"
TEMPLATES_REJECTED_TOKEN = "[FTL] gh auth failed try unsetting GITHUB_TOKEN env variable"
TEMPLATES_RATE_LIMITED = "[FTL] hit github ratelimit while downloading latest release"


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "token, stderr_with_token, stderr_without_token, expected_tokens, expected_outcome",
    [
        # a working token: one authenticated update
        ("ghp_valid", TEMPLATES_INSTALLED, None, ["ghp_valid"], "updated"),
        # a rejected token: retry once without it, the update bbot ran before
        ("ghp_expired", TEMPLATES_REJECTED_TOKEN, TEMPLATES_INSTALLED, ["ghp_expired", None], "updated"),
        # no token: nothing to fall back from, so a failure stays one fetch
        (None, None, TEMPLATES_RATE_LIMITED, [None], "failure"),
    ],
)
async def test_nuclei_template_update_github_token(
    monkeypatch, tmp_path, token, stderr_with_token, stderr_without_token, expected_tokens, expected_outcome
):
    """The template update looks up the latest nuclei-templates release through
    GitHub's API, and without a token it gets the 60-requests-an-hour limit that
    shared CI runners exhaust. It passes GITHUB_TOKEN when there is one. nuclei
    won't download at all with a bad token, so a rejected token must fall back to
    the unauthenticated update rather than fail setup.
    """
    from bbot.modules.nuclei import nuclei

    mod = nuclei.__new__(nuclei)
    mod.nuclei_config_dir = tmp_path / "config"
    mod.nuclei_cache_dir = tmp_path / "cache"
    mod.nuclei_templates_dir = tmp_path / "templates"
    for name in ("info", "verbose", "warning", "success", "debug"):
        setattr(mod, name, lambda *a, **kw: None)

    seen = []

    async def fake_run_process(command, env=None, **kwargs):
        seen.append(env.get("GITHUB_TOKEN"))
        return SimpleNamespace(stderr=stderr_with_token if "GITHUB_TOKEN" in env else stderr_without_token)

    mod.run_process = fake_run_process
    if token:
        monkeypatch.setenv("GITHUB_TOKEN", token)
    else:
        monkeypatch.delenv("GITHUB_TOKEN", raising=False)

    assert await mod._run_template_update() == expected_outcome
    assert seen == expected_tokens


def test_nuclei_budget_selection():
    """Budget mode must only keep templates whose every request block fits inside the budget.

    nuclei runs all of a template's request blocks, so a template that is only partly in-budget
    still costs the requests of its remaining blocks.
    """
    from bbot.modules.nuclei import NucleiBudget

    def clean_block(path):
        return {"paths": [path], "clean": True}

    summary = {
        "a.yaml": {"severity": "high", "has_raw": False, "blocks": [clean_block("{{BaseURL}}")]},
        "b.yaml": {"severity": "info", "has_raw": False, "blocks": [clean_block("{{BaseURL}}")]},
        "c.yaml": {"severity": "info", "has_raw": False, "blocks": [clean_block("{{BaseURL}}/login")]},
        "d.yaml": {"severity": "info", "has_raw": False, "blocks": [clean_block("{{BaseURL}}/login")]},
        # in-budget path, but the block needs custom headers / a non-GET method / redirects,
        # so nuclei can't merge it with anything
        "dirty.yaml": {
            "severity": "info",
            "has_raw": False,
            "blocks": [{"paths": ["{{BaseURL}}"], "clean": False}],
        },
        # one block in budget, one not
        "mixed.yaml": {
            "severity": "info",
            "has_raw": False,
            "blocks": [clean_block("{{BaseURL}}"), clean_block("{{BaseURL}}/expensive")],
        },
        # raw requests are never merged
        "raw.yaml": {"severity": "info", "has_raw": True, "blocks": [clean_block("{{BaseURL}}")]},
    }

    budget_1 = NucleiBudget(summary, 1)
    assert budget_1.budget_paths == {"{{BaseURL}}"}
    assert budget_1.collapsible_templates == ["a.yaml", "b.yaml"]
    assert budget_1.severity_stats == {"high": 1, "info": 1}
    # a severity with no templates reads as zero rather than raising
    assert budget_1.severity_stats["critical"] == 0

    # raising the budget pulls in the next most common path
    budget_2 = NucleiBudget(summary, 2)
    assert budget_2.budget_paths == {"{{BaseURL}}", "{{BaseURL}}/login"}
    assert budget_2.collapsible_templates == ["a.yaml", "b.yaml", "c.yaml", "d.yaml"]

    # with every path in budget, mixed.yaml qualifies but dirty and raw still don't
    budget_all = NucleiBudget(summary, 10)
    assert "mixed.yaml" in budget_all.collapsible_templates
    assert "dirty.yaml" not in budget_all.collapsible_templates
    assert "raw.yaml" not in budget_all.collapsible_templates


def test_nuclei_budget_skips_dast_and_headless_templates(tmp_path):
    """Budget mode must not select fuzzing or headless templates, since nuclei skips them without -dast / -headless."""
    from bbot.modules.nuclei import summarize_nuclei_templates

    (tmp_path / "plain.yaml").write_text("info:\n  severity: info\nhttp:\n  - path:\n      - '{{BaseURL}}'\n")
    (tmp_path / "dast.yaml").write_text(
        "info:\n  severity: high\nhttp:\n  - path:\n      - '{{BaseURL}}'\n    fuzzing:\n      - part: query\n"
    )

    (tmp_path / "headless.yaml").write_text(
        "info:\n  severity: info\nheadless:\n  - steps:\n      - action: navigate\nhttp:\n  - path:\n      - '{{BaseURL}}'\n"
    )

    summary = summarize_nuclei_templates(str(tmp_path))
    assert set(summary) == {str(tmp_path / "plain.yaml")}


class TestNucleiProfile(TestNucleiRetries):
    config_overrides = {
        "interactsh_disable": True,
        "modules": {"nuclei": {"tags": "musictraveler", "profile": "recommended"}},
    }

    def check(self, module_test, events):
        assert "-profile" in open(module_test.scan.home / "debug.log").read()


class TestNucleiNewTemplates(TestNucleiRetries):
    config_overrides = {
        "interactsh_disable": True,
        "modules": {"nuclei": {"tags": "musictraveler", "new_templates": True}},
    }

    def check(self, module_test, events):
        assert "-new-templates" in open(module_test.scan.home / "debug.log").read()


class TestNucleiTemplateCondition(TestNucleiRetries):
    config_overrides = {
        "interactsh_disable": True,
        "modules": {"nuclei": {"tags": "musictraveler", "template_condition": "severity == 'info'"}},
    }

    def check(self, module_test, events):
        assert "-template-condition" in open(module_test.scan.home / "debug.log").read()


class TestNucleiTemplateFilters(TestNucleiRetries):
    """Every straight-passthrough filter option reaches the nuclei command line."""

    config_overrides = {
        "interactsh_disable": True,
        "modules": {
            "nuclei": {
                "tags": "musictraveler",
                "exclude_severity": "info",
                "include_tags": "fuzz",
                "template_ids": "CVE-2024-0012",
                "exclude_ids": "CVE-2021-26855",
                "protocol_types": "http",
            }
        },
    }

    def check(self, module_test, events):
        log = open(module_test.scan.home / "debug.log").read()
        for flag in (
            "-exclude-severity info",
            "-include-tags fuzz",
            "-template-id CVE-2024-0012",
            "-exclude-id CVE-2021-26855",
            "-type http",
        ):
            assert flag in log, f"'{flag}' never reached the nuclei command line"


class TestNucleiEnumDrift(TestNucleiRetries):
    """Pin our hardcoded severity/protocol lists against what the nuclei binary actually accepts.

    Those lists are literals inside the Config validator, because Config bodies are exec'd without
    module globals. A nuclei version bump that adds a value would otherwise make BBOT reject a
    config that nuclei supports, so fail here instead of in the field.
    """

    config_overrides = {
        "interactsh_disable": True,
        "modules": {"nuclei": {"tags": "musictraveler"}},
    }

    def check(self, module_test, events):
        import re
        import subprocess
        from bbot.scanner import Preset

        nuclei_bin = module_test.scan.helpers.tools_dir / "nuclei"
        result = subprocess.run([str(nuclei_bin), "-h"], capture_output=True, text=True)
        help_text = result.stdout + result.stderr

        def advertised(pattern):
            match = re.search(rf"{pattern}.*?Possible values: (.+)", help_text)
            assert match, f"could not find '{pattern}' in nuclei -h; the help format may have changed"
            return [v.strip() for v in match.group(1).split(",") if v.strip()]

        severities = advertised(r"-s, -severity value\[\]")
        protocol_types = advertised(r"-pt, -type value\[\]")
        assert severities and protocol_types

        for option, values in (
            ("severity", severities),
            ("exclude_severity", severities),
            ("protocol_types", protocol_types),
        ):
            for value in values:
                preset = Preset(config={"modules": {"nuclei": {option: value}}})
                # raises ValidationError if nuclei has added a value our validator doesn't know
                preset.validate()

        # and the validator is actually wired up, so the loop above isn't vacuously passing
        with pytest.raises(Exception):
            Preset(config={"modules": {"nuclei": {"severity": "notarealseverity"}}}).validate()


@pytest.mark.asyncio
async def test_nuclei_invalid_profile(caplog):
    """An unknown profile makes nuclei print FTL and exit 0, so the module has to catch it itself."""
    from bbot.errors import ScanError
    from bbot.scanner import Scanner

    scan = Scanner(
        "127.0.0.1",
        modules=["nuclei"],
        config={"interactsh_disable": True, "modules": {"nuclei": {"profile": "definitelynotaprofile"}}},
    )
    with pytest.raises(ScanError):
        await scan._prep()
    assert "Invalid nuclei profile 'definitelynotaprofile'" in caplog.text


@pytest.mark.asyncio
async def test_nuclei_invalid_template_condition(caplog):
    """nuclei treats an unrecognized field as a non-match rather than an error, so zero matching
    templates is the only signal that the expression was wrong."""
    from bbot.errors import ScanError
    from bbot.scanner import Scanner

    scan = Scanner(
        "127.0.0.1",
        modules=["nuclei"],
        config={"interactsh_disable": True, "modules": {"nuclei": {"template_condition": "bogus_field == 1"}}},
    )
    with pytest.raises(ScanError):
        await scan._prep()
    assert "matched 0 templates" in caplog.text


class TestNucleiCustomHeaders(TestNucleiManual):
    custom_headers = {"testheader1": "test1", "testheader2": "test2"}
    # deep copy: a shallow dict() still shares the nested "web" dict, so writing
    # http_headers into it would reach TestNucleiManual and every sibling subclass.
    config_overrides = copy.deepcopy(TestNucleiManual.config_overrides)
    config_overrides["web"]["http_headers"] = custom_headers

    async def setup_after_prep(self, module_test):
        expect_args = {"method": "GET", "uri": "/", "headers": self.custom_headers}
        respond_args = {"response_data": self.test_html}
        module_test.set_expect_requests(expect_args=expect_args, respond_args=respond_args)
        expect_args = {"method": "GET", "uri": "/testmultipleruns.html", "headers": {"nonexistent": "nope"}}
        respond_args = {"response_data": "<html>Copyright 1984</html>"}
        module_test.set_expect_requests(expect_args=expect_args, respond_args=respond_args)

    def check(self, module_test, events):
        first_run_detect = False
        second_run_detect = False
        for e in events:
            if e.type == "FINDING":
                if "Directory listing enabled" in e.data["description"]:
                    first_run_detect = True
                elif "Copyright" in e.data["description"]:
                    second_run_detect = True
        # we should find the first one because it requires our custom headers
        assert first_run_detect
        # the second one requires different headers, so we shouldn't find it
        assert not second_run_detect


def nuclei_jsonl(template_id, severity, host, port, url, matched_at, protocol="http", tags=("misc",)):
    """One line of `nuclei -jsonl` output, in the shape nuclei 3.x emits it. ssl results have no url, so pass None."""
    result = {
        "template-id": template_id,
        "info": {
            "name": template_id,
            "author": ["test"],
            "tags": None if tags is None else list(tags),
            "severity": severity,
        },
        "type": protocol,
        "host": host,
        "port": str(port),
        "matched-at": matched_at,
        "ip": "127.0.0.1",
        "matcher-status": True,
    }
    if url is not None:
        result["url"] = url
    return json.dumps(result)


@pytest.fixture
async def nuclei_module():
    from bbot.scanner import Scanner

    scan = Scanner("evilcorp.com", modules=["nuclei"], config={"interactsh_disable": True})
    await scan._prep()
    yield scan.modules["nuclei"]
    await scan._cleanup()


async def run_nuclei_batch(module, urls, nuclei_output):
    """Send one batch of URL events through handle_batch, with nuclei's output canned.

    Returns {url: batch event} and the events nuclei emitted.
    """

    async def fake_run_process_live(command, input=None, **kwargs):
        for line in nuclei_output:
            yield line

    emitted = []

    async def capture(event, **kwargs):
        emitted.append(event)

    module.run_process_live = fake_run_process_live
    module.queue_outgoing_event = capture
    scan = module.scan
    batch = {url: scan.make_event(url, "URL", parent=scan.root_event, tags=["status-200"]) for url in urls}
    await module.handle_batch(*batch.values())
    return batch, emitted


async def test_nuclei_correlates_results_to_their_own_host(nuclei_module):
    """A result is parented to the batch URL on its own host, whatever order the batch is in."""
    urls = [
        "https://evilcorp.com/privacy/",
        "https://ucollect.evilcorp.com/",
        "https://staging.ucollect.evilcorp.com/",
    ]
    mismatches = []
    for order in (urls, urls[::-1]):
        nuclei_output = [nuclei_jsonl("fastly-debug-digest", "low", url.split("/")[2], 443, url, url) for url in order]
        batch, emitted = await run_nuclei_batch(nuclei_module, order, nuclei_output)
        assert len(emitted) == len(order)
        for event in emitted:
            expected = batch[event.data["url"]]
            if event.parent is not expected or event.host != expected.host:
                mismatches.append(f"{event.data['url']} -> host={event.host} parent={event.parent.url}")
    assert not mismatches, "results attributed to the wrong batch URL:\n" + "\n".join(mismatches)


async def test_nuclei_correlates_results_by_port(nuclei_module):
    """When a host is in the batch on several ports, a result is parented to the URL nuclei scanned."""
    ports = {"https://evilcorp.com/": 443, "https://evilcorp.com:8443/": 8443}
    urls = list(ports)
    mismatches = []
    for order in (urls, urls[::-1]):
        nuclei_output = [
            nuclei_jsonl("exposed-panel", "medium", "evilcorp.com", ports[url], url, f"{url}admin") for url in order
        ]
        batch, emitted = await run_nuclei_batch(nuclei_module, order, nuclei_output)
        assert len(emitted) == len(order)
        for event in emitted:
            scanned = event.data["url"].removesuffix("admin")
            if event.parent is not batch[scanned]:
                mismatches.append(f"{event.data['url']} -> parent={event.parent.url}")
    assert not mismatches, "results attributed to the wrong port:\n" + "\n".join(mismatches)


async def test_nuclei_sibling_technologies_are_not_collapsed(nuclei_module):
    """The same technology on two subdomains is two TECHNOLOGY events, not one deduped onto the apex."""
    urls = ["https://evilcorp.com/", "https://contact.evilcorp.com/s/", "https://support.evilcorp.com/"]
    nuclei_output = [
        nuclei_jsonl("tech-detect", "info", url.split("/")[2], 443, url, url, tags=("tech",)) for url in urls[1:]
    ]
    _, emitted = await run_nuclei_batch(nuclei_module, urls, nuclei_output)
    assert sorted(str(e.host) for e in emitted) == ["contact.evilcorp.com", "support.evilcorp.com"]
    # BBOT dedupes on event id, so a shared id means one of the two never leaves the module
    assert len({e.id for e in emitted}) == 2


async def test_nuclei_skips_results_outside_the_batch(nuclei_module):
    """A result for a host that no batch URL covers is dropped rather than attached to an unrelated parent."""
    urls = ["https://evilcorp.com/"]
    nuclei_output = [
        nuclei_jsonl("exposed-panel", "medium", "okta.com", 443, "https://okta.com/", "https://okta.com/")
    ]
    _, emitted = await run_nuclei_batch(nuclei_module, urls, nuclei_output)
    assert emitted == []


async def test_nuclei_network_results_on_sibling_subdomains_are_not_collapsed(nuclei_module):
    """A network template that hits two subdomains yields a FINDING on each, even with their apex in the batch."""
    urls = ["https://evilcorp.com/", "https://contact.evilcorp.com/", "https://support.evilcorp.com/"]
    # network templates report matched-at (and url) as host:port rather than a URL
    nuclei_output = [
        nuclei_jsonl("ssh-weak-algo", "medium", host, 22, f"{host}:22", f"{host}:22", protocol="javascript")
        for host in ("contact.evilcorp.com", "support.evilcorp.com")
    ]
    batch, emitted = await run_nuclei_batch(nuclei_module, urls, nuclei_output)
    assert sorted(str(e.host) for e in emitted) == ["contact.evilcorp.com", "support.evilcorp.com"]
    assert all(e.parent is batch[f"https://{e.host}/"] for e in emitted)
    assert len({e.id for e in emitted}) == 2


async def test_nuclei_untagged_template_does_not_break_the_batch(nuclei_module):
    """nuclei writes `tags: null` for a template without tags, and the results after it must still be emitted."""
    url = "https://evilcorp.com/"
    nuclei_output = [
        nuclei_jsonl("custom-untagged", "info", "evilcorp.com", 443, url, url, tags=None),
        nuclei_jsonl("exposed-panel", "medium", "evilcorp.com", 443, url, f"{url}admin"),
    ]
    _, emitted = await run_nuclei_batch(nuclei_module, [url], nuclei_output)
    assert [e.data["url"] for e in emitted] == [url, f"{url}admin"]


async def test_nuclei_ssl_results_on_two_ports_are_not_collapsed(nuclei_module):
    """ssl templates report host:port and no URL, so each result is matched to the batch URL on its own port."""
    urls = ["https://evilcorp.com/", "https://evilcorp.com:8443/"]
    nuclei_output = [
        nuclei_jsonl("self-signed-ssl", "low", "evilcorp.com", port, None, f"evilcorp.com:{port}", protocol="ssl")
        for port in (443, 8443)
    ]
    batch, emitted = await run_nuclei_batch(nuclei_module, urls, nuclei_output)
    assert [(e.port, e.data["url"]) for e in emitted] == [(443, urls[0]), (8443, urls[1])]
    assert [e.parent for e in emitted] == [batch[urls[0]], batch[urls[1]]]
    assert len({e.id for e in emitted}) == 2


async def test_nuclei_network_result_on_another_port_keeps_its_port(nuclei_module):
    """A network result on a port with no batch URL carries that port, rather than its parent's URL."""
    url = "https://evilcorp.com/"
    nuclei_output = [
        nuclei_jsonl("exposed-redis", "high", "evilcorp.com", 6379, "evilcorp.com:6379", "evilcorp.com:6379", "tcp")
    ]
    batch, emitted = await run_nuclei_batch(nuclei_module, [url], nuclei_output)
    assert len(emitted) == 1
    finding = emitted[0]
    assert finding.parent is batch[url]
    assert "url" not in finding.data
    assert (finding.port, finding.netloc) == (6379, "evilcorp.com:6379")


class TestNucleiNetworkPorts(ModuleTestBase):
    """A network template that matches on several ports yields one FINDING per port, each carrying its port."""

    targets = [HTTPSERVER_URL]
    modules_overrides = ["http", "nuclei"]
    config_overrides = {"interactsh_disable": True, "modules": {"nuclei": {"mode": "manual"}}}
    redis_ports = (6379, 6380)

    async def setup_after_prep(self, module_test):
        module_test.set_expect_requests(
            expect_args={"method": "GET", "uri": "/"}, respond_args={"response_data": "<html>alive</html>"}
        )
        module = module_test.scan.modules["nuclei"]

        # exposed-redis declares `port: 6379,6380`, and nuclei reports matched-at as host:port
        async def fake_run_process_live(command, input=None, **kwargs):
            for url in input:
                host = module_test.scan.helpers.urlparse(url).hostname
                for port in self.redis_ports:
                    netloc = f"{host}:{port}"
                    yield nuclei_jsonl("exposed-redis", "high", host, port, netloc, netloc, protocol="tcp")

        module.run_process_live = fake_run_process_live

    def check(self, module_test, events):
        findings = [e for e in events if e.type == "FINDING" and "exposed-redis" in e.data["description"]]
        assert sorted(e.port for e in findings) == list(self.redis_ports), [(e.data, e.port) for e in findings]


@pytest.mark.asyncio
async def test_nuclei_interactsh_token_via_private_config():
    """nuclei gets its interactsh token from a private config file in the scan's temp dir, never from its command line."""
    from bbot.scanner import Scanner

    token = "test-interactsh-token"
    scan = Scanner(
        "evilcorp.com",
        modules=["nuclei"],
        config={"interactsh_server": "oast.evilcorp.com", "interactsh_token": token},
    )
    await scan._prep()
    module = scan.modules["nuclei"]

    runs = []

    async def fake_run_process_live(command, **kwargs):
        command = [str(c) for c in command]
        config = None
        if "-config" in command:
            config_file = Path(command[command.index("-config") + 1])
            config = (config_file, stat.S_IMODE(config_file.stat().st_mode), yaml.safe_load(config_file.read_text()))
        runs.append((command, config))
        return
        yield

    module.run_process_live = fake_run_process_live
    async for _ in module.execute_nuclei(["http://evilcorp.com/"]):
        pass

    assert runs, "nuclei was never run"
    command, config = runs[0]
    assert "-itoken" not in command, f"-itoken on nuclei's command line: {command}"
    assert not any(token in arg for arg in command), f"token on nuclei's command line: {command}"
    assert config is not None, "nuclei wasn't given a -config file"
    config_file, mode, contents = config
    assert contents.get("interactsh-token") == token
    assert mode == 0o600, f"nuclei's config file is readable by others: {oct(mode)}"
    assert config_file.is_relative_to(scan.temp_dir), "nuclei's config file should be cleaned up with the scan"
    await scan._cleanup()
