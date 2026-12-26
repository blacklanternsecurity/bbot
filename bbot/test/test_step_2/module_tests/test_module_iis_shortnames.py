import asyncio
import re
from types import SimpleNamespace

from .base import ModuleTestBase
from bbot.test.worker import HTTPSERVER_URL


class TestIIS_Shortnames(ModuleTestBase):
    targets = [HTTPSERVER_URL]
    modules_overrides = ["http", "iis_shortnames"]
    config_overrides = {"modules": {"iis_shortnames": {"detect_only": False}}}

    async def setup_after_prep(self, module_test):
        module_test.httpserver.no_handler_status_code = 404

        expect_args = {"method": "GET", "uri": "/"}
        respond_args = {"response_data": "alive", "status": 200}
        module_test.set_expect_requests(expect_args=expect_args, respond_args=respond_args)

        expect_args = {"method": "GET", "uri": "/*~1*/a.aspx"}
        respond_args = {"response_data": "", "status": 400}
        module_test.set_expect_requests(expect_args=expect_args, respond_args=respond_args)

        expect_args = {"method": "GET", "uri": re.compile(r"\/B\*~1\*.*$")}
        respond_args = {"response_data": "", "status": 400}
        module_test.set_expect_requests(expect_args=expect_args, respond_args=respond_args)

        expect_args = {"method": "GET", "uri": re.compile(r"\/BL\*~1\*.*$")}
        respond_args = {"response_data": "", "status": 400}
        module_test.set_expect_requests(expect_args=expect_args, respond_args=respond_args)

        expect_args = {"method": "GET", "uri": re.compile(r"\/BLS\*~1\*.*$")}
        respond_args = {"response_data": "", "status": 400}
        module_test.set_expect_requests(expect_args=expect_args, respond_args=respond_args)

        expect_args = {"method": "GET", "uri": re.compile(r"\/BLSH\*~1\*.*$")}
        respond_args = {"response_data": "", "status": 400}
        module_test.set_expect_requests(expect_args=expect_args, respond_args=respond_args)

        expect_args = {"method": "GET", "uri": re.compile(r"\/BLSHA\*~1\*.*$")}
        respond_args = {"response_data": "", "status": 400}
        module_test.set_expect_requests(expect_args=expect_args, respond_args=respond_args)

        expect_args = {"method": "GET", "uri": re.compile(r"\/BLSHAX\*~1\*.*$")}
        respond_args = {"response_data": "", "status": 400}
        module_test.set_expect_requests(expect_args=expect_args, respond_args=respond_args)

        expect_args = {"method": "GET", "uri": re.compile(r"\/BA\*~1\*.*$")}
        respond_args = {"response_data": "", "status": 400}
        module_test.set_expect_requests(expect_args=expect_args, respond_args=respond_args)

        expect_args = {"method": "GET", "uri": re.compile(r"\/BAC\*~1\*.*$")}
        respond_args = {"response_data": "", "status": 400}
        module_test.set_expect_requests(expect_args=expect_args, respond_args=respond_args)

        expect_args = {"method": "GET", "uri": re.compile(r"\/BACK\*~1\*.*$")}
        respond_args = {"response_data": "", "status": 400}
        module_test.set_expect_requests(expect_args=expect_args, respond_args=respond_args)

        expect_args = {"method": "GET", "uri": re.compile(r"\/BACKU\*~1\*.*$")}
        respond_args = {"response_data": "", "status": 400}
        module_test.set_expect_requests(expect_args=expect_args, respond_args=respond_args)

        expect_args = {"method": "GET", "uri": re.compile(r"\/BACKUP\*~1\*/a.aspx$")}
        respond_args = {"response_data": "", "status": 400}
        module_test.set_expect_requests(expect_args=expect_args, respond_args=respond_args)

        expect_args = {"method": "GET", "uri": re.compile(r"\/BACKUP~1\*$")}
        respond_args = {"response_data": "", "status": 400}
        module_test.set_expect_requests(expect_args=expect_args, respond_args=respond_args)

        expect_args = {"method": "GET", "uri": re.compile(r"\/BACKUP~1\.Z\*/a.aspx$")}
        respond_args = {"response_data": "", "status": 400}
        module_test.set_expect_requests(expect_args=expect_args, respond_args=respond_args)

        expect_args = {"method": "GET", "uri": re.compile(r"\/BACKUP~1\.ZI\*/a.aspx$")}
        respond_args = {"response_data": "", "status": 400}
        module_test.set_expect_requests(expect_args=expect_args, respond_args=respond_args)

        expect_args = {"method": "GET", "uri": re.compile(r"\/BACKUP~1\.ZIP\*/a.aspx$")}
        respond_args = {"response_data": "", "status": 400}
        module_test.set_expect_requests(expect_args=expect_args, respond_args=respond_args)

        for char in "BLSHAXCKUP":
            expect_args = {"method": "GET", "uri": re.compile(rf"\/\*{char}\*~1\*.*$")}
            respond_args = {"response_data": "", "status": 400}
            module_test.set_expect_requests(expect_args=expect_args, respond_args=respond_args)

        for char in "ZIP":
            expect_args = {"method": "GET", "uri": re.compile(rf"\/\*~1\*{char}\*.*$")}
            respond_args = {"response_data": "", "status": 400}
            module_test.set_expect_requests(expect_args=expect_args, respond_args=respond_args)

    def check(self, module_test, events):
        magicurl_findingEmitted = False
        url_hintEmitted = False
        zip_findingEmitted = False
        for e in events:
            if e.type == "FINDING" and "iis-magic-url" not in e.tags:
                magicurl_findingEmitted = True
            if e.type == "URL_HINT" and e.url == f"{HTTPSERVER_URL}/BLSHAX~1":
                url_hintEmitted = True
            if e.type == "FINDING" and "Possible backup file (zip) in web root" in e.data["description"]:
                zip_findingEmitted = True

        assert magicurl_findingEmitted
        assert url_hintEmitted
        assert zip_findingEmitted


class TestIIS_Shortnames_GatewayError(ModuleTestBase):
    """Negative test: server returns 502 gateway errors. Should NOT detect IIS shortnames."""

    targets = [HTTPSERVER_URL]
    modules_overrides = ["http", "iis_shortnames"]

    async def setup_after_prep(self, module_test):
        module_test.httpserver.no_handler_status_code = 404

        expect_args = {"method": "GET", "uri": "/"}
        respond_args = {"response_data": "alive", "status": 200}
        module_test.set_expect_requests(expect_args=expect_args, respond_args=respond_args)

        # Control URL returns 404, test URL returns 502 (gateway error from CDN)
        expect_args = {"method": "GET", "uri": "/*~1*/a.aspx"}
        respond_args = {"response_data": "Bad Gateway", "status": 502}
        module_test.set_expect_requests(expect_args=expect_args, respond_args=respond_args)

    def check(self, module_test, events):
        for e in events:
            if e.type == "FINDING" and "IIS Shortname" in e.data.get("description", ""):
                raise AssertionError("IIS Shortname finding should NOT be emitted when gateway errors are present")


class TestIIS_Shortnames_BodyError(ModuleTestBase):
    """The body-error detection branch records its technique instead of None."""

    targets = [HTTPSERVER_URL]
    modules_overrides = ["http", "iis_shortnames"]

    async def setup_after_prep(self, module_test):
        module_test.httpserver.no_handler_status_code = 404

        module_test.set_expect_requests(
            expect_args={"method": "GET", "uri": "/"},
            respond_args={"response_data": "alive", "status": 200},
        )
        expect_args = {"method": "GET", "uri": re.compile(r"^/[A-Za-z0-9]+\*~1\*/a\.aspx$")}
        respond_args = {"response_data": "<th>Error Code</th><td>0x80070002</td>", "status": 200}
        module_test.set_expect_requests(expect_args=expect_args, respond_args=respond_args)
        expect_args = {"method": "GET", "uri": "/*~1*/a.aspx"}
        respond_args = {"response_data": "<th>Error Code</th><td>0x00000000</td>", "status": 200}
        module_test.set_expect_requests(expect_args=expect_args, respond_args=respond_args)

    def check(self, module_test, events):
        findings = [e for e in events if e.type == "FINDING" and "IIS Shortname" in e.data.get("description", "")]
        assert findings
        description = findings[0].data["description"]
        assert "GET (HTTP Body Error Message)" in description
        assert "None" not in description


def test_solve_shortname_recursive_uses_consistent_request_kwargs():
    from bbot.modules.iis_shortnames import iis_shortnames

    captured = []

    async def request_batch_stream(urls_and_kwargs):
        for _url, kwargs, _tracker in urls_and_kwargs:
            captured.append(kwargs)
        if False:
            yield None

    class StubModule:
        helpers = SimpleNamespace(request_batch_stream=request_batch_stream)
        config = {}

        def debug(self, *args, **kwargs):
            pass

        def verbose(self, *args, **kwargs):
            pass

        def warning(self, *args, **kwargs):
            pass

    class SafetyCounter:
        counter = 0

    result = asyncio.run(
        iis_shortnames.solve_shortname_recursive(
            StubModule(), SafetyCounter(), "GET", "http://127.0.0.1/", "", 400, ["A"], ["Z"]
        )
    )

    assert result == []
    assert captured == [{"method": "GET", "allow_redirects": False, "retries": 2, "timeout": 10}]
