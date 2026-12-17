from bbot.test.mock_blasthttp import MockResponse

from .base import ModuleTestBase


class TestOtilabs(ModuleTestBase):
    config_overrides = {"modules": {"otilabs": {"api_key": "asdf"}}}

    async def setup_before_prep(self, module_test):
        # The shape of a real ?wait=1 response for a domain the API hadn't looked up before: every
        # source has finished, and only the live/historical split (live, live_count) is still being
        # computed, which BBOT doesn't need because it resolves the names itself.
        module_test.blasthttp_mock.add_response(
            url="https://domain-intelligence-api.p.rapidapi.com/domain/blacklanternsecurity.com/subdomains?wait=1",
            match_headers={"x-rapidapi-host": "domain-intelligence-api.p.rapidapi.com", "x-rapidapi-key": "asdf"},
            json={
                "count": 3,
                "live_count": None,
                "returned": 3,
                "subdomains": [
                    "asdf.blacklanternsecurity.com",
                    "zzzz.blacklanternsecurity.com",
                    "www.notblacklanternsecurity.com",
                ],
                "sources_used": [
                    "certspotter: 2 found",
                    "virustotal: 2 found",
                    "subfinder: 1 found",
                    "crt.sh: unavailable",
                    "liveness: enriching",
                ],
                "warnings": ["crt.sh: unavailable"],
            },
        )

    def check(self, module_test, events):
        assert any(e.data == "asdf.blacklanternsecurity.com" for e in events), "Failed to detect live subdomain"
        assert any(e.data == "zzzz.blacklanternsecurity.com" for e in events), "Failed to detect historical subdomain"
        assert not any(e.data == "www.notblacklanternsecurity.com" for e in events), (
            "Emitted a host outside the queried domain"
        )


class TestOtilabs_OtiKey(TestOtilabs):
    # An OTI Labs key (oti_...) calls the API directly instead of through RapidAPI
    module_name = "otilabs"
    config_overrides = {"modules": {"otilabs": {"api_key": "oti_asdf"}}}

    async def setup_before_prep(self, module_test):
        module_test.blasthttp_mock.add_response(
            url="https://oti-labs.com/domain/blacklanternsecurity.com/subdomains?wait=1",
            match_headers={"x-oti-key": "oti_asdf"},
            json={
                "count": 3,
                "live_count": 1,
                "returned": 3,
                "subdomains": [
                    "asdf.blacklanternsecurity.com",
                    "zzzz.blacklanternsecurity.com",
                    "www.notblacklanternsecurity.com",
                ],
                "live": [{"host": "asdf.blacklanternsecurity.com", "ip": "192.0.2.10"}],
                "sources_used": ["certspotter: 2 found", "dns-brute: 1 found"],
            },
        )


class OtilabsMixedKeysBase(ModuleTestBase):
    """
    With both kinds of key configured, each key is only sent to its own host.
    """

    module_name = "otilabs"
    oti_request = (
        "https://oti-labs.com/domain/blacklanternsecurity.com/subdomains?wait=1",
        {"x-oti-key": "oti_asdf"},
    )
    rapidapi_request = (
        "https://domain-intelligence-api.p.rapidapi.com/domain/blacklanternsecurity.com/subdomains?wait=1",
        {"x-rapidapi-host": "domain-intelligence-api.p.rapidapi.com", "x-rapidapi-key": "rapidkey"},
    )

    async def setup_before_prep(self, module_test):
        self.sent = []

        async def record(request):
            headers = {k.lower(): v for k, v in dict(request.headers).items()}
            keys = {k: v for k, v in headers.items() if k in ("x-oti-key", "x-rapidapi-host", "x-rapidapi-key")}
            self.sent.append((str(request.url), keys))
            # the first attempt fails, so the module cycles to the other key
            if len(self.sent) == 1:
                return MockResponse(status_code=500, text="error")
            return MockResponse(json={"subdomains": ["asdf.blacklanternsecurity.com"]})

        module_test.blasthttp_mock.add_callback(record)

    def check(self, module_test, events):
        assert self.sent[:2] == self.expected_requests
        assert any(e.data == "asdf.blacklanternsecurity.com" for e in events)


class TestOtilabs_OtiKeyThenRapidAPI(OtilabsMixedKeysBase):
    config_overrides = {"modules": {"otilabs": {"api_key": ["oti_asdf", "rapidkey"]}}}
    expected_requests = [OtilabsMixedKeysBase.oti_request, OtilabsMixedKeysBase.rapidapi_request]


class TestOtilabs_RapidAPIThenOtiKey(OtilabsMixedKeysBase):
    config_overrides = {"modules": {"otilabs": {"api_key": ["rapidkey", "oti_asdf"]}}}
    expected_requests = [OtilabsMixedKeysBase.rapidapi_request, OtilabsMixedKeysBase.oti_request]
