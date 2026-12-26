from .base import ModuleTestBase

SCAN_ID = "3f7c2a1e-8b4d-4c6a-9e2f-1d5b7a9c0e42"
BASE = "https://subanalyzer.com/api/v1"


class TestSubAnalyzer(ModuleTestBase):
    config_overrides = {"modules": {"subanalyzer": {"api_key": "asdf"}}}

    async def setup_before_prep(self, module_test):
        module_test.blasthttp_mock.add_response(
            url=f"{BASE}/scans/00000000-0000-0000-0000-000000000000",
            status_code=404,
            json={"detail": "Not found", "code": "NOT_FOUND"},
        )
        module_test.blasthttp_mock.add_response(
            url=f"{BASE}/domains/blacklanternsecurity.com",
            json={"id": SCAN_ID, "domain": "blacklanternsecurity.com", "status": "completed"},
        )
        module_test.blasthttp_mock.add_response(
            url=f"{BASE}/scans/{SCAN_ID}/subdomains?limit=200",
            json={
                "next": f"{BASE}/scans/{SCAN_ID}/subdomains?cursor=abc&limit=200",
                "previous": None,
                "results": [{"subdomain": "asdf.blacklanternsecurity.com"}],
            },
        )
        module_test.blasthttp_mock.add_response(
            url=f"{BASE}/scans/{SCAN_ID}/subdomains?cursor=abc&limit=200",
            json={
                "next": None,
                "previous": f"{BASE}/scans/{SCAN_ID}/subdomains?limit=200",
                "results": [{"subdomain": "zzzz.blacklanternsecurity.com"}],
            },
        )

    def check(self, module_test, events):
        assert any(e.data == "asdf.blacklanternsecurity.com" for e in events), "Failed to detect first page subdomain"
        assert any(e.data == "zzzz.blacklanternsecurity.com" for e in events), "Failed to detect second page subdomain"


class TestSubAnalyzer_unscanned(TestSubAnalyzer):
    module_name = "subanalyzer"

    async def setup_before_prep(self, module_test):
        module_test.blasthttp_mock.add_response(
            url=f"{BASE}/scans/00000000-0000-0000-0000-000000000000",
            status_code=404,
            json={"detail": "Not found", "code": "NOT_FOUND"},
        )
        module_test.blasthttp_mock.add_response(
            url=f"{BASE}/domains/blacklanternsecurity.com",
            status_code=404,
            json={"detail": "No scan found for this domain.", "code": "NOT_FOUND"},
        )

    def check(self, module_test, events):
        assert not any(str(e.module) == "subanalyzer" for e in events), "Emitted events for an unscanned domain"
