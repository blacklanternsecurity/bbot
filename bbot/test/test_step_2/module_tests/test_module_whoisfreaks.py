from .base import ModuleTestBase


class TestWhoisFreaks(ModuleTestBase):
    config_overrides = {"modules": {"whoisfreaks": {"api_key": "asdf"}}}
    base_url = "https://api.whoisfreaks.com/v1.0"

    def page_url(self, page):
        return f"{self.base_url}/subdomains?apiKey=asdf&domain=blacklanternsecurity.com&page={page}"

    def page_json(self, page, total_pages, subdomains):
        return {
            "domain": "blacklanternsecurity.com",
            "status": True,
            "query_time": "2026-12-08T09:32:25.105067937",
            "current_page": page,
            "total_pages": total_pages,
            "total_records": 201,
            "subdomains": subdomains,
        }

    async def setup_before_prep(self, module_test):
        module_test.blasthttp_mock.add_response(
            url=f"{self.base_url}/whoisapi/usage?apiKey=asdf",
            json={"apiKey": "****asdf", "apiCredits": {"totalCredits": 500, "servedRequest": 0}},
        )
        module_test.blasthttp_mock.add_response(
            url=self.page_url(1),
            json=self.page_json(
                1,
                3,
                [
                    {
                        "subdomain": "asdf.blacklanternsecurity.com",
                        "first_seen": "2024-01-01",
                        "last_seen": "2026-01-01",
                    },
                    {
                        "subdomain": "inactive.blacklanternsecurity.com",
                        "first_seen": "2020-01-01",
                        "last_seen": "2021-01-01",
                        "inactive_from": "2021-01-01",
                    },
                    {"subdomain": "evilcorp.com", "last_seen": "2026-01-01"},
                    "not-a-record",
                ],
            ),
        )
        module_test.blasthttp_mock.add_response(
            url=self.page_url(2),
            json=self.page_json(2, 3, [{"subdomain": "zzzz.blacklanternsecurity.com", "last_seen": "2026-01-01"}]),
        )
        module_test.blasthttp_mock.add_response(
            url=self.page_url(3),
            json=self.page_json(3, 3, [{"subdomain": "last.blacklanternsecurity.com", "last_seen": "2026-01-01"}]),
        )
        # past the reported total_pages; the module must not request it
        module_test.blasthttp_mock.add_response(
            url=self.page_url(4),
            json=self.page_json(4, 3, [{"subdomain": "toofar.blacklanternsecurity.com", "last_seen": "2026-01-01"}]),
        )

    def check(self, module_test, events):
        assert any(e.data == "asdf.blacklanternsecurity.com" for e in events), "Failed to detect subdomain on page 1"
        assert any(e.data == "inactive.blacklanternsecurity.com" for e in events), (
            "Failed to detect historical subdomain"
        )
        assert any(e.data == "zzzz.blacklanternsecurity.com" for e in events), "Failed to detect subdomain on page 2"
        assert any(e.data == "last.blacklanternsecurity.com" for e in events), (
            "Failed to detect subdomain on last page"
        )
        assert not any(e.data == "toofar.blacklanternsecurity.com" for e in events), (
            "Requested a page past total_pages"
        )
        assert not any(e.data == "evilcorp.com" for e in events), "Emitted an out-of-scope host"


class TestWhoisFreaksMaxPages(TestWhoisFreaks):
    module_name = "whoisfreaks"
    config_overrides = {"modules": {"whoisfreaks": {"api_key": "asdf", "max_pages": 1}}}

    def check(self, module_test, events):
        assert any(e.data == "asdf.blacklanternsecurity.com" for e in events), "Failed to detect subdomain on page 1"
        assert not any(e.data == "zzzz.blacklanternsecurity.com" for e in events), (
            "Requested more pages than max_pages"
        )
        assert not any(e.data == "last.blacklanternsecurity.com" for e in events), (
            "Requested more pages than max_pages"
        )
