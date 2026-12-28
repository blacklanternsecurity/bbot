from bbot.modules.templates.subdomain_enum import subdomain_enum_apikey
from bbot.core.config.models import BaseModuleConfig, Field


class subanalyzer(subdomain_enum_apikey):
    """
    Reads the newest scan SubAnalyzer already holds for a domain and pages through its subdomains.
    It never starts a scan, so it spends none of the account's scan allowance.
    """

    watched_events = ["DNS_NAME"]
    produced_events = ["DNS_NAME"]
    flags = ["safe", "subdomain-enum", "passive"]
    meta = {
        "description": "Query the SubAnalyzer API for subdomains",
        "created_date": "2026-12-20",
        "author": "@harbitz",
    }

    class Config(BaseModuleConfig):
        api_key: str | list[str] = Field("", description="SubAnalyzer API key", sensitive=True, mandatory=True)

    origin = "https://subanalyzer.com"
    base_url = f"{origin}/api/v1"
    # the API's largest page
    page_size = 200

    async def ping(self):
        # a scan id that cannot exist: a working key gets 404, a bad key 401, a lapsed plan 403
        r = await self.api_request(
            f"{self.base_url}/scans/00000000-0000-0000-0000-000000000000", retry_on_http_429=False
        )
        status_code = getattr(r, "status_code", 0)
        if status_code != 404:
            raise ValueError(getattr(r, "text", "no response from server"))

    async def query(self, query, request_fn=None, parse_fn=None):
        # the newest scan of the domain; 404 means nobody has scanned it on SubAnalyzer
        r = await self.api_request(f"{self.base_url}/domains/{self.helpers.quote(query)}")
        if getattr(r, "status_code", 0) != 200:
            self.debug(f'No SubAnalyzer scan for "{query}" (status code {getattr(r, "status_code", 0)})')
            return []
        scan_id = r.json().get("id", "")
        if not scan_id:
            return []
        results = set()
        url = f"{self.base_url}/scans/{self.helpers.quote(scan_id)}/subdomains?limit={self.page_size}"
        while url:
            r = await self.api_request(url)
            if getattr(r, "status_code", 0) != 200:
                self.verbose(
                    f'Failed to page SubAnalyzer subdomains for "{query}" (status code {getattr(r, "status_code", 0)})'
                )
                break
            j = r.json()
            for row in j.get("results", []):
                hostname = row.get("subdomain", "")
                if hostname:
                    results.add(hostname)
            url = j.get("next") or ""
            # the key only ever goes to SubAnalyzer itself
            if url and not url.startswith(f"{self.base_url}/"):
                self.warning(f"Not following a next-page link outside SubAnalyzer: {url}")
                break
        return list(results)
