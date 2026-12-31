from bbot.modules.templates.subdomain_enum import subdomain_enum_apikey
from bbot.core.config.models import BaseModuleConfig, Field


class whoisfreaks(subdomain_enum_apikey):
    watched_events = ["DNS_NAME"]
    produced_events = ["DNS_NAME"]
    flags = ["safe", "subdomain-enum", "passive"]
    meta = {
        "description": "Query the WhoisFreaks API for subdomains",
        "created_date": "2026-12-08",
        "author": "@Furqan-Ashraf",
    }

    class Config(BaseModuleConfig):
        api_key: str | list[str] = Field("", description="WhoisFreaks API key", sensitive=True, mandatory=True)
        max_pages: int = Field(5, description="Maximum number of pages to fetch per domain (100 results per page)")

    base_url = "https://api.whoisfreaks.com/v1.0"
    # the account usage endpoint validates the key without spending credits
    ping_url = f"{base_url}/whoisapi/usage?apiKey={{api_key}}"

    async def setup(self):
        self.max_pages = self.config.get("max_pages", 5)
        return await super().setup()

    async def query(self, query):
        results = set()
        url = f"{self.base_url}/subdomains?apiKey={{api_key}}&domain={self.helpers.quote(query)}&page={{page}}"
        agen = self.api_page_iter(url)
        try:
            page = 0
            async for j in agen:
                page += 1
                if not isinstance(j, dict):
                    break
                subdomains = j.get("subdomains") or []
                for record in subdomains:
                    if isinstance(record, dict) and isinstance(record.get("subdomain"), str):
                        results.add(record["subdomain"])
                # each page is billed separately, so stop at the last page instead of requesting an empty one
                total_pages = j.get("total_pages") or 0
                if not subdomains or page >= total_pages or page >= self.max_pages:
                    break
        except Exception as e:
            self.info(f'Error retrieving results for "{query}": {e}', trace=True)
        finally:
            await agen.aclose()
        return results
