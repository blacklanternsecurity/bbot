import re

from bbot.modules.base import BaseModule
from bbot.core.config.models import BaseModuleConfig, Field

valid_chars = "ETAONRISHDLFCMUGYPWBVKJXQZ0123456789_-$~()&!#%'@^`{}]]"


def encode_all(string):
    return "".join("%{0:0>2}".format(format(ord(char), "x")) for char in string)


class IISShortnamesError(Exception):
    pass


class iis_shortnames(BaseModule):
    watched_events = ["URL"]
    produced_events = ["URL_HINT"]
    flags = ["loud", "active", "web", "iis-shortnames"]
    meta = {
        "description": "Check for IIS shortname vulnerability",
        "created_date": "2022-04-15",
        "author": "@liquidsec",
    }

    class Config(BaseModuleConfig):
        detect_only: bool = Field(
            True, description="Only detect the vulnerability and do not run the shortname scanner"
        )
        max_node_count: int = Field(
            50, description="Limit how many nodes to attempt to resolve on any given recursion branch"
        )
        speculate_magic_urls: bool = Field(True, description="Attempt to discover iis 'magic' special folders")

    in_scope_only = True

    _module_threads = 4

    # Gateway error codes from reverse proxies / CDNs — not IIS shortname signals
    gateway_error_codes = {502, 503, 504}

    async def detect(self, target):
        technique = None
        detections = []
        random_string = self.helpers.rand_string(8)
        control_url = f"{target}{random_string}*~1*/a.aspx"
        test_url = f"{target}*~1*/a.aspx"

        for method in ["GET", "POST", "OPTIONS", "DEBUG", "HEAD", "TRACE"]:
            kwargs = {"method": method, "allow_redirects": False, "retries": 2, "timeout": 10}
            confirmations = 0
            iterations = 5  # one failed detection is tolerated, as long as its not the first run
            while iterations > 0:
                control_result = await self.helpers.request(control_url, **kwargs)
                test_result = await self.helpers.request(test_url, **kwargs)
                if control_result and test_result:
                    # Skip gateway errors (502/503/504) — these come from CDNs/reverse proxies, not IIS
                    if {control_result.status_code, test_result.status_code} & self.gateway_error_codes:
                        self.debug(
                            f"Skipping {method} detection on {target}: gateway error code "
                            f"({control_result.status_code}/{test_result.status_code})"
                        )
                        break
                    if control_result.status_code != test_result.status_code:
                        confirmations += 1
                        self.debug(f"New detection on {target}, number of confirmations: [{str(confirmations)}]")
                        if confirmations > 3:
                            technique = f"{str(control_result.status_code)}/{str(test_result.status_code)} HTTP Code"
                            detections.append((method, test_result.status_code, technique))
                            break
                    elif ("Error Code</th><td>0x80070002" in control_result.text) and (
                        "Error Code</th><td>0x00000000" in test_result.text
                    ):
                        confirmations += 1
                        if confirmations > 3:
                            technique = "HTTP Body Error Message"
                            detections.append((method, 0, technique))
                            break
                iterations -= 1
                if confirmations == 0:
                    break
        return detections

    async def setup(self):
        self.scanned_tracker = set()
        return True

    @staticmethod
    def normalize_url(url):
        return str(url.rstrip("/") + "/").lower()

    async def directory_confirm(self, target, method, url_hint, affirmative_status_code):
        payload = encode_all(f"{url_hint}")
        url = f"{target}{payload}"
        directory_confirm_result = await self.helpers.request(
            method=method, url=url, allow_redirects=False, retries=2, timeout=10
        )
        if directory_confirm_result is not None:
            if directory_confirm_result.status_code == affirmative_status_code:
                return True
        return False

    async def duplicate_check(self, target, method, url_hint, affirmative_status_code):
        duplicates = []
        count = 2
        base_hint = re.sub(r"~\d", "", url_hint)
        suffix = "/a.aspx"

        while 1:
            payload = encode_all(f"{base_hint}~{str(count)}*")
            url = f"{target}{payload}{suffix}"

            duplicate_check_results = await self.helpers.request(
                method=method, url=url, allow_redirects=False, retries=2, timeout=10
            )

            if not duplicate_check_results:
                self.debug("duplicate check produced NoneType sample")
                break

            if duplicate_check_results.status_code != affirmative_status_code:
                break
            else:
                duplicates.append(f"{base_hint}~{str(count)}")
                count += 1

            if count > 5:
                self.warning("Found more than 5 files with the same shortname. Will stop further duplicate checking.")
                break

        return duplicates

    async def solve_valid_chars(self, method, target, affirmative_status_code):
        confirmed_chars = []
        confirmed_exts = []
        suffix = "/a.aspx"

        urls_and_kwargs = []
        kwargs = {"method": method, "allow_redirects": False, "retries": 2, "timeout": 10}
        for c in valid_chars:
            for file_part in ("stem", "ext"):
                if file_part == "stem":
                    payload = encode_all(f"*{c}*~1*")
                elif file_part == "ext":
                    payload = encode_all(f"*~1*{c}*")
                url = f"{target}{payload}{suffix}"
                urls_and_kwargs.append((url, kwargs, (c, file_part)))

        async for url, response, (c, file_part) in self.helpers.request_batch_stream(urls_and_kwargs):
            if response is not None:
                if response.status_code == affirmative_status_code:
                    if file_part == "stem":
                        confirmed_chars.append(c)
                    elif file_part == "ext":
                        confirmed_exts.append(c)

        return confirmed_chars, confirmed_exts

    async def solve_shortname_recursive(
        self,
        safety_counter,
        method,
        target,
        prefix,
        affirmative_status_code,
        char_list,
        ext_char_list,
        extension_mode=False,
        node_count=0,
    ):
        url_hint_list = []
        found_results = False

        cl = ext_char_list if extension_mode is True else char_list

        self.debug(
            f"Solving shortname recursive for {target} with prefix {prefix} and extension mode {extension_mode}"
        )

        urls_and_kwargs = []

        for c in cl:
            suffix = "/a.aspx"
            wildcard = "*" if extension_mode else "*~1*"
            payload = encode_all(f"{prefix}{c}{wildcard}")
            url = f"{target}{payload}{suffix}"
            kwargs = {"method": method, "allow_redirects": False, "retries": 2, "timeout": 10}
            urls_and_kwargs.append((url, kwargs, c))

        async for url, response, c in self.helpers.request_batch_stream(urls_and_kwargs):
            if response is not None:
                if response.status_code == affirmative_status_code:
                    found_results = True
                    node_count += 1
                    safety_counter.counter += 1
                    if safety_counter.counter > 1500:
                        raise IISShortnamesError(f"Exceeded safety counter threshold ({safety_counter.counter})")
                    self.verbose(f"node_count: {str(node_count)} for node: {target}")
                    if node_count > self.config.get("max_node_count"):
                        self.verbose(
                            f"iis_shortnames: max_node_count ({str(self.config.get('max_node_count'))}) exceeded for node: {target}. Affected branch will be terminated."
                        )
                        return url_hint_list

                    # check to make sure the file isn't shorter than 6 characters
                    wildcard = "~1*"
                    payload = encode_all(f"{prefix}{c}{wildcard}")
                    url = f"{target}{payload}{suffix}"
                    r = await self.helpers.request(
                        method=method, url=url, allow_redirects=False, retries=2, timeout=10
                    )
                    if r is not None:
                        if r.status_code == affirmative_status_code:
                            url_hint_list.append(f"{prefix}{c}")

                    url_hint_list += await self.solve_shortname_recursive(
                        safety_counter,
                        method,
                        target,
                        f"{prefix}{c}",
                        affirmative_status_code,
                        char_list,
                        ext_char_list,
                        extension_mode,
                        node_count=node_count,
                    )
        if len(prefix) > 0 and found_results is False:
            url_hint_list.append(f"{prefix}")
            self.verbose(f"Found new (possibly partial) URL_HINT: {prefix} from node {target}")
        return url_hint_list

    async def handle_event(self, event):
        class safety_counter_obj:
            counter = 0

        normalized_url = self.normalize_url(event.url)
        self.scanned_tracker.add(normalized_url)

        detections = await self.detect(normalized_url)

        technique_strings = []
        if detections:
            for detection in detections:
                method, affirmative_status_code, technique = detection
                technique_strings.append(f"{method} ({technique})")

            description = f"IIS Shortname Vulnerability Detected. Potentially Vulnerable Method/Techniques: [{','.join(technique_strings)}]"
            await self.emit_event(
                {
                    "name": "IIS Shortnames",
                    "severity": "LOW",
                    "confidence": "HIGH",
                    "host": str(event.host),
                    "url": normalized_url,
                    "description": description,
                },
                "FINDING",
                event,
                context="{module} detected low {event.type}: IIS shortname enumeration",
            )

            if self.config.get("speculate_magic_urls") and "iis-magic-url" not in event.tags:
                magic_url_bin = f"{normalized_url}bin::$INDEX_ALLOCATION/"
                self.debug(f"making IIS magic URL: {magic_url_bin}")
                magic_url_event = self.make_event(
                    magic_url_bin, "URL", parent=event, tags=["iis-magic-url", "status-403"]
                )
                await self.scan.modules["iis_shortnames"].incoming_event_queue.put(magic_url_event)

            if not self.config.get("detect_only"):
                for detection in detections:
                    safety_counter = safety_counter_obj()

                    method, affirmative_status_code, technique = detection
                    valid_method_confirmed = False

                    if valid_method_confirmed:
                        break
                    confirmed_chars, confirmed_exts = await self.solve_valid_chars(
                        method, normalized_url, affirmative_status_code
                    )

                    if len(confirmed_chars) >= len(valid_chars) - 4:
                        self.debug(
                            f"Detected [{len(confirmed_chars)}] characters (out of {len(valid_chars)}) as valid. This is likely a false positive"
                        )
                        continue

                    if len(confirmed_chars) > 0:
                        valid_method_confirmed = True
                    else:
                        continue

                    self.verbose(f"Confirmed character list: {','.join(confirmed_chars)}")
                    self.verbose(f"Confirmed ext character list: {','.join(confirmed_exts)}")
                    try:
                        file_name_hints = list(
                            set(
                                await self.solve_shortname_recursive(
                                    safety_counter,
                                    method,
                                    normalized_url,
                                    "",
                                    affirmative_status_code,
                                    confirmed_chars,
                                    confirmed_exts,
                                )
                            )
                        )
                    except IISShortnamesError as e:
                        self.warning(f"Aborted Shortname Run for URL [{normalized_url}] due to Error: [{e}]")
                        return

                    file_name_hints = [f"{x}~1" for x in file_name_hints]
                    url_hint_list = []

                    file_name_hints_dedupe = file_name_hints[:]

                    for x in file_name_hints_dedupe:
                        duplicates = await self.duplicate_check(normalized_url, method, x, affirmative_status_code)
                        if duplicates:
                            file_name_hints += duplicates

                    # check for the case of a folder and file with the same filename
                    for d in file_name_hints:
                        if await self.directory_confirm(normalized_url, method, d, affirmative_status_code):
                            self.verbose(f"Confirmed Directory URL_HINT: {d} from node {normalized_url}")
                            url_hint_list.append(d)

                    for y in file_name_hints:
                        try:
                            file_name_extension_hints = await self.solve_shortname_recursive(
                                safety_counter,
                                method,
                                normalized_url,
                                f"{y}.",
                                affirmative_status_code,
                                confirmed_chars,
                                confirmed_exts,
                                extension_mode=True,
                            )
                        except IISShortnamesError as e:
                            self.warning(f"Aborted Shortname Run for URL {normalized_url} due to Error: [{e}]")
                            return

                        for z in file_name_extension_hints:
                            if z.endswith("."):
                                z = z.rstrip(".")
                            self.verbose(f"Found new file URL_HINT: {z} from node {normalized_url}")
                            url_hint_list.append(z)

                    for url_hint in url_hint_list:
                        if "." in url_hint:
                            hint_type = "shortname-endpoint"
                            # Check if it's a ZIP file
                            if url_hint.lower().endswith(".zip"):
                                await self.emit_event(
                                    {
                                        "name": "Possible backup file (zip) in web root",
                                        "host": str(event.host),
                                        "url": event.url,
                                        "description": f"Possible backup file (zip) in web root: {normalized_url}{url_hint}",
                                        "confidence": "MEDIUM",
                                        "severity": "MEDIUM",
                                    },
                                    "FINDING",
                                    event,
                                    context=f"{{module}} discovered possible backup file in web root: {url_hint}",
                                )
                        else:
                            hint_type = "shortname-directory"

                        tags = [hint_type]
                        if "iis-magic-url" in event.tags:
                            tags.append("iis-magic-url")
                        await self.emit_event(
                            f"{normalized_url}/{url_hint}",
                            "URL_HINT",
                            event,
                            tags=tags,
                            context=f"{{module}} enumerated shortnames at {normalized_url} and found {{event.type}}: {url_hint}",
                        )

    async def filter_event(self, event):
        if "dir" in event.tags:
            if self.normalize_url(event.url) not in self.scanned_tracker:
                return True
            return False
        return False
