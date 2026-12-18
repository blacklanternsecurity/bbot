import os
import json
from functools import partial
from bbot.modules.base import BaseModule
from bbot.core.config.models import BaseModuleConfig, Field, VersionStr


class trufflehog(BaseModule):
    watched_events = ["CODE_REPOSITORY", "FILESYSTEM", "HTTP_RESPONSE", "RAW_TEXT"]
    produced_events = ["FINDING"]
    # invasive because verification can log in with a found credential
    flags = ["invasive", "passive", "code-enum"]
    meta = {
        "description": "TruffleHog is a tool for finding credentials",
        "created_date": "2024-03-12",
        "author": "@domwhewell-sage",
    }

    class Config(BaseModuleConfig):
        version: VersionStr = Field("3.100.1", description="trufflehog version")
        config: str = Field("", description="File path or URL to YAML trufflehog config")
        only_verified: bool = Field(
            True, description="Only report credentials that have been verified. Ignored when verify is off"
        )
        verify: bool = Field(
            True,
            description="Check each credential against the service it belongs to, which can mean logging in with it. When off, trufflehog checks no credential and every credential is reported as possible",
        )
        concurrency: int = Field(8, description="Number of concurrent workers")
        collapse_duplicates: bool = Field(
            True,
            description="Report each secret found in HTTP responses once per host, rather than once for every page it appears on",
        )
        deleted_forks: bool = Field(
            False,
            description="Scan for deleted github forks. WARNING: This is SLOW. For a smaller repository, this process can take 20 minutes. For a larger repository, it could take hours.",
        )

    deps_ansible = [
        {
            "name": "Download trufflehog",
            "unarchive": {
                "src": "https://github.com/trufflesecurity/trufflehog/releases/download/v#{BBOT_MODULES_TRUFFLEHOG_VERSION}/trufflehog_#{BBOT_MODULES_TRUFFLEHOG_VERSION}_#{BBOT_OS_PLATFORM}_#{BBOT_CPU_ARCH_GOLANG}.tar.gz",
                "include": "trufflehog",
                "dest": "#{BBOT_TOOLS}",
                "remote_src": True,
            },
        }
    ]

    scope_distance_modifier = 2
    _module_threads = 2

    async def setup_deps(self):
        self.config_file = self.config.get("config", "")
        if self.config_file:
            self.config_file = await self.helpers.wordlist(self.config_file)
        return True

    async def setup(self):
        self.verified = self.config.get("only_verified", True)
        self.verify = self.config.get("verify", True)
        if self.verified and not self.verify:
            # with nothing verified, only_verified would hide every result
            self.warning("only_verified is ignored because verify is off: every credential is reported as possible")
            self.verified = False
        self.concurrency = self.config.get("concurrency", 8)
        self.collapse_duplicates = self.config.get("collapse_duplicates", True)

        self.deleted_forks = self.config.get("deleted_forks", False)
        self.github_token = ""
        if self.deleted_forks:
            self.warning(
                "Deleted forks is enabled. Scanning for deleted forks is slooooooowwwww. For a smaller repository, this process can take 20 minutes. For a larger repository, it could take hours."
            )
            for module_name in ("github", "github_codesearch", "github_org", "git_clone"):
                module_config = self.scan.config.get("modules", {}).get(module_name, {})
                api_key = module_config.get("api_key", "")
                # the other module may hold a list of keys; trufflehog takes one
                if isinstance(api_key, list):
                    api_key = next((k for k in api_key if k), "")
                if api_key:
                    self.github_token = api_key
                    break

            # soft-fail if we don't have a github token as well
            if not self.github_token:
                self.deleted_forks = False
                return None, "A github api_key must be provided to the github modules for deleted forks to be scanned"
        return True

    async def filter_event(self, event):
        if event.type == "CODE_REPOSITORY":
            if self.deleted_forks:
                if "git" not in event.tags:
                    return False, "Module only accepts git CODE_REPOSITORY events"
                if "github" not in event.url:
                    return False, "Module only accepts github CODE_REPOSITORY events"
            else:
                return False, "Deleted forks is not enabled"
        else:
            if "unarchived-folder" in event.tags:
                return False, "Not accepting unarchived-folder events"
        return True

    def _outgoing_dedup_hash(self, event):
        # a secret repeated across a host's pages is one finding, so the page URL is left out.
        # only HTTP responses collapse; a repo, file or document is its own leak
        if self.collapse_duplicates and event.parent.type == "HTTP_RESPONSE":
            return hash(
                (self.name, event.host, event.data["name"], event.data["confidence"], event.data["description"])
            )
        return super()._outgoing_dedup_hash(event)

    async def handle_event(self, event):
        description = ""
        if isinstance(event.data, dict):
            description = event.data.get("description", "")

        path = None
        stdin_data = None
        if event.type == "CODE_REPOSITORY":
            path = event.url
            module = "github-experimental"
        elif event.type == "FILESYSTEM":
            path = event.data["path"]
            if "git" in event.tags:
                module = "git"
            elif "docker" in event.tags:
                module = "docker"
            elif "postman" in event.tags:
                module = "postman"
            else:
                module = "filesystem"
        elif event.type in ("HTTP_RESPONSE", "RAW_TEXT"):
            module = "stdin"
            stdin_data = event.raw_response if event.type == "HTTP_RESPONSE" else event.data

        if event.type == "CODE_REPOSITORY":
            host = event.host
        else:
            host = event.parent.host
        async for (
            decoder_name,
            detector_name,
            raw_result,
            rawv2_result,
            verified,
            source_metadata,
        ) in self.execute_trufflehog(module, path=path, stdin_data=stdin_data):
            verified_str = "Verified" if verified else "Possible"
            confidence = "CONFIRMED" if verified else "MEDIUM"
            data = {
                "name": f"TruffleHog - {detector_name}",
                "description": f"{verified_str} Secret Found. Detector Type: [{detector_name}] Decoder Type: [{decoder_name}] Details: [{source_metadata}]",
            }
            # without a host, FINDING inherits host, url and path from the nearest parent (e.g. a downloaded file)
            if host:
                data["host"] = str(host)
            if event.type == "HTTP_RESPONSE":
                url = event.data.get("url", "")
                if url:
                    data["url"] = url

            data["severity"] = "HIGH"
            data["confidence"] = confidence
            if description:
                data["description"] += f" Description: [{description}]"
            data["description"] += f" Raw result: [{raw_result}]"
            if rawv2_result:
                data["description"] += f" RawV2 result: [{rawv2_result}]"
            await self.emit_event(
                data,
                "FINDING",
                event,
                context=f'{{module}} searched {event.type} using "{module}" method and found {verified_str.lower()} secret ({{event.type}}): {raw_result}',
            )

    async def execute_trufflehog(self, module, path=None, stdin_data=None):
        command = [
            "trufflehog",
            "--json",
            # without this, overseer re-execs the binary and pays Go package init twice
            "--local-dev",
            "--no-update",
        ]
        if self.verified:
            command.append("--only-verified")
        if not self.verify:
            command.append("--no-verification")
        if self.config_file:
            command.append("--config=" + str(self.config_file))
        command.append("--concurrency=" + str(self.concurrency))
        run_kwargs = {}
        if module == "git":
            command.append("git")
            command.append("file://" + path)
        elif module == "docker":
            command.append("docker")
            command.append("--image=file://" + path)
        elif module == "postman":
            command.append("postman")
            command.append("--workspace-paths=" + path)
        elif module == "filesystem":
            command.append("filesystem")
            command.append(path)
        elif module == "stdin":
            command.append("stdin")
        elif module == "github-experimental":
            command.append("github-experimental")
            command.append("--repo=" + path)
            command.append("--object-discovery")
            command.append("--delete-cached-data")
            # in the environment, other local users can't read the token as they can a command line
            run_kwargs["env"] = {**os.environ, "GITHUB_TOKEN": self.github_token}

        if stdin_data is not None:
            run_kwargs["input"] = stdin_data

        stats_file = self.helpers.tempfile_tail(callback=partial(self.log_trufflehog_status, path or module))
        try:
            with open(stats_file, "w") as stats_fh:
                async for line in self.run_process_live(command, stderr=stats_fh, **run_kwargs):
                    try:
                        j = json.loads(line)
                    except json.decoder.JSONDecodeError:
                        self.debug(f"Failed to decode line: {line}")
                        continue

                    decoder_name = j.get("DecoderName", "")

                    detector_name = j.get("DetectorName", "")

                    raw_result = j.get("Raw", "")

                    rawv2_result = j.get("RawV2", "")

                    verified = j.get("Verified", False)

                    source_metadata = j.get("SourceMetadata", {})

                    yield (decoder_name, detector_name, raw_result, rawv2_result, verified, source_metadata)
        finally:
            stats_file.unlink(missing_ok=True)

    def log_trufflehog_status(self, target, line):
        try:
            line = json.loads(line)
        except Exception:
            self.info(str(line))
            return
        message = line.get("msg", "")
        ts = line.get("ts", "")
        status = f"Message: {message} | Timestamp: {ts}"
        self.verbose(f"Current scan target: {target}")
        self.verbose(status)
