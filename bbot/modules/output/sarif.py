import hashlib
import json
import re
from datetime import datetime, timezone
from urllib.parse import quote

from bbot import __version__
from bbot.core.config.models import BaseModuleConfig, ConfidenceLiteral, Field, SeverityLiteral
from bbot.core.helpers.validators import FINDING_CONFIDENCE_LEVELS, FINDING_SEVERITY_LEVELS
from bbot.modules.output.base import BaseOutputModule

SARIF_SCHEMA_URI = "https://json.schemastore.org/sarif-2.1.0.json"
SARIF_VERSION = "2.1.0"
BBOT_INFORMATION_URI = "https://github.com/blacklanternsecurity/bbot"

SEVERITY_TO_SARIF_LEVEL = {
    "CRITICAL": "error",
    "HIGH": "error",
    "MEDIUM": "warning",
    "LOW": "note",
    "INFO": "note",
}

_RULE_SLUG_RE = re.compile(r"[^a-z0-9]+")
_WINDOWS_DRIVE_RE = re.compile(r"^([A-Za-z]):[\\/](.*)$")


def _slugify(value: str) -> str:
    return _RULE_SLUG_RE.sub("-", value.lower()).strip("-")


def _to_sarif_uri(raw: str, *, is_path: bool) -> str:
    if is_path:
        win_match = _WINDOWS_DRIVE_RE.match(raw)
        if win_match:
            drive, rest = win_match.group(1), win_match.group(2).replace("\\", "/")
            return f"file:///{drive}:/{quote(rest, safe='/')}"
        normalized = raw.replace("\\", "/")
        return quote(normalized, safe="/:@!$&'()*+,;=-._~")
    return quote(raw, safe=":/?#[]@!$&'()*+,;=-._~%")


def _format_utc(dt) -> str | None:
    if dt is None:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    else:
        dt = dt.astimezone(timezone.utc)
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ")


class SARIF(BaseOutputModule):
    watched_events = ["FINDING"]
    meta = {
        "description": "Output FINDING events in SARIF 2.1.0 JSON format",
        "created_date": "2027-01-01",
        "author": "@M47E1",
    }

    class Config(BaseModuleConfig):
        output_file: str = Field("", description="Output to SARIF file")
        min_severity: SeverityLiteral = Field(
            "INFO", description="Only include FINDING events of this severity or higher"
        )
        min_confidence: ConfidenceLiteral = Field(
            "UNKNOWN", description="Only include FINDING events of this confidence or higher"
        )

    accept_dupes = False
    output_filename = "output.sarif"

    async def setup(self):
        self.min_severity = str(self.config.get("min_severity", "INFO")).strip().upper()
        self.min_confidence = str(self.config.get("min_confidence", "UNKNOWN")).strip().upper()
        # Guard the unvalidated programmatic path (Scanner(config=...) skips preset validation)
        if self.min_severity not in FINDING_SEVERITY_LEVELS:
            return (
                False,
                f"Invalid min_severity {self.min_severity!r}; must be one of {', '.join(FINDING_SEVERITY_LEVELS)}",
            )
        if self.min_confidence not in FINDING_CONFIDENCE_LEVELS:
            return (
                False,
                f"Invalid min_confidence {self.min_confidence!r}; must be one of {', '.join(FINDING_CONFIDENCE_LEVELS)}",
            )
        self._min_sev_idx = FINDING_SEVERITY_LEVELS.index(self.min_severity)
        self._min_conf_idx = FINDING_CONFIDENCE_LEVELS.index(self.min_confidence)
        self._rules = {}
        self._rule_key_to_id = {}
        self._rule_id_to_key = {}
        self._results = []
        self._seen_event_ids = set()
        self._prep_output_dir(self.output_filename)
        return True

    async def filter_event(self, event):
        if event.type != "FINDING":
            return False, "event type is not FINDING"
        data = event.data if isinstance(event.data, dict) else {}
        severity = str(data.get("severity", "INFO")).strip().upper()
        confidence = str(data.get("confidence", "UNKNOWN")).strip().upper()
        sev_idx = FINDING_SEVERITY_LEVELS.index(severity) if severity in FINDING_SEVERITY_LEVELS else 0
        conf_idx = FINDING_CONFIDENCE_LEVELS.index(confidence) if confidence in FINDING_CONFIDENCE_LEVELS else 0
        if sev_idx < self._min_sev_idx:
            return False, f"{severity} is below min_severity threshold ({self.min_severity})"
        if conf_idx < self._min_conf_idx:
            return False, f"{confidence} is below min_confidence threshold ({self.min_confidence})"
        return True, ""

    def _get_or_create_rule_id(self, module_name: str, finding_name: str, severity: str) -> str:
        rule_key = (module_name, finding_name)
        rule_id = self._rule_key_to_id.get(rule_key)
        if rule_id is None:
            module_slug = _slugify(module_name) or "unknown"
            if finding_name:
                name_slug = _slugify(finding_name)
                if not name_slug:
                    name_slug = hashlib.sha256(finding_name.encode("utf-8")).hexdigest()[:8]
                    candidate = f"bbot/{module_slug}/{name_slug}"
                elif name_slug != finding_name.lower():
                    # Include a deterministic hash whenever slugification is lossy so
                    # colliding names (e.g. "XSS (1)" vs "XSS: 1") get stable, order-independent IDs.
                    digest = hashlib.sha256(f"{module_name}:{finding_name}".encode("utf-8")).hexdigest()[:8]
                    candidate = f"bbot/{module_slug}/{name_slug}-{digest}"
                else:
                    candidate = f"bbot/{module_slug}/{name_slug}"
            else:
                candidate = f"bbot/{module_slug}"

            rule_id = candidate
            self._rule_key_to_id[rule_key] = rule_id
            self._rule_id_to_key[rule_id] = rule_key

            sarif_level = SEVERITY_TO_SARIF_LEVEL.get(severity, "note")
            rule = {
                "id": rule_id,
                "shortDescription": {"text": finding_name or f"BBOT {module_name} finding"},
                "defaultConfiguration": {"level": sarif_level},
                "properties": {
                    "module": module_name,
                    "severity": severity,
                },
            }
            if finding_name:
                rule["properties"]["finding_name"] = finding_name
            source_mod = self.scan.modules.get(module_name)
            mod_desc = getattr(source_mod, "meta", {}).get("description", "") if source_mod is not None else ""
            if mod_desc:
                rule["fullDescription"] = {"text": str(mod_desc)}
            self._rules[rule_id] = rule
        else:
            # Keep the rule's default severity deterministic by retaining the highest severity seen
            existing_rule = self._rules[rule_id]
            existing_sev = existing_rule["properties"].get("severity", "INFO")
            existing_idx = (
                FINDING_SEVERITY_LEVELS.index(existing_sev) if existing_sev in FINDING_SEVERITY_LEVELS else 0
            )
            new_idx = FINDING_SEVERITY_LEVELS.index(severity) if severity in FINDING_SEVERITY_LEVELS else 0
            if new_idx > existing_idx:
                existing_rule["properties"]["severity"] = severity
                existing_rule["defaultConfiguration"]["level"] = SEVERITY_TO_SARIF_LEVEL.get(severity, "note")

        return rule_id

    def _build_locations(self, event) -> list[dict]:
        data = event.data if isinstance(event.data, dict) else {}
        url = data.get("full_url") or data.get("url")
        if url:
            return [{"physicalLocation": {"artifactLocation": {"uri": _to_sarif_uri(str(url), is_path=False)}}}]

        path = data.get("path")
        if path:
            return [{"physicalLocation": {"artifactLocation": {"uri": _to_sarif_uri(str(path), is_path=True)}}}]

        target = event.netloc or (str(event.host) if event.host else str(data.get("host") or ""))
        if target:
            return [
                {
                    "logicalLocations": [
                        {
                            "name": str(target),
                            "fullyQualifiedName": str(target),
                            "kind": "host",
                        }
                    ]
                }
            ]
        return []

    async def handle_event(self, event):
        event_id = str(event.id)
        if event_id in self._seen_event_ids:
            return
        self._seen_event_ids.add(event_id)

        data = event.data if isinstance(event.data, dict) else {}
        severity = str(data.get("severity", "INFO")).strip().upper()
        confidence = str(data.get("confidence", "UNKNOWN")).strip().upper()
        module_name = str(getattr(event, "module", None) or "unknown")
        finding_name = str(data.get("name") or "").strip()
        description = str(data.get("description") or "").strip() or finding_name or str(event.pretty_string)

        rule_id = self._get_or_create_rule_id(module_name, finding_name, severity)
        level = SEVERITY_TO_SARIF_LEVEL.get(severity, "note")

        properties = {
            "severity": severity,
            "confidence": confidence,
            "module": module_name,
            "tags": sorted(str(t) for t in getattr(event, "tags", ())),
            "discovery_context": str(getattr(event, "discovery_context", "") or ""),
            "scope_description": str(getattr(event, "scope_description", "") or ""),
            "event_id": event_id,
        }
        if finding_name:
            properties["name"] = finding_name
        if event.host:
            properties["host"] = str(event.host)
        if event.netloc:
            properties["netloc"] = str(event.netloc)
        if event.port is not None:
            properties["port"] = event.port
        if data.get("url"):
            properties["url"] = str(data["url"])
        if data.get("full_url"):
            properties["full_url"] = str(data["full_url"])
        if data.get("cves"):
            properties["cves"] = list(data["cves"])
        if data.get("archive_url"):
            properties["archive_url"] = str(data["archive_url"])
        module_sequence = str(getattr(event, "module_sequence", "") or "")
        if module_sequence:
            properties["module_sequence"] = module_sequence
        timestamp = _format_utc(getattr(event, "timestamp", None))
        if timestamp:
            properties["timestamp"] = timestamp

        result = {
            "ruleId": rule_id,
            "level": level,
            "message": {"text": description},
            "partialFingerprints": {"bbotEventId": event_id},
            "properties": properties,
        }
        locations = self._build_locations(event)
        if locations:
            result["locations"] = locations

        self._results.append(result)

    def _build_sarif_log(self) -> dict:
        sorted_rules = [self._rules[rule_id] for rule_id in sorted(self._rules)]
        rule_indices = {rule["id"]: idx for idx, rule in enumerate(sorted_rules)}

        results = []
        for result in self._results:
            entry = dict(result)
            entry["ruleIndex"] = rule_indices[result["ruleId"]]
            results.append(entry)

        scan_status = str(getattr(self.scan, "status", "") or "")
        execution_successful = bool(getattr(self.scan, "_success", True)) and not scan_status.startswith("ABORT")
        invocation = {
            "executionSuccessful": execution_successful,
        }
        start_time = _format_utc(getattr(self.scan, "start_time", None))
        if start_time:
            invocation["startTimeUtc"] = start_time
        invocation["endTimeUtc"] = _format_utc(datetime.now(timezone.utc))

        return {
            "$schema": SARIF_SCHEMA_URI,
            "version": SARIF_VERSION,
            "runs": [
                {
                    "tool": {
                        "driver": {
                            "name": "BBOT",
                            "informationUri": BBOT_INFORMATION_URI,
                            "version": str(__version__),
                            "rules": sorted_rules,
                        }
                    },
                    "invocations": [invocation],
                    "results": results,
                }
            ],
        }

    async def report(self):
        sarif_log = self._build_sarif_log()
        self.helpers.backup_file(self.output_file)
        with open(self.output_file, "w", encoding="utf-8") as f:
            json.dump(sarif_log, f, indent=2, ensure_ascii=False)
            f.write("\n")
        self.info(f"Saved {len(self._results):,} findings to SARIF output {self.output_file}")
