"""NVD 2.0 CVE/CPE lookup client with local disk caching for AutoSploit v2."""

from __future__ import annotations

import hashlib
import json
import os
import re
import time
from pathlib import Path
from typing import Any

import requests


NVD_CVE_API_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
CVE_ID_RE = re.compile(r"^CVE-\d{4}-\d{4,7}$", re.IGNORECASE)


class NvdClient:
    """Queries NVD 2.0 CVE records with TTL-based local caching."""

    def __init__(
        self,
        api_key: str = "",
        cache_dir: str | Path | None = None,
        cache_ttl_hours: int = 24,
        timeout: int = 20,
        session: requests.Session | None = None,
    ) -> None:
        self.api_key = (api_key or os.environ.get("NVD_API_KEY", "")).strip()
        default_cache = Path(
            os.environ.get("XDG_CACHE_HOME", Path.home() / ".cache")
        ) / "autosploit_v2" / "nvd"
        self.cache_dir = Path(cache_dir) if cache_dir else default_cache
        self.cache_ttl_seconds = max(0, int(cache_ttl_hours)) * 3600
        self.timeout = timeout
        self.session = session or requests.Session()
        self._last_request_at: float = 0.0
        self.last_error = ""

    def _headers(self) -> dict[str, str]:
        headers = {"Accept": "application/json"}
        if self.api_key:
            headers["apiKey"] = self.api_key
        return headers

    def _throttle(self) -> None:
        """Respect NVD rate limits (shorter interval when API key is configured)."""
        min_interval = 0.65 if self.api_key else 6.0
        elapsed = time.monotonic() - self._last_request_at
        if elapsed < min_interval:
            time.sleep(min_interval - elapsed)
        self._last_request_at = time.monotonic()

    def _cache_file_for_key(self, cache_key: str) -> Path:
        digest = hashlib.sha256(cache_key.encode("utf-8")).hexdigest()
        return self.cache_dir / f"{digest}.json"

    def _read_cache(self, cache_key: str) -> dict[str, Any] | None:
        if self.cache_ttl_seconds <= 0:
            return None
        path = self._cache_file_for_key(cache_key)
        if not path.is_file():
            return None
        try:
            age = time.time() - path.stat().st_mtime
            if age > self.cache_ttl_seconds:
                return None
            data = json.loads(path.read_text(encoding="utf-8"))
            return data if isinstance(data, dict) else None
        except (OSError, ValueError):
            return None

    def _write_cache(self, cache_key: str, payload: dict[str, Any]) -> None:
        try:
            self.cache_dir.mkdir(parents=True, exist_ok=True)
            path = self._cache_file_for_key(cache_key)
            path.write_text(json.dumps(payload, indent=2), encoding="utf-8")
        except OSError:
            pass

    @staticmethod
    def normalize_cpe_name(cpe: str) -> str:
        """Convert a precise CPE 2.2 URI or CPE 2.3 name to NVD query form."""
        value = str(cpe or "").strip()
        components: list[str]
        if value.startswith("cpe:2.3:"):
            components = value.split(":")[2:]
        elif value.startswith("cpe:/"):
            components = value[5:].split(":")
            components.extend(["*"] * (11 - len(components)))
        else:
            return ""
        if len(components) != 11:
            return ""
        part, vendor, product, version = components[:4]
        if part not in {"a", "o", "h"} or any(
            item in {"", "*", "-"} for item in (vendor, product, version)
        ):
            return ""
        return "cpe:2.3:" + ":".join(components)

    def get_cves_for_cpe(self, cpe: str) -> dict[str, dict[str, Any]]:
        """Find NVD CVEs whose vulnerable CPE criteria match a precise product CPE."""
        cpe_name = self.normalize_cpe_name(cpe)
        if not cpe_name:
            return {}
        cache_key = f"cpe:{cpe_name}"
        cached = self._read_cache(cache_key)
        if cached is not None and isinstance(cached.get("records"), dict):
            return cached["records"]

        records: dict[str, dict[str, Any]] = {}
        self.last_error = ""
        start_index = 0
        page_size = 2000
        total_results = 1
        while start_index < total_results:
            self._throttle()
            try:
                resp = self.session.get(
                    NVD_CVE_API_URL,
                    params={
                        "cpeName": cpe_name,
                        "resultsPerPage": page_size,
                        "startIndex": start_index,
                    },
                    headers=self._headers(),
                    timeout=self.timeout,
                )
                if resp.status_code != 200:
                    self.last_error = f"NVD CVE API returned HTTP {resp.status_code} for CPE lookup"
                    break
                payload = resp.json()
            except (requests.RequestException, ValueError):
                self.last_error = "NVD CVE API request failed during CPE lookup"
                break
            if not isinstance(payload, dict):
                self.last_error = "NVD CVE API returned an unexpected response during CPE lookup"
                break
            vulnerabilities = payload.get("vulnerabilities") or []
            if not isinstance(vulnerabilities, list):
                break
            try:
                total_results = int(payload.get("totalResults", len(vulnerabilities)))
            except (TypeError, ValueError):
                total_results = len(vulnerabilities)
            for item in vulnerabilities:
                if not isinstance(item, dict):
                    continue
                parsed = self._parse_cve_item(item)
                cve_id = parsed.get("cve_id", "")
                if cve_id and parsed.get("cpes"):
                    records[cve_id] = parsed
            if not vulnerabilities:
                break
            start_index += len(vulnerabilities)

        self._write_cache(cache_key, {"records": records})
        return records

    @staticmethod
    def _parse_cve_item(item: dict[str, Any]) -> dict[str, Any]:
        cve_obj = item.get("cve") or {}
        cve_id = str(cve_obj.get("id") or "").upper()

        descriptions = cve_obj.get("descriptions") or []
        description = ""
        for entry in descriptions:
            if isinstance(entry, dict) and entry.get("lang") == "en":
                description = str(entry.get("value") or "").strip()
                break
        if not description and descriptions and isinstance(descriptions[0], dict):
            description = str(descriptions[0].get("value") or "").strip()

        cpes: list[str] = []
        version_ranges: list[dict[str, Any]] = []
        for config in cve_obj.get("configurations") or []:
            if not isinstance(config, dict):
                continue
            pending_nodes = list(config.get("nodes") or [])
            while pending_nodes:
                node = pending_nodes.pop()
                if not isinstance(node, dict):
                    continue
                pending_nodes.extend(node.get("children") or [])
                for match in node.get("cpeMatch") or []:
                    if not isinstance(match, dict) or not match.get("vulnerable", True):
                        continue
                    criteria = str(match.get("criteria") or "").strip()
                    if criteria and criteria not in cpes:
                        cpes.append(criteria)
                    bounds = {
                        k: match[k]
                        for k in (
                            "criteria",
                            "versionStartIncluding",
                            "versionStartExcluding",
                            "versionEndIncluding",
                            "versionEndExcluding",
                        )
                        if match.get(k) is not None
                    }
                    if len(bounds) > 1:
                        version_ranges.append(bounds)

        cwes: list[str] = []
        for weakness in cve_obj.get("weaknesses") or []:
            if not isinstance(weakness, dict):
                continue
            for desc in weakness.get("description") or []:
                if isinstance(desc, dict) and desc.get("value"):
                    val = str(desc["value"]).strip()
                    if val not in cwes:
                        cwes.append(val)

        return {
            "cve_id": cve_id,
            "description": description,
            "cpes": cpes,
            "version_ranges": version_ranges,
            "cwes": cwes,
        }

    def get_cve(self, cve_id: str) -> dict[str, Any] | None:
        """Fetch and normalize a single CVE record from NVD 2.0."""
        normalized = (cve_id or "").upper().strip()
        if not CVE_ID_RE.fullmatch(normalized):
            return None

        cache_key = f"cve:{normalized}"
        cached = self._read_cache(cache_key)
        if cached is not None:
            return cached

        self._throttle()
        try:
            resp = self.session.get(
                NVD_CVE_API_URL,
                params={"cveId": normalized},
                headers=self._headers(),
                timeout=self.timeout,
            )
            if resp.status_code != 200:
                self.last_error = f"NVD CVE API returned HTTP {resp.status_code} for {normalized}"
                return None
            payload = resp.json()
            if not isinstance(payload, dict):
                self.last_error = f"NVD CVE API returned an unexpected response for {normalized}"
                return None
            vulns = payload.get("vulnerabilities") or []
            if not vulns or not isinstance(vulns[0], dict):
                return None
            parsed = self._parse_cve_item(vulns[0])
            self._write_cache(cache_key, parsed)
            return parsed
        except (requests.RequestException, ValueError):
            self.last_error = f"NVD CVE API request failed for {normalized}"
            return None

    def get_cves_bulk(self, cve_ids: list[str]) -> dict[str, dict[str, Any]]:
        """Lookup multiple CVEs and return a mapping of CVE ID -> normalized record."""
        results: dict[str, dict[str, Any]] = {}
        seen: set[str] = set()
        for raw in cve_ids:
            cve_id = (raw or "").upper().strip()
            if not cve_id or cve_id in seen:
                continue
            seen.add(cve_id)
            record = self.get_cve(cve_id)
            if record:
                results[cve_id] = record
        return results
