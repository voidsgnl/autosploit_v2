"""Optional adapter for cve-bin-tool's locally cached vulnerability data."""

from __future__ import annotations

import csv
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any, Iterable


CVE_ID_RE = re.compile(r"^CVE-\d{4}-\d{4,7}$", re.IGNORECASE)


class CveBinToolClient:
    """Update and query cve-bin-tool's local CVE database through its CLI."""

    def __init__(
        self,
        binary: str = "cve-bin-tool",
        update_timeout: int = 1800,
        lookup_timeout: int = 300,
    ) -> None:
        self.binary = binary
        self.update_timeout = update_timeout
        self.lookup_timeout = lookup_timeout

    @staticmethod
    def _environment() -> dict[str, str]:
        environment = os.environ.copy()
        if environment.get("XDG_CACHE_HOME"):
            return environment
        if hasattr(os, "geteuid") and os.geteuid() == 0:
            sudo_user = environment.get("SUDO_USER")
            if sudo_user and sudo_user != "root":
                try:
                    import pwd

                    environment["XDG_CACHE_HOME"] = str(
                        Path(pwd.getpwnam(sudo_user).pw_dir) / ".cache"
                    )
                except (ImportError, KeyError):
                    pass
        return environment

    def local_database_ready(self) -> bool:
        """Return whether cve-bin-tool's local cache has been initialized."""
        environment = self._environment()
        cache_home = Path(
            environment.get("XDG_CACHE_HOME") or Path.home() / ".cache"
        )
        database_path = cache_home / "cve-bin-tool" / "cve.db"
        return database_path.is_file() and database_path.stat().st_size > 0

    def _executable(self) -> str:
        executable = shutil.which(self.binary)
        if not executable and self.binary == "cve-bin-tool":
            sibling = Path(sys.executable).with_name(self.binary)
            if sibling.is_file():
                executable = str(sibling)
        if not executable:
            raise FileNotFoundError(
                f"cve-bin-tool executable not found: {self.binary}"
            )
        return executable

    def update_database(self) -> str:
        """Refresh cve-bin-tool's local vulnerability feeds."""
        if (
            hasattr(os, "geteuid")
            and os.geteuid() == 0
            and os.environ.get("SUDO_USER")
            and os.environ["SUDO_USER"] != "root"
        ):
            raise PermissionError(
                "Run --update-cve-db without sudo so its local database remains user-owned."
            )
        result = subprocess.run(
            [self._executable(), "--update", "now", "--quiet"],
            capture_output=True,
            text=True,
            timeout=self.update_timeout,
            check=False,
            env=self._environment(),
        )
        if result.returncode != 0:
            detail = (result.stderr or result.stdout).strip()
            raise RuntimeError(
                "cve-bin-tool database update failed"
                + (f": {detail[-1000:]}" if detail else f" (exit {result.returncode})")
            )
        return (result.stdout or result.stderr).strip() or "Local CVE data updated."

    def lookup_components(
        self,
        components: Iterable[tuple[str, str, str]],
    ) -> list[dict[str, Any]]:
        """Query precise vendor/product/version triples against the local cache."""
        unique_components = list(dict.fromkeys(
            (vendor.strip(), product.strip(), version.strip())
            for vendor, product, version in components
            if vendor.strip() and product.strip() and version.strip()
            and vendor.strip() not in {"*", "-"}
            and product.strip() not in {"*", "-"}
            and version.strip() not in {"*", "-"}
        ))
        if not unique_components:
            return []

        executable = self._executable()
        with tempfile.TemporaryDirectory(prefix="autosploit-cve-bin-tool-") as workdir:
            input_path = Path(workdir) / "components.csv"
            output_path = Path(workdir) / "findings.json"
            with input_path.open("w", encoding="utf-8", newline="") as csv_file:
                writer = csv.writer(csv_file)
                writer.writerow(("vendor", "product", "version"))
                writer.writerows(unique_components)

            result = subprocess.run(
                [
                    executable,
                    "--offline",
                    "--input-file", str(input_path),
                    "--format", "json",
                    "--output-file", str(output_path),
                    "--detailed",
                    "--quiet",
                ],
                capture_output=True,
                text=True,
                timeout=self.lookup_timeout,
                check=False,
                env=self._environment(),
            )
            if result.returncode != 0:
                detail = (result.stderr or result.stdout).strip()
                raise RuntimeError(
                    "cve-bin-tool local lookup failed"
                    + (f": {detail[-1000:]}" if detail else f" (exit {result.returncode})")
                )
            try:
                payload = json.loads(output_path.read_text(encoding="utf-8"))
            except (OSError, ValueError) as exc:
                raise RuntimeError(
                    "cve-bin-tool did not produce valid JSON output"
                ) from exc

        if not isinstance(payload, list):
            raise RuntimeError("cve-bin-tool returned an unexpected JSON shape")

        known_components = {
            tuple(part.lower() for part in component)
            for component in unique_components
        }
        findings = []
        for item in payload:
            if not isinstance(item, dict):
                continue
            cve_id = str(item.get("cve_number") or "").upper()
            component = tuple(
                str(item.get(key) or "").strip().lower()
                for key in ("vendor", "product", "version")
            )
            remarks = re.sub(
                r"[^a-z]",
                "",
                str(item.get("remarks") or "").lower(),
            )
            if (
                not CVE_ID_RE.fullmatch(cve_id)
                or component not in known_components
                or remarks in {"falsepositive", "notaffected", "mitigated"}
            ):
                continue
            findings.append({
                "vendor": str(item.get("vendor") or ""),
                "product": str(item.get("product") or ""),
                "version": str(item.get("version") or ""),
                "cve_id": cve_id,
                "severity": str(item.get("severity") or "unknown"),
                "score": str(item.get("score") or ""),
                "source": str(item.get("source") or "cve-bin-tool"),
                "description": str(item.get("description") or ""),
            })
        return findings
