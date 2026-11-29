"""HTTP/HTTPS follow-up selection and bounded response-behavior sampling."""

from __future__ import annotations

import ssl
import urllib.error
import urllib.request

from core.models import AssessmentFinding, AssessmentResult, Clue, CoverageRecord, PortService

from .base import BaseAssessor, service_context


class WebAssessor(BaseAssessor):
    def follow_up_scripts(self, service: PortService) -> list[str]:
        context = service_context(service)
        scripts = ["http-methods"]
        if "wordpress" in context:
            scripts.extend(["http-enum", "http-wordpress-enum"])
        if service.port == 443 or any(token in context for token in ("https", "ssl")):
            scripts.append("ssl-enum-ciphers")
        return list(dict.fromkeys(scripts))

    def vulnerability_scripts(self, service: PortService) -> list[str]:
        context = service_context(service)
        scripts = []
        if "struts" in context:
            scripts.append("http-vuln-cve2017-5638")
        if "drupal" in context:
            scripts.append("http-vuln-cve2014-3704")
        return scripts

    def assess(self, service: PortService) -> AssessmentResult:
        result = super().assess(service)
        context = service_context(service)
        if "wordpress" in context:
            result.findings.append(AssessmentFinding(
                title="WordPress fingerprint observed",
                observed=True,
                severity="informational",
                evidence=[f"Service context: {context[:300]}"],
                uncertainty="Fingerprint may come from passive service evidence.",
            ))
        if service.nse_scripts:
            result.evidence.append(Clue(
                source="nmap_nse",
                kind="web_response_evidence",
                value=f"{len(service.nse_scripts)} HTTP-related NSE output(s)",
                confidence=0.8,
                metadata={"scripts": sorted(service.nse_scripts)},
                observation_type="observed",
            ))
        return result


def sample_http_behavior(
    target_ip: str,
    service: PortService,
    timeout_seconds: float = 3.0,
    origin_url: str = "",
) -> AssessmentResult:
    """Perform at most two bounded HTTP requests and record visibility constraints."""
    scheme = "https" if service.port in (443, 8443, 9443) or "https" in service.service_name.lower() else "http"
    url = origin_url.strip() if origin_url.strip() else f"{scheme}://{target_ip}:{service.port}/"
    result = AssessmentResult()
    responses: list[tuple[int, str, dict[str, str], str]] = []
    ssl_context = ssl.create_default_context()
    ssl_context.check_hostname = False
    ssl_context.verify_mode = ssl.CERT_NONE

    for request_index in range(2):
        request = urllib.request.Request(
            url,
            headers={
                "User-Agent": "AutoSploit-Authorized-Assessment/2.0",
                "Accept": "text/html,*/*",
                "Connection": "close",
            },
            method="GET",
        )
        opener = urllib.request.build_opener(
            urllib.request.HTTPSHandler(context=ssl_context),
        )
        try:
            with opener.open(request, timeout=timeout_seconds) as response:
                body = response.read(65536).decode("utf-8", errors="replace")
                headers = {str(k).lower(): str(v) for k, v in response.headers.items()}
                responses.append((int(response.status), str(response.url), headers, body))
        except urllib.error.HTTPError as exc:
            body = exc.read(65536).decode("utf-8", errors="replace")
            headers = {str(k).lower(): str(v) for k, v in exc.headers.items()}
            responses.append((int(exc.code), str(exc.url or url), headers, body))
        except Exception as exc:
            result.coverage.append(CoverageRecord(
                check="http_response_sampling",
                status="timed_out" if "timed out" in str(exc).lower() else "blocked",
                source="http",
                target=f"{target_ip}:{service.port}",
                service=f"{service.port}/{service.protocol}",
                reason=f"HTTP sample failed: {exc}",
            ))
            break

    if not responses:
        return result

    first_status, first_url, first_headers, first_body = responses[0]
    status_values = sorted({status for status, _, _, _ in responses})
    redirect_locations = [
        str(headers.get("location") or "")
        for _, _, headers, _ in responses
        if headers.get("location")
    ]
    combined = "\n".join(
        "\n".join(headers.values()) + "\n" + body
        for _, _, headers, body in responses
    ).lower()
    visibility_markers = []
    for marker in ("cloudflare", "akamai", "imperva", "incapsula", "sucuri", "modsecurity", "aws.?waf", "big-ip"):
        if marker in combined:
            visibility_markers.append(marker)
    rate_limited = any("429" == str(status) for status in status_values) or "too many requests" in combined or "rate limit" in combined

    result.findings.append(AssessmentFinding(
        title="HTTP response behavior sampled",
        observed=True,
        severity="informational",
        evidence=[
            f"Initial status: {first_status}",
            f"Statuses across samples: {', '.join(map(str, status_values))}",
            f"Final URL: {first_url}",
            f"Redirect locations: {', '.join(dict.fromkeys(redirect_locations)) or 'none'}",
        ],
        uncertainty="Absence of a finding does not prove a route or issue is absent.",
    ))
    if redirect_locations:
        result.evidence.append(Clue(
            source="http_sampling",
            kind="http_redirect",
            value=" | ".join(dict.fromkeys(redirect_locations)),
            confidence=0.9,
            metadata={"status": first_status},
        ))
    if visibility_markers or rate_limited:
        constraint = "Possible WAF/CDN filtering" if visibility_markers else "Possible HTTP rate limiting"
        result.evidence.append(Clue(
            source="http_sampling",
            kind="visibility_constraint",
            value=constraint,
            confidence=0.75,
            metadata={"markers": visibility_markers, "rate_limited": rate_limited},
            observation_type="inferred",
        ))
        result.coverage.append(CoverageRecord(
            check="http_response_sampling",
            status="incomplete",
            source="http",
            target=f"{target_ip}:{service.port}",
            service=f"{service.port}/{service.protocol}",
            reason=f"{constraint} may hide application responses.",
        ))
    else:
        result.coverage.append(CoverageRecord(
            check="http_response_sampling",
            status="completed",
            source="http",
            target=f"{target_ip}:{service.port}",
            service=f"{service.port}/{service.protocol}",
            reason="Two bounded requests completed without detected filtering or rate limiting.",
        ))
    return result
