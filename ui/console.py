"""Clean terminal output and summary reporting for AutoSploit v2."""

from __future__ import annotations

from typing import Iterable

from core.models import CandidateModule, HostTarget, VerificationVerdict


class AnalystConsole:
    """Streams stage updates and renders compact tables without noisy menus."""

    def stream(self, message: str) -> None:
        print(message, flush=True)

    def print_host_summary(self, targets: Iterable[HostTarget]) -> None:
        target_list = list(targets)
        if not target_list:
            self.stream("[INFO] No live targets or open ports recorded.")
            return

        self.stream("\n=== Consolidated Target Intelligence ===")
        for t in target_list:
            os_info = f" | OS: {t.os_name}" if t.os_name else ""
            hn_info = f" ({t.hostname})" if t.hostname else ""
            self.stream(f"Host: {t.ip}{hn_info}{os_info}")
            grouped = t.open_ports_by_family()
            if not grouped:
                reachability_message = {
                    "down": "Nmap reports this host is down.",
                    "no_response": "No response to discovery probes; host may be down, filtered, or blocking probes.",
                }.get(t.reachability, "No open ports were reported.")
                self.stream(f"  - {reachability_message}")
            for family, svcs in grouped.items():
                port_bits = []
                for s in sorted(svcs, key=lambda x: x.port):
                    prod_ver = " ".join(x for x in (s.product, s.version) if x).strip()
                    label = f"{s.port}/{s.protocol}"
                    if prod_ver:
                        label += f" [{prod_ver}]"
                    if s.nse_cves:
                        label += f" ({', '.join(s.nse_cves[:3])})"
                    port_bits.append(label)
                self.stream(f"  - {family.value}: {', '.join(port_bits)}")

    def print_candidates(self, candidates: Iterable[CandidateModule]) -> None:
        cand_list = list(candidates)
        if not cand_list:
            self.stream("[INFO] No candidate modules matched strict criteria.")
            return

        self.stream("\n=== Ranked Exploit Candidates ===")
        self.stream(f"{'SCORE':<7} {'TARGET':<22} {'MODULE':<46} {'CVES'}")
        self.stream("-" * 96)
        for c in cand_list:
            target_str = f"{c.target_ip}:{c.port}/{c.protocol}"
            cves_str = ", ".join(c.matched_cves) if c.matched_cves else "-"
            self.stream(f"{c.score:<7.1f} {target_str:<22} {c.module:<46} {cves_str}")

    def print_verdicts(self, verdicts: Iterable[VerificationVerdict]) -> None:
        verdict_list = list(verdicts)
        if not verdict_list:
            self.stream("[INFO] No verification verdicts produced.")
            return

        self.stream("\n=== Verification Verdicts ===")
        self.stream(f"{'TARGET':<22} {'VERDICT':<22} {'CONF':<8} {'METHOD':<16} {'MODULE'}")
        self.stream("-" * 104)
        for v in verdict_list:
            c = v.candidate
            target_str = f"{c.target_ip}:{c.port}/{c.protocol}"
            self.stream(
                f"{target_str:<22} {v.status.value:<22} {v.confidence:<8} {v.method:<16} {c.module}"
            )
