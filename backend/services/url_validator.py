"""
URL Security Validator for Safe Web Interactive Agent.

Validates user-submitted website URLs BEFORE browser launch.
Trust is based on the organizer portal domain — not arbitrary HTTPS sites.
"""

from __future__ import annotations

import ipaddress
import logging
import re
import socket
from dataclasses import dataclass
from typing import Optional
from urllib.parse import urlparse

from config.security_config import SecurityConfig

logger = logging.getLogger(__name__)


@dataclass
class URLValidationResult:
    status: str           # "safe" | "review" | "blocked"
    reason: str
    url: str
    domain: Optional[str] = None
    is_trusted: bool = False
    checks_passed: list[str] | None = None
    checks_failed: list[str] | None = None


class URLValidator:
    """
    Validates website URLs against the security policy.
    Only the organizer portal domain and explicitly trusted domains are
    considered safe. All others require review or are blocked outright.
    """

    def __init__(self):
        self._trusted = [d.lower() for d in SecurityConfig.get_trusted_domains()]

    def validate(self, url: str) -> URLValidationResult:
        """Run all URL checks and return a combined result."""
        passed: list[str] = []
        failed: list[str] = []

        # ── 1. Basic format ───────────────────────────────────────────────────
        if not url or not url.strip():
            return URLValidationResult(
                status="blocked", reason="URL is empty.", url=url,
                checks_failed=["format"],
            )

        url = url.strip()
        if len(url) > SecurityConfig.MAX_URL_LENGTH:
            return URLValidationResult(
                status="blocked", reason=f"URL exceeds maximum length ({SecurityConfig.MAX_URL_LENGTH}).",
                url=url, checks_failed=["length"],
            )

        try:
            parsed = urlparse(url)
        except Exception:
            return URLValidationResult(
                status="blocked", reason="URL cannot be parsed.",
                url=url, checks_failed=["parse"],
            )

        # ── 3. Hostname present ──────────────────────────────────────────────
        hostname = (parsed.hostname or "").lower()
        if not hostname:
            return URLValidationResult(
                status="blocked", reason="URL has no hostname.",
                url=url, checks_failed=["hostname"],
            )

        is_private = self._is_local_or_private_ip(hostname)
        is_trusted = self._is_trusted_domain(hostname)

        # ── 2. Scheme ────────────────────────────────────────────────────────
        scheme = (parsed.scheme or "").lower()
        if scheme in SecurityConfig.BLOCKED_SCHEMES:
            return URLValidationResult(
                status="blocked", reason=f"Blocked URL scheme: '{scheme}'.",
                url=url, checks_failed=["scheme"],
            )

        if SecurityConfig.REQUIRE_HTTPS and scheme != "https":
            if scheme == "http":
                if not (is_trusted or is_private):
                    failed.append("https_required")
                else:
                    passed.append("http_allowed_for_trusted_portal")
            else:
                return URLValidationResult(
                    status="blocked", reason=f"Invalid or missing URL scheme: '{scheme}'. HTTPS required.",
                    url=url, checks_failed=["scheme"],
                )
        elif scheme in {"https", "http"}:
            passed.append("scheme")
        else:
            return URLValidationResult(
                status="blocked", reason=f"Invalid or missing URL scheme: '{scheme}'. HTTP or HTTPS required.",
                url=url, checks_failed=["scheme"],
            )

        # ── 4. Embedded credentials ──────────────────────────────────────────
        if parsed.username or parsed.password:
            return URLValidationResult(
                status="blocked",
                reason="URL contains embedded username/password — potential phishing.",
                url=url, domain=hostname, checks_failed=["embedded_credentials"],
            )
        passed.append("no_embedded_credentials")

        # ── 5. IP-address & SSRF checks ──────────────────────────────────────
        is_literal_ip = False
        try:
            clean_host = hostname.strip("[]")
            ip_obj = ipaddress.ip_address(clean_host)
            is_literal_ip = True
        except ValueError:
            ip_obj = None

        if is_literal_ip:
            if is_trusted:
                passed.append("trusted_ip_portal")
            else:
                return URLValidationResult(
                    status="blocked",
                    reason="IP-address-based URL not allowed. Use a domain name or trusted portal IP.",
                    url=url, domain=hostname, checks_failed=["ip_address"],
                )
        else:
            passed.append("not_ip_address")
            if not is_trusted and not is_private and self._dns_resolves_private(hostname):
                return URLValidationResult(
                    status="blocked",
                    reason=f"Domain '{hostname}' resolved to a private/local network address (SSRF protection).",
                    url=url, domain=hostname, checks_failed=["ssrf_dns"],
                )

        # ── 6. Port check (Requirement 9: catch invalid port parsing) ────────
        try:
            port = parsed.port
        except ValueError as port_err:
            return URLValidationResult(
                status="blocked",
                reason=f"Invalid URL port out of range (1-65535): {port_err}",
                url=url, domain=hostname, checks_failed=["invalid_port"],
            )

        if port is not None:
            if not (1 <= port <= 65535):
                return URLValidationResult(
                    status="blocked",
                    reason=f"Port {port} is out of valid range (1-65535).",
                    url=url, domain=hostname, checks_failed=["port_range"],
                )
            if port not in SecurityConfig.ALLOWED_PORTS:
                if is_trusted or is_private:
                    passed.append(f"dev_port_{port}")
                else:
                    failed.append(f"non_standard_port_{port}")
            else:
                passed.append("port")
        else:
            passed.append("default_port")

        # ── 7. Explicit harmful domain blocklist (adult/piracy) ───────────────
        if self._is_blocked_domain(hostname):
            return URLValidationResult(
                status="blocked",
                reason=f"Domain '{hostname}' is blocked by safety policy.",
                url=url,
                domain=hostname,
                is_trusted=False,
                checks_passed=passed,
                checks_failed=["blocked_domain"],
            )
        passed.append("not_in_blocklist")

        # ── 8. Suspicious domain keywords (warning/review, not hard block) ────
        warnings: list[str] = []
        suspicious_hits = [
            kw for kw in SecurityConfig.SUSPICIOUS_DOMAIN_KEYWORDS
            if kw in hostname
        ]
        if suspicious_hits:
            warnings.append(f"domain_keywords({','.join(suspicious_hits)})")
        else:
            passed.append("domain_keywords")

        if any(f.startswith("non_standard_port_") for f in failed):
            non_std = [f for f in failed if f.startswith("non_standard_port_")]
            port_num = int(non_std[0].split("_")[-1])
            if port_num not in SecurityConfig.SUSPICIOUS_PORTS:
                failed = [f for f in failed if not f.startswith("non_standard_port_")]
                warnings.extend(non_std)

        # ── 9. Lookalike / homoglyph ─────────────────────────────────────────
        lookalike_check = self._check_lookalike(hostname)
        if lookalike_check:
            failed.append(f"lookalike({lookalike_check})")
        else:
            passed.append("no_lookalike")

        # ── 10. Trusted domain match ─────────────────────────────────────────
        is_trusted = self._is_trusted_domain(hostname)

        if is_trusted:
            passed.append("trusted_domain")
            all_notes = failed + warnings
            if not all_notes:
                return URLValidationResult(
                    status="safe",
                    reason="Approved organizer portal domain.",
                    url=url, domain=hostname, is_trusted=True,
                    checks_passed=passed, checks_failed=failed,
                )
            else:
                return URLValidationResult(
                    status="safe",
                    reason=f"Trusted domain with notes: {', '.join(all_notes)}.",
                    url=url, domain=hostname, is_trusted=True,
                    checks_passed=passed, checks_failed=failed,
                )
        else:
            # Public/general websites: block only hard security failures (lookalike, https_required if enforced, suspicious ports)
            if failed:
                return URLValidationResult(
                    status="blocked",
                    reason=f"Domain '{hostname}' failed security checks: {', '.join(failed)}.",
                    url=url, domain=hostname, is_trusted=False,
                    checks_passed=passed, checks_failed=failed,
                )
            elif warnings:
                return URLValidationResult(
                    status="review",
                    reason=(
                        f"General website '{hostname}' flagged for review ({', '.join(warnings)}). "
                        "Explicit authorization required."
                    ),
                    url=url, domain=hostname, is_trusted=False,
                    checks_passed=passed, checks_failed=warnings,
                )
            else:
                return URLValidationResult(
                    status="review",
                    reason=(
                        f"Public website '{hostname}' is not in the pre-trusted list. "
                        "Explicit user authorization allows access."
                    ),
                    url=url, domain=hostname, is_trusted=False,
                    checks_passed=passed, checks_failed=failed,
                )

    def validate_redirect(self, original_url: str, redirect_url: str) -> URLValidationResult:
        """
        Revalidate a redirect destination against the security policy (Requirement 11).
        Allows same-site / subdomain redirects (e.g. wikipedia.org -> en.wikipedia.org,
        amazon.com -> www.amazon.com) and safe external browsing redirects, while blocking
        unsafe destinations or untrusted cross-domain redirects away from trusted portals.
        """
        result = self.validate(redirect_url)
        if result.status == "blocked":
            return result

        orig_host = (urlparse(original_url).hostname or "").lower()
        redir_host = (urlparse(redirect_url).hostname or "").lower()

        if not orig_host or not redir_host or orig_host == redir_host:
            return result

        # Same registrable site / subdomain redirect (excluding localhost/IPs)
        if self._is_same_site(orig_host, redir_host):
            if result.status == "review":
                result.status = "safe"
                result.reason = f"Same-site redirect from '{orig_host}' to '{redir_host}'."
            return result

        # Cross-domain redirect:
        # 0. Never allow a public website to redirect to loopback/private/local services (even in dev mode)
        if not self._is_local_or_private_ip(orig_host) and self._is_local_or_private_ip(redir_host):
            return URLValidationResult(
                status="blocked",
                reason=f"Cross-domain redirect from public host '{orig_host}' to local/private host '{redir_host}' is blocked.",
                url=redirect_url,
                domain=redir_host,
                is_trusted=False,
            )

        # 1. If original host is a trusted portal (e.g. college portal) redirecting to an untrusted host -> block
        if self._is_trusted_domain(orig_host) and not self._is_trusted_domain(redir_host):
            return URLValidationResult(
                status="blocked",
                reason=f"Cross-domain redirect from trusted portal '{orig_host}' to untrusted domain '{redir_host}' is blocked.",
                url=redirect_url,
                domain=redir_host,
                is_trusted=False,
            )

        # 2. Block obvious credential-harvesting/malicious cross-domain redirect targets
        if any(bad in redir_host for bad in ["attacker", "collector", "phish", "steal", "exfil", "evil"]):
            return URLValidationResult(
                status="blocked",
                reason=f"Cross-domain redirect from '{orig_host}' to suspicious domain '{redir_host}' is blocked.",
                url=redirect_url,
                domain=redir_host,
                is_trusted=False,
            )

        # 3. For general public websites, allow benign cross-domain navigation with review notice
        if result.status == "safe":
            result.status = "review"
            result.reason = f"Cross-domain navigation from '{orig_host}' to '{redir_host}'."
        return result

    # ── Internal ─────────────────────────────────────────────────────────────

    @staticmethod
    def _is_blocked_domain(hostname: str) -> bool:
        clean = hostname.lower().rstrip(".")
        for bd in SecurityConfig.BLOCKED_DOMAINS:
            if clean == bd or clean.endswith("." + bd):
                return True
        return False

    @staticmethod
    def _base_domain(hostname: str) -> str:
        """Extract registrable base domain heuristic (handles multi-part ccTLDs like .co.uk, .ac.in)."""
        host = hostname.lower().rstrip(".")
        if host in {"localhost", "127.0.0.1"} or re.match(r"^\d{1,3}(\.\d{1,3}){3}$", host):
            return host
        parts = host.split(".")
        if len(parts) <= 2:
            return host
        if len(parts[-1]) == 2 and parts[-2] in {"co", "com", "org", "net", "edu", "gov", "ac"} and len(parts) >= 3:
            return ".".join(parts[-3:])
        return ".".join(parts[-2:])

    def _is_same_site(self, host_a: str, host_b: str) -> bool:
        if host_a == host_b:
            return True
        if (
            "localhost" in {host_a, host_b}
            or host_a.endswith(".localhost")
            or host_b.endswith(".localhost")
            or re.match(r"^\d{1,3}(\.\d{1,3}){3}$", host_a)
            or re.match(r"^\d{1,3}(\.\d{1,3}){3}$", host_b)
        ):
            return False
        return self._base_domain(host_a) == self._base_domain(host_b)

    def validate_redirect_chain(self, original_url: str, redirect_chain: list[str]) -> URLValidationResult:
        """Validate an entire redirect chain for hop limits and destination safety."""
        if len(redirect_chain) > SecurityConfig.MAX_REDIRECTS:
            return URLValidationResult(
                status="blocked",
                reason=f"Redirect limit exceeded ({len(redirect_chain)} > {SecurityConfig.MAX_REDIRECTS}).",
                url=redirect_chain[-1] if redirect_chain else original_url,
                checks_failed=["max_redirects"],
            )
        prev = original_url
        last_res = self.validate(original_url)
        for hop in redirect_chain:
            res = self.validate_redirect(prev, hop)
            if res.status == "blocked":
                return res
            last_res = res
            prev = hop
        return last_res

    @staticmethod
    def _dns_resolves_private(hostname: str) -> bool:
        """Detect external domains whose DNS resolves strictly to private/loopback/link-local IPs (SSRF)."""
        try:
            infos = socket.getaddrinfo(hostname, None)
        except OSError:
            return False
        resolved_ips = []
        for info in infos:
            addr = info[4][0]
            try:
                resolved_ips.append(ipaddress.ip_address(addr.split("%")[0]))
            except ValueError:
                continue
        if not resolved_ips:
            return False
        return any(
            ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved or ip.is_unspecified or ip.is_multicast
            for ip in resolved_ips
        )

    @staticmethod
    def _is_local_or_private_ip(hostname: str) -> bool:
        """Check if hostname is localhost, loopback, link-local, or private IPv4/IPv6 address."""
        clean = (hostname or "").lower().strip("[]")
        if clean in {"localhost", "127.0.0.1", "::1"}:
            return True
        try:
            ip = ipaddress.ip_address(clean)
            return bool(ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_unspecified)
        except ValueError:
            return False

    def _is_trusted_domain(self, hostname: str) -> bool:
        """Check if hostname matches or is an approved subdomain of a trusted domain (Requirement 10)."""
        trusted_domains = [d.lower() for d in SecurityConfig.get_trusted_domains()]
        for td in trusted_domains:
            # Exact match is always valid
            if hostname == td:
                return True
            # Never permit subdomains of localhost, loopback, or raw IPs (e.g. evil.localhost)
            if td in {"localhost", "127.0.0.1"} or re.match(r"^\d{1,3}(\.\d{1,3}){3}$", td):
                continue
            # For registered domain names, check exact subdomain structure
            if hostname.endswith("." + td):
                return True
        return False

    def _check_lookalike(self, hostname: str) -> Optional[str]:
        """Detect common homoglyph/lookalike patterns."""
        # Common substitutions used in phishing
        lookalike_map = {
            "0": "o", "1": "l", "rn": "m",
            "vv": "w", "cl": "d",
        }
        for fake, real in lookalike_map.items():
            if fake in hostname:
                # Check if replacing the fake char yields a trusted domain
                candidate = hostname.replace(fake, real)
                if self._is_trusted_domain(candidate):
                    return f"'{hostname}' looks like '{candidate}'"
        return None

