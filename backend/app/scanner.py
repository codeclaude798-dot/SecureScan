from __future__ import annotations

import asyncio
import ipaddress
import socket
import ssl
from datetime import datetime, timezone
from urllib.parse import urlsplit

import aiohttp
from aiohttp.abc import AbstractResolver

SECURITY_HEADERS = {
    "content-security-policy": ("High", "Define a restrictive Content-Security-Policy that matches the application."),
    "strict-transport-security": ("Medium", "Enable HSTS after confirming HTTPS works across the entire site."),
    "x-content-type-options": ("Low", "Set X-Content-Type-Options: nosniff."),
    "referrer-policy": ("Low", "Set a restrictive Referrer-Policy such as strict-origin-when-cross-origin."),
    "permissions-policy": ("Low", "Define a Permissions-Policy for browser capabilities the site actually uses."),
    "cross-origin-opener-policy": ("Informational", "Consider an appropriate Cross-Origin-Opener-Policy."),
    "cross-origin-resource-policy": ("Informational", "Consider an appropriate Cross-Origin-Resource-Policy."),
}

class TargetRejected(ValueError):
    """Target is outside the scanner's safe public-address policy."""

def resolve_public_target(url: str) -> tuple[str, int, list[str]]:
    try:
        parsed = urlsplit(url)
        port = parsed.port
    except ValueError as exc:
        raise TargetRejected("The URL or port is invalid.") from exc
    if parsed.scheme not in {"http", "https"}:
        raise TargetRejected("Only http:// and https:// URLs are supported.")
    if not parsed.hostname or parsed.username is not None or parsed.password is not None:
        raise TargetRejected("Provide a valid URL without embedded credentials.")
    host = parsed.hostname.rstrip(".").lower()
    if not host or host == "localhost" or host.endswith(".localhost"):
        raise TargetRejected("Localhost targets are not allowed.")
    port = port or (443 if parsed.scheme == "https" else 80)
    try:
        literal = ipaddress.ip_address(host)
        addresses = [str(literal)]
    except ValueError:
        try:
            records = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
            addresses = sorted({record[4][0].split("%")[0] for record in records})
        except (socket.gaierror, UnicodeError, OSError) as exc:
            raise TargetRejected("The target hostname could not be resolved.") from exc
    if not addresses:
        raise TargetRejected("The target hostname did not resolve to an address.")
    for address in addresses:
        try:
            ip = ipaddress.ip_address(address)
        except ValueError as exc:
            raise TargetRejected("The target resolved to an invalid address.") from exc
        if not ip.is_global:
            raise TargetRejected("Targets resolving to non-public IP addresses are blocked.")
    return host, port, addresses

class PinnedResolver(AbstractResolver):
    """Resolve only to the public addresses validated before the connection."""
    def __init__(self, addresses: list[str]):
        self.addresses = addresses

    async def resolve(self, host: str, port: int = 0, family: int = socket.AF_INET):
        results = []
        for address in self.addresses:
            ip = ipaddress.ip_address(address)
            results.append({
                "hostname": host, "host": address, "port": port,
                "family": socket.AF_INET6 if ip.version == 6 else socket.AF_INET,
                "proto": 0, "flags": 0,
            })
        return results

    async def close(self):
        return None

def _certificate_details(response: aiohttp.ClientResponse) -> dict | None:
    connection = response.connection
    transport = connection.transport if connection else None
    ssl_object = transport.get_extra_info("ssl_object") if transport else None
    if ssl_object is None:
        return None
    cert = ssl_object.getpeercert()
    if not cert:
        return None

    def dns_names(items):
        return [value for group in items or [] for key, value in group if key == "DNS"][:30]

    not_after = cert.get("notAfter")
    expiry_days = None
    if not_after:
        expiry_days = int((ssl.cert_time_to_seconds(not_after) - datetime.now(timezone.utc).timestamp()) // 86400)
    return {
        "subject": ", ".join("=".join(pair) for group in cert.get("subject", []) for pair in group),
        "issuer": ", ".join("=".join(pair) for group in cert.get("issuer", []) for pair in group),
        "not_before": cert.get("notBefore"),
        "not_after": not_after,
        "days_until_expiry": expiry_days,
        "subject_alt_names": dns_names(cert.get("subjectAltName")),
        "tls_version": ssl_object.version(),
        "cipher": (ssl_object.cipher() or [None])[0],
        "verified": True,
    }

async def assess_url(url: str) -> dict:
    # DNS lookup is moved off the event loop; the validated answers are then pinned.
    host, port, addresses = await asyncio.to_thread(resolve_public_target, url)
    parsed = urlsplit(url)
    findings = []
    resolver = PinnedResolver(addresses)
    connector = aiohttp.TCPConnector(resolver=resolver, use_dns_cache=False, ssl=True, limit=1)
    timeout = aiohttp.ClientTimeout(total=10, connect=5, sock_read=5)
    try:
        async with aiohttp.ClientSession(
            connector=connector, timeout=timeout, trust_env=False,
            headers={"User-Agent": "SecureScan/0.2 (passive defensive assessment)", "Accept": "*/*"},
            auto_decompress=False,
        ) as session:
            async with session.get(url, allow_redirects=False, max_line_size=8190, max_field_size=8190) as response:
                headers = {key.lower(): value for key, value in response.headers.items()}
                certificate = _certificate_details(response) if parsed.scheme == "https" else None
                status_code = response.status
                redirect = response.headers.get("Location")
                # Deliberately do not read the response body.
    finally:
        await connector.close()

    if parsed.scheme != "https":
        findings.append({
            "check": "HTTPS usage", "severity": "High",
            "evidence": "The submitted URL uses HTTP rather than HTTPS.",
            "recommendation": "Serve the site over HTTPS and redirect HTTP requests to HTTPS.",
        })
    for header, (severity, recommendation) in SECURITY_HEADERS.items():
        if header not in headers:
            findings.append({
                "check": f"Missing {header}", "severity": severity,
                "evidence": f"The response did not include the {header} header.",
                "recommendation": recommendation,
            })
    if "server" in headers:
        findings.append({
            "check": "Server banner disclosure", "severity": "Informational",
            "evidence": f"Server response header is: {headers['server'][:160]}",
            "recommendation": "Consider suppressing detailed server version information.",
        })
    if parsed.scheme == "https" and certificate is None:
        findings.append({
            "check": "TLS certificate metadata", "severity": "Informational",
            "evidence": "The TLS connection succeeded, but certificate details were unavailable.",
            "recommendation": "Review the certificate chain and expiry using your hosting provider or a dedicated TLS audit.",
        })
    if certificate and certificate.get("days_until_expiry") is not None:
        days = certificate["days_until_expiry"]
        if days < 0:
            findings.append({
                "check": "TLS certificate expired", "severity": "High",
                "evidence": f"The certificate expired {-days} day(s) ago.",
                "recommendation": "Renew and deploy a valid TLS certificate immediately.",
            })
        elif days <= 30:
            findings.append({
                "check": "TLS certificate nearing expiry", "severity": "Medium",
                "evidence": f"The certificate expires in {days} day(s).",
                "recommendation": "Renew the TLS certificate before its expiry date.",
            })

    return {
        "target": url, "status_code": status_code, "redirect_location": redirect,
        "resolved_addresses": addresses, "tls": certificate,
        "findings_count": len(findings), "findings": findings,
        "scanned_at": datetime.now(timezone.utc).isoformat(),
        "note": "Passive response review only. No response body is downloaded, redirects are not followed, and findings do not prove exploitability.",
    }
