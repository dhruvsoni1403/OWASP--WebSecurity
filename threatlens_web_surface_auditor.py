#!/usr/bin/env python3
"""
ThreatLens Web & Surface Auditor (Zero-Dependency Standalone Edition)
====================================================================
Derived from ThreatLens 2.0 (MIT License — Founder: Dhruv Patadia).
Pure Python 3 standard library defensive assessment tool requiring zero pip packages.

Capabilities:
  1. SSRF & Ethical Guardrails: Blocks link-local / cloud metadata (169.254.0.0/16),
     0.0.0.0, multicast, and embedded URL credentials; requires explicit --authorized
     for non-loopback targets; runs strictly read-only/non-destructive checks.
  2. TLS Certificate & Cipher Audit: Validates certificate chain, expiry countdown,
     negotiated protocol/cipher, SANs, and tests for deprecated TLS 1.0 / 1.1 support.
  3. OWASP HTTP Security Header & Cookie Audit: Inspects CSP, HSTS, X-Content-Type-Options,
     X-Frame-Options / frame-ancestors, Referrer-Policy, Permissions-Policy, CORS
     wildcard/reflection with credentials, OPTIONS unsafe methods, and Set-Cookie flags.
  4. JS Bundle & Attack Surface Hygiene ("Web JADX"): Discovers same-origin scripts,
     checks for exposed .js.map source maps, fingerprints outdated JS libraries (jQuery,
     Lodash, AngularJS, Bootstrap, DOMPurify), detects hardcoded secrets (always masked),
     and probes defensive hygiene endpoints with SPA Soft-404 suppression.
  5. Automated Reports: Generates terminal tables, JSON reports (--json), and inert
     Markdown reports (--md) mapped to CWE and OWASP Top 10:2025.

Usage Examples:
  python threatlens_web_surface_auditor.py --self-test
  python threatlens_web_surface_auditor.py http://127.0.0.1:3000
  python threatlens_web_surface_auditor.py https://staging.example.com --authorized --md audit.md --json audit.json
"""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
import http.client
import ipaddress
import json
from pathlib import Path
import re
import socket
import ssl
import sys
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urljoin, urlparse

MAX_BODY_BYTES = 1_500_000
REQUEST_TIMEOUT = 6.0

STATIC_ASSET_EXT_RE = re.compile(
    r"\.(?:png|jpe?g|gif|webp|avif|ico|svg|woff2?|ttf|eot|otf|mp4|webm|mp3|wav|css)(?:$|\?)",
    re.I,
)
SCRIPT_SRC_RE = re.compile(r"""<script\b[^>]*\bsrc\s*=\s*["']([^"']+)["']""", re.I)
SOURCEMAP_COMMENT_RE = re.compile(r"//[#@]\s*sourceMappingURL=([^\s]+)")
FORM_RE = re.compile(r"<form\b([^>]*)>([\s\S]*?)</form>", re.I)
ENDPOINT_PATH_RE = re.compile(r"""["']((?:/api|/v[1-9]|/graphql|/admin|/auth|/oauth|/internal)[^"'\s<>]{1,120})["']""")

DEBUG_TRACE_PATTERNS = (
    "traceback (most recent call last)",
    "django.core.exceptions",
    "whoops! there was an error",
    "sqlstate[",
    "werkzeug debugger",
    "referenceerror:",
    "syntaxerror:",
)

HYGIENE_PATHS = (
    "/.well-known/security.txt",
    "/robots.txt",
    "/sitemap.xml",
    "/.well-known/assetlinks.json",
    "/openapi.json",
    "/swagger.json",
    "/v3/api-docs",
    "/actuator/health",
    "/.git/HEAD",
    "/.env",
)

SECRET_RULES = (
    ("SECRET-AWS", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"), "AWS Access Key Exposed in Client Bundle", "Critical", "CWE-798"),
    ("SECRET-PRIVKEY", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----"), "Private Key Material Exposed", "Critical", "CWE-321"),
    ("SECRET-GITHUB", re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b"), "GitHub Personal Token Exposed", "Critical", "CWE-798"),
    ("SECRET-STRIPE", re.compile(r"\bsk_live_[0-9a-zA-Z]{16,}\b"), "Stripe Live Secret Key Exposed", "Critical", "CWE-798"),
    ("SECRET-SLACK", re.compile(r"\bxox[baprs]-[0-9A-Za-z-]{16,}\b"), "Slack Token Exposed", "High", "CWE-798"),
    ("SECRET-JWT", re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"), "Embedded JWT Found in Client Asset", "Medium", "CWE-798"),
    ("SECRET-GOOGLE-API", re.compile(r"\bAIza[0-9A-Za-z\-_]{35}\b"), "Google API Key Exposed in Client Code", "Medium", "CWE-798"),
)

JS_LIB_SIGNATURES = (
    ("jQuery", re.compile(r"jQuery\s+(?:JavaScript Library\s+)?v?([0-9]+\.[0-9]+\.[0-9]+)", re.I), re.compile(r"jquery[-.]([0-9]+\.[0-9]+\.[0-9]+)", re.I), (3, 5, 0), "CVE-2020-11022", "Medium"),
    ("Lodash", re.compile(r"Lodash\s+([0-9]+\.[0-9]+\.[0-9]+)", re.I), re.compile(r"lodash[-.]([0-9]+\.[0-9]+\.[0-9]+)", re.I), (4, 17, 21), "CVE-2021-23337", "High"),
    ("AngularJS (1.x EOL)", re.compile(r"AngularJS\s+v([0-9]+\.[0-9]+\.[0-9]+)", re.I), re.compile(r"angular(?:\.min)?\.js[^\s]*?([0-9]+\.[0-9]+\.[0-9]+)", re.I), (1, 9, 99), "CVE-2022-25869", "High"),
    ("Bootstrap JS", re.compile(r"Bootstrap\s+v([0-9]+\.[0-9]+\.[0-9]+)", re.I), re.compile(r"bootstrap[-.]([0-9]+\.[0-9]+\.[0-9]+)", re.I), (4, 3, 1), "CVE-2019-8331", "Medium"),
    ("DOMPurify", re.compile(r"DOMPurify\s+([0-9]+\.[0-9]+\.[0-9]+)", re.I), re.compile(r"dompurify[-.]([0-9]+\.[0-9]+\.[0-9]+)", re.I), (2, 5, 6), "CVE-2024-45801", "Medium"),
)

SEVERITY_RANK = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3, "Informational": 4}
SEVERITY_WEIGHT = {"Critical": 25, "High": 15, "Medium": 7, "Low": 2, "Informational": 0}


def mask_secret(val: str, prefix: int = 4, suffix: int = 2) -> str:
    s = str(val or "")
    if len(s) <= prefix + suffix + 3:
        return "***REDACTED***"
    return f"{s[:prefix]}***{s[-suffix:]}"


def redact_sensitive(text: str) -> str:
    out = str(text or "")
    for _, rx, _, _, _ in SECRET_RULES:
        out = rx.sub(lambda m: mask_secret(m.group(0)), out)
    out = re.sub(r"(Bearer\s+)[A-Za-z0-9._~+/=-]{12,}", r"\1[REDACTED_BEARER]", out, flags=re.I)
    return out


def validate_and_resolve_url(raw_url: str) -> dict:
    clean = (raw_url or "").strip()
    if not clean:
        raise ValueError("Target URL is required.")
    if "://" not in clean:
        clean = f"https://{clean}"
    parsed = urlparse(clean)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise ValueError("Only valid http:// and https:// URLs are supported.")
    if parsed.username or parsed.password:
        raise ValueError("Embedded URL credentials are blocked for security.")

    host = parsed.hostname.lower()
    if host == "metadata.google.internal" or host.startswith("169.254."):
        raise ValueError(f"Blocked SSRF cloud-metadata/link-local host: {host}")

    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    try:
        ip_obj = ipaddress.ip_address(host)
        if ip_obj.version != 4:
            raise ValueError("Only IPv4 addresses and DNS hostnames are supported.")
        ips = [str(ip_obj)]
    except ValueError as exc:
        if "Only IPv4" in str(exc):
            raise
        try:
            infos = socket.getaddrinfo(host, port, family=socket.AF_INET, type=socket.SOCK_STREAM)
            ips = sorted({row[4][0] for row in infos if row[4]})
        except socket.gaierror as dns_err:
            raise ValueError(f"Could not resolve hostname '{host}': {dns_err}") from dns_err
        if not ips:
            raise ValueError(f"No IPv4 address resolved for '{host}'.")

    primary_ip = ipaddress.IPv4Address(ips[0])
    if primary_ip.is_link_local or primary_ip.is_unspecified or primary_ip.is_multicast:
        raise ValueError(f"Blocked reserved/link-local IP target: {primary_ip}")

    is_local = primary_ip.is_loopback or primary_ip.is_private
    return {
        "url": parsed.geturl(),
        "scheme": parsed.scheme,
        "hostname": host,
        "port": port,
        "base_path": parsed.path or "/",
        "ip": str(primary_ip),
        "ips": ips,
        "is_local": is_local,
    }


def _http_exchange(ip: str, hostname: str, port: int, scheme: str, method: str, path: str, extra_headers: dict | None = None, max_bytes: int = MAX_BODY_BYTES) -> dict:
    conn_cls = http.client.HTTPSConnection if scheme == "https" else http.client.HTTPConnection
    kwargs: dict = {"timeout": REQUEST_TIMEOUT}
    if scheme == "https":
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        kwargs["context"] = ctx

    hdrs = {
        "Host": f"{hostname}:{port}" if (scheme == "http" and port != 80) or (scheme == "https" and port != 443) else hostname,
        "User-Agent": "ThreatLens-Portfolio-Auditor/2.0",
        "Accept": "text/html,application/json,*/*",
        "Connection": "close",
    }
    if extra_headers:
        hdrs.update(extra_headers)

    conn = conn_cls(ip, port, **kwargs)
    try:
        conn.request(method, path, headers=hdrs)
        resp = conn.getresponse()
        raw_hdrs = resp.getheaders()
        hdr_map: dict[str, str] = {}
        set_cookies: list[str] = []
        for k, v in raw_hdrs:
            kl = k.lower()
            if kl == "set-cookie":
                set_cookies.append(v)
            elif kl in ("authorization", "proxy-authorization", "x-api-key"):
                hdr_map[kl] = "[REDACTED]"
            else:
                hdr_map[kl] = f"{hdr_map[kl]}, {v}" if kl in hdr_map else v
        body_bytes = b"" if method == "HEAD" else resp.read(max_bytes)
        return {
            "status": resp.status,
            "headers": hdr_map,
            "set_cookies": set_cookies,
            "body": body_bytes.decode("utf-8", errors="replace"),
        }
    finally:
        conn.close()


def _parse_ver_tuple(ver: str) -> tuple[int, ...]:
    nums = [int(p) for p in re.findall(r"\d+", ver)[:3]]
    while len(nums) < 3:
        nums.append(0)
    return tuple(nums)


def audit_tls(target: dict) -> tuple[dict, list[dict]]:
    findings: list[dict] = []
    if target["scheme"] != "https":
        findings.append({
            "ruleId": "WEB-PLAINTEXT-HTTP",
            "title": "Target Assessed Over Unencrypted HTTP",
            "severity": "High",
            "cwe": "CWE-319",
            "owasp": "A02:2025",
            "evidence": f"Assessed URL {target['url']} uses plaintext HTTP.",
            "remediation": "Serve application exclusively over HTTPS with TLS 1.2/1.3 and HTTP -> HTTPS 301 redirects.",
        })
        return {"available": False, "reason": "Target scheme is HTTP."}, findings

    tls_info: dict = {"available": False}
    ctx = ssl.create_default_context()
    try:
        with socket.create_connection((target["ip"], target["port"]), timeout=REQUEST_TIMEOUT) as raw:
            with ctx.wrap_socket(raw, server_hostname=target["hostname"]) as sock:
                cert = sock.getpeercert()
                cipher = sock.cipher()
                proto = sock.version()
                not_after = cert.get("notAfter", "")
                days_left = None
                if not_after:
                    dt = datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
                    days_left = (dt - datetime.now(timezone.utc)).days
                subject = dict(x[0] for x in cert.get("subject", ()))
                issuer = dict(x[0] for x in cert.get("issuer", ()))
                sans = [v for t, v in cert.get("subjectAltName", ()) if t == "DNS"][:15]
                tls_info = {
                    "available": True,
                    "verified": True,
                    "protocol": proto,
                    "cipher": cipher[0] if cipher else "",
                    "bits": cipher[2] if cipher else None,
                    "subject_cn": subject.get("commonName", ""),
                    "issuer": issuer.get("organizationName", issuer.get("commonName", "")),
                    "days_remaining": days_left,
                    "sans": sans,
                }
                if proto in ("TLSv1", "TLSv1.1", "SSLv3"):
                    findings.append({
                        "ruleId": "TLS-DEPRECATED-PROTO",
                        "title": f"Deprecated TLS Protocol Negotiated ({proto})",
                        "severity": "High",
                        "cwe": "CWE-326",
                        "owasp": "A02:2025",
                        "evidence": f"Negotiated {proto} ({tls_info['cipher']})",
                        "remediation": "Disable TLS 1.0/1.1 and enforce TLS 1.2 and TLS 1.3.",
                    })
                if days_left is not None and days_left < 30:
                    findings.append({
                        "ruleId": "TLS-CERT-EXPIRING",
                        "title": f"TLS Certificate Expires Soon ({days_left} days left)",
                        "severity": "High" if days_left <= 0 else "Medium",
                        "cwe": "CWE-298",
                        "owasp": "A02:2025",
                        "evidence": f"notAfter: {not_after}",
                        "remediation": "Renew and automate TLS certificate renewal (e.g., ACME).",
                    })
    except ssl.SSLCertVerificationError as exc:
        tls_info = {"available": True, "verified": False, "error": str(exc)}
        findings.append({
            "ruleId": "TLS-CERT-INVALID",
            "title": "TLS Certificate Validation Failed",
            "severity": "High",
            "cwe": "CWE-295",
            "owasp": "A02:2025",
            "evidence": str(exc),
            "remediation": "Deploy a valid CA-signed certificate matching the host SANs.",
        })
    except OSError as exc:
        tls_info = {"available": False, "error": str(exc)}

    # Check if server still accepts legacy TLS 1.0 / 1.1 handshakes
    for label, tls_ver in (("TLSv1.0", getattr(ssl.TLSVersion, "TLSv1", None)), ("TLSv1.1", getattr(ssl.TLSVersion, "TLSv1_1", None))):
        if tls_ver is None:
            continue
        try:
            lctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            lctx.check_hostname = False
            lctx.verify_mode = ssl.CERT_NONE
            lctx.minimum_version = tls_ver
            lctx.maximum_version = tls_ver
            with socket.create_connection((target["ip"], target["port"]), timeout=3.0) as raw:
                with lctx.wrap_socket(raw, server_hostname=target["hostname"]) as sock:
                    findings.append({
                        "ruleId": "ACT-TLS-LEGACY-ACCEPTED",
                        "title": f"Server Accepts Deprecated {label}",
                        "severity": "High",
                        "cwe": "CWE-326",
                        "owasp": "A02:2025",
                        "evidence": f"Handshake accepted with {sock.version() or label}.",
                        "remediation": "Disable TLS 1.0 and TLS 1.1 at server/TLS terminator.",
                    })
        except (ssl.SSLError, ValueError, OSError):
            pass

    return tls_info, findings


def audit_headers_and_cookies(target: dict, main_resp: dict) -> list[dict]:
    findings: list[dict] = []
    hdrs = main_resp["headers"]
    use_tls = target["scheme"] == "https"

    csp = hdrs.get("content-security-policy", "")
    if not csp:
        findings.append({
            "ruleId": "HDR-CSP-MISSING",
            "title": "Missing Content-Security-Policy (CSP) Header",
            "severity": "Medium",
            "cwe": "CWE-693",
            "owasp": "A05:2025",
            "evidence": "Content-Security-Policy header absent on primary response.",
            "remediation": "Configure a strict Content-Security-Policy using nonces/hashes.",
        })
    elif "unsafe-inline" in csp.lower() or "unsafe-eval" in csp.lower():
        findings.append({
            "ruleId": "HDR-CSP-WEAK",
            "title": "Weak CSP Directives ('unsafe-inline' / 'unsafe-eval')",
            "severity": "Medium",
            "cwe": "CWE-79",
            "owasp": "A05:2025",
            "evidence": f"CSP: {csp[:160]}",
            "remediation": "Remove 'unsafe-inline' and 'unsafe-eval' from script-src.",
        })

    if use_tls and not hdrs.get("strict-transport-security"):
        findings.append({
            "ruleId": "HDR-HSTS-MISSING",
            "title": "Missing Strict-Transport-Security (HSTS) Header",
            "severity": "Medium",
            "cwe": "CWE-319",
            "owasp": "A02:2025",
            "evidence": "HTTPS response lacks Strict-Transport-Security.",
            "remediation": "Add 'Strict-Transport-Security: max-age=31536000; includeSubDomains'.",
        })

    if hdrs.get("x-content-type-options", "").lower() != "nosniff":
        findings.append({
            "ruleId": "HDR-XCTO-MISSING",
            "title": "Missing 'X-Content-Type-Options: nosniff'",
            "severity": "Low",
            "cwe": "CWE-693",
            "owasp": "A05:2025",
            "evidence": f"Observed value: {hdrs.get('x-content-type-options', 'absent')}",
            "remediation": "Send 'X-Content-Type-Options: nosniff' on all responses.",
        })

    has_frame_ancestors = "frame-ancestors" in csp.lower()
    if not hdrs.get("x-frame-options") and not has_frame_ancestors:
        findings.append({
            "ruleId": "HDR-CLICKJACKING-RISK",
            "title": "Missing Clickjacking Protection (X-Frame-Options / frame-ancestors)",
            "severity": "Medium",
            "cwe": "CWE-1021",
            "owasp": "A05:2025",
            "evidence": "Neither X-Frame-Options nor CSP frame-ancestors is set.",
            "remediation": "Set CSP 'frame-ancestors \"self\"' or 'X-Frame-Options: DENY'.",
        })

    for optional_hdr, rid, label in (
        ("referrer-policy", "HDR-REFERRER-MISSING", "Referrer-Policy"),
        ("permissions-policy", "HDR-PERMISSIONS-MISSING", "Permissions-Policy"),
    ):
        if not hdrs.get(optional_hdr):
            findings.append({
                "ruleId": rid,
                "title": f"Missing {label} Header",
                "severity": "Low",
                "cwe": "CWE-200",
                "owasp": "A05:2025",
                "evidence": f"{label} header not observed.",
                "remediation": f"Define a restrictive {label} response header.",
            })

    if hdrs.get("server") or hdrs.get("x-powered-by"):
        banner = ", ".join(p for p in (hdrs.get("server", ""), hdrs.get("x-powered-by", "")) if p)
        findings.append({
            "ruleId": "HDR-BANNER-DISCLOSURE",
            "title": "Server Technology Version Header Disclosed",
            "severity": "Informational",
            "cwe": "CWE-200",
            "owasp": "A05:2025",
            "evidence": f"Disclosed headers: {banner[:120]}",
            "remediation": "Suppress verbose Server / X-Powered-By banners at reverse proxy.",
        })

    # Cookie security attributes (names only, never values)
    for raw_cookie in main_resp.get("set_cookies", []):
        name = raw_cookie.split("=", 1)[0].strip() or "cookie"
        low = raw_cookie.lower()
        if use_tls and "secure" not in low:
            findings.append({
                "ruleId": "COOKIE-NO-SECURE",
                "title": f"Cookie '{name}' Missing Secure Attribute",
                "severity": "High" if re.search(r"sess|auth|token|sid|jwt", name, re.I) else "Medium",
                "cwe": "CWE-614",
                "owasp": "A07:2025",
                "evidence": f"Set-Cookie attributes for '{name}' omit Secure.",
                "remediation": "Add Secure flag to all cookies over HTTPS.",
            })
        if "httponly" not in low and re.search(r"sess|auth|token|sid|jwt", name, re.I):
            findings.append({
                "ruleId": "COOKIE-NO-HTTPONLY",
                "title": f"Session Cookie '{name}' Missing HttpOnly Attribute",
                "severity": "High",
                "cwe": "CWE-1004",
                "owasp": "A07:2025",
                "evidence": f"Session-like cookie '{name}' accessible via document.cookie.",
                "remediation": "Add HttpOnly flag to prevent XSS cookie theft.",
            })
        if "samesite" not in low:
            findings.append({
                "ruleId": "COOKIE-NO-SAMESITE",
                "title": f"Cookie '{name}' Missing SameSite Attribute",
                "severity": "Low",
                "cwe": "CWE-1275",
                "owasp": "A01:2025",
                "evidence": f"Cookie '{name}' omits SameSite=Lax/Strict.",
                "remediation": "Set SameSite=Lax or Strict to strengthen CSRF defense.",
            })

    return findings


def run_safe_active_hygiene_probes(target: dict) -> dict:
    findings: list[dict] = []
    # 1. Check OPTIONS advertised methods
    try:
        opt = _http_exchange(target["ip"], target["hostname"], target["port"], target["scheme"], "OPTIONS", target["base_path"])
        allow = opt["headers"].get("allow", "")
        if re.search(r"\bTRACE\b", allow, re.I):
            findings.append({
                "ruleId": "ACT-HTTP-TRACE-ENABLED",
                "title": "HTTP TRACE Method Enabled (Cross-Site Tracing Risk)",
                "severity": "Medium",
                "cwe": "CWE-693",
                "owasp": "A05:2025",
                "evidence": f"OPTIONS Allow: {allow}",
                "remediation": "Disable HTTP TRACE/TRACK methods on the web server.",
            })
    except Exception:
        pass

    # 2. Check benign untrusted CORS Origin reflection
    probe_origin = "https://untrusted-audit-probe.invalid"
    try:
        cors = _http_exchange(
            target["ip"],
            target["hostname"],
            target["port"],
            target["scheme"],
            "GET",
            target["base_path"],
            extra_headers={"Origin": probe_origin},
            max_bytes=4096,
        )
        acao = cors["headers"].get("access-control-allow-origin", "")
        acac = cors["headers"].get("access-control-allow-credentials", "").lower()
        if acao == probe_origin and acac == "true":
            findings.append({
                "ruleId": "ACT-CORS-REFLECT-CREDS",
                "title": "CORS Reflects Arbitrary Origin With Credentials Allowed",
                "severity": "Critical",
                "cwe": "CWE-942",
                "owasp": "A01:2025",
                "evidence": f"ACA-Origin reflected '{acao}' alongside ACA-Credentials: true.",
                "remediation": "Validate Origin against an exact allowlist and avoid reflecting untrusted origins with credentials.",
            })
        elif acao == "*" and acac == "true":
            findings.append({
                "ruleId": "ACT-CORS-WILDCARD-CREDS",
                "title": "Insecure CORS Wildcard With Credentials",
                "severity": "High",
                "cwe": "CWE-942",
                "owasp": "A01:2025",
                "evidence": "ACAO: * paired with Access-Control-Allow-Credentials: true.",
                "remediation": "Specify explicit trusted origins rather than '*'.",
            })
    except Exception:
        pass

    # 3. Soft-404 baseline + Debug trace / Exposed hygiene check
    soft_404_len = None
    soft_404_sample = ""
    try:
        probe_404 = _http_exchange(target["ip"], target["hostname"], target["port"], target["scheme"], "GET", "/__threatlens_nonexistent_probe_404__", max_bytes=20000)
        soft_404_len = len(probe_404["body"])
        soft_404_sample = probe_404["body"][:256]
        low_404 = probe_404["body"].lower()
        matched_trace = next((pat for pat in DEBUG_TRACE_PATTERNS if pat in low_404), None)
        if matched_trace:
            findings.append({
                "ruleId": "ACT-DEBUG-TRACE-LEAK",
                "title": "Verbose Framework Stack Trace Exposed on 404 Route",
                "severity": "Medium",
                "cwe": "CWE-209",
                "owasp": "A09:2025",
                "evidence": f"404 body matched pattern '{matched_trace}'.",
                "remediation": "Disable debug/development error pages in staging and production.",
            })
    except Exception:
        pass

    exposed_paths: list[dict] = []
    for path in HYGIENE_PATHS:
        try:
            r = _http_exchange(target["ip"], target["hostname"], target["port"], target["scheme"], "GET", path, max_bytes=24000)
            if r["status"] != 200:
                continue
            body = r["body"]
            # Suppress SPA soft-404 fallback HTML responses
            if soft_404_len and soft_404_sample and abs(len(body) - soft_404_len) <= 120 and body[:256] == soft_404_sample:
                continue
            ctype = r["headers"].get("content-type", "").lower()
            if path in ("/openapi.json", "/swagger.json", "/.env", "/.git/HEAD") and "text/html" in ctype:
                continue
            exposed_paths.append({"path": path, "status": r["status"], "content_type": ctype})
            if path in ("/.env", "/.git/HEAD"):
                findings.append({
                    "ruleId": f"ACT-EXPOSED-{path.strip('./').upper().replace('/', '-')}",
                    "title": f"Sensitive Configuration / Repo Artifact Exposed ({path})",
                    "severity": "Critical" if path == "/.env" else "High",
                    "cwe": "CWE-200",
                    "owasp": "A05:2025",
                    "evidence": f"GET {path} returned HTTP 200 ({len(body)} bytes, content-type={ctype}).",
                    "remediation": f"Block public access to {path} at the web server / reverse proxy and rotate any exposed secrets.",
                })
        except Exception:
            continue

    return {"findings": findings, "exposed_paths": exposed_paths}


def audit_dom_and_scripts(target: dict, html_body: str, max_scripts: int = 8) -> dict:
    findings: list[dict] = []
    discovered_endpoints: set[str] = set()

    # Form security check
    for attrs, inner in FORM_RE.findall(html_body or ""):
        if re.search(r"type\s*=\s*[\"']password[\"']", inner, re.I) and target["scheme"] != "https":
            findings.append({
                "ruleId": "FORM-PASSWORD-HTTP",
                "title": "Password Form Served Over Unencrypted HTTP",
                "severity": "Critical",
                "cwe": "CWE-319",
                "owasp": "A07:2025",
                "evidence": "<input type='password'> rendered on plaintext HTTP page.",
                "remediation": "Serve all authentication pages strictly over HTTPS.",
            })
            break

    # Collect same-origin script URLs
    script_urls: list[str] = []
    for src in SCRIPT_SRC_RE.findall(html_body or ""):
        abs_url = urljoin(target["url"], src)
        u = urlparse(abs_url)
        if u.hostname and u.hostname.lower() == target["hostname"] and not STATIC_ASSET_EXT_RE.search(u.path):
            if abs_url not in script_urls:
                script_urls.append(abs_url)

    # Analyze inline HTML + external JS bundles
    inspect_items = [("inline-html", html_body[:250000])]
    for s_url in script_urls[:max_scripts]:
        sp = urlparse(s_url)
        path_q = sp.path + (f"?{sp.query}" if sp.query else "")
        try:
            r = _http_exchange(target["ip"], target["hostname"], target["port"], target["scheme"], "GET", path_q, max_bytes=350000)
            if r["status"] == 200 and r["body"]:
                inspect_items.append((s_url, r["body"]))
                # Check source map exposure
                sm_match = SOURCEMAP_COMMENT_RE.search(r["body"][-600:])
                if sm_match:
                    sm_path = urlparse(urljoin(s_url, sm_match.group(1))).path
                    try:
                        sm_r = _http_exchange(target["ip"], target["hostname"], target["port"], target["scheme"], "HEAD", sm_path, max_bytes=1024)
                        if sm_r["status"] == 200:
                            findings.append({
                                "ruleId": "JS-SOURCEMAP-EXPOSED",
                                "title": f"Public JavaScript Source Map Exposed ({sm_path})",
                                "severity": "Medium",
                                "cwe": "CWE-540",
                                "owasp": "A05:2025",
                                "evidence": f"SourceMap {sm_path} returned HTTP 200 (may expose pre-minified frontend code).",
                                "remediation": "Restrict .js.map files to internal CI/error-tracking collectors.",
                            })
                    except Exception:
                        pass
        except Exception:
            continue

    seen_rules: set[tuple[str, str]] = set()
    for src_label, content in inspect_items:
        for rid, rx, title, sev, cwe in SECRET_RULES:
            m = rx.search(content)
            if m and (rid, src_label) not in seen_rules:
                seen_rules.add((rid, src_label))
                findings.append({
                    "ruleId": rid,
                    "title": f"{title} ({Path(src_label).name})",
                    "severity": sev,
                    "cwe": cwe,
                    "owasp": "A02:2025",
                    "evidence": f"Matched masked token '{mask_secret(m.group(0))}' inside {src_label}.",
                    "remediation": "Remove secrets from client-side code immediately and rotate the compromised credential.",
                })

        for name, body_rx, path_rx, min_safe, cve, sev in JS_LIB_SIGNATURES:
            ver_match = body_rx.search(content) or path_rx.search(src_label)
            if ver_match and ("LIB-" + name, src_label) not in seen_rules:
                ver_str = ver_match.group(1)
                if _parse_ver_tuple(ver_str) < min_safe:
                    seen_rules.add(("LIB-" + name, src_label))
                    findings.append({
                        "ruleId": f"LIB-OUTDATED-{name.split()[0].upper()}",
                        "title": f"Outdated Client Library: {name} {ver_str} ({cve})",
                        "severity": sev,
                        "cwe": "CWE-1395",
                        "owasp": "A06:2025",
                        "cve": cve,
                        "evidence": f"Detected {name} {ver_str} (< fixed {'.'.join(map(str, min_safe))}) in {src_label}.",
                        "remediation": f"Upgrade {name} to >= {'.'.join(map(str, min_safe))}.",
                    })

        for ep in ENDPOINT_PATH_RE.findall(content):
            if len(discovered_endpoints) < 40:
                discovered_endpoints.add(ep)

    return {
        "findings": findings,
        "scripts_scanned": len(script_urls[:max_scripts]),
        "discovered_endpoints": sorted(discovered_endpoints),
    }


def run_web_audit(url: str, *, authorized: bool = False) -> dict:
    started = time.perf_counter()
    target = validate_and_resolve_url(url)
    if not target["is_local"] and not authorized:
        raise PermissionError(
            "Explicit authorization required for non-local targets. Pass --authorized to confirm you have written permission."
        )

    main_resp = _http_exchange(target["ip"], target["hostname"], target["port"], target["scheme"], "GET", target["base_path"])
    tls_info, tls_findings = audit_tls(target)
    hdr_findings = audit_headers_and_cookies(target, main_resp)
    hygiene = run_safe_active_hygiene_probes(target)
    bundle = audit_dom_and_scripts(target, main_resp["body"])

    # Deduplicate and sort findings
    dedup: dict[str, dict] = {}
    for f in (*tls_findings, *hdr_findings, *hygiene["findings"], *bundle["findings"]):
        key = f"{f['ruleId']}|{f['title']}"
        if key not in dedup:
            dedup[key] = {**f, "evidence": redact_sensitive(f.get("evidence", ""))}

    findings = sorted(dedup.values(), key=lambda x: SEVERITY_RANK.get(x["severity"], 9))
    raw_risk = sum(SEVERITY_WEIGHT.get(f["severity"], 0) for f in findings)
    risk_score = min(100, raw_risk)
    grade = "A" if risk_score < 15 else "B" if risk_score < 35 else "C" if risk_score < 60 else "D" if risk_score < 85 else "F"

    return {
        "tool": "ThreatLens Web & Surface Auditor",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "target": target["url"],
        "ip": target["ip"],
        "http_status": main_resp["status"],
        "duration_ms": round((time.perf_counter() - started) * 1000),
        "risk_score": risk_score,
        "security_grade": grade,
        "tls": tls_info,
        "scripts_scanned": bundle["scripts_scanned"],
        "exposed_paths": hygiene["exposed_paths"],
        "discovered_endpoints": bundle["discovered_endpoints"],
        "findings": findings,
    }


def render_markdown_report(report: dict) -> str:
    safe = lambda s: re.sub(r"[\x00-\x1f\x7f-\x9f]", " ", str(s or "")).strip()
    lines = [
        "# ThreatLens Web & Surface Audit Report",
        "",
        f"    Target: {safe(report['target'])} ({safe(report['ip'])})",
        f"    Generated: {safe(report['generated_at'])}",
        f"    HTTP Status: {report['http_status']} | Grade: {report['security_grade']} (Risk Index: {report['risk_score']}/100)",
        f"    Scripts Analyzed: {report['scripts_scanned']} | Findings: {len(report['findings'])}",
        "",
        "## Findings Summary",
        "",
    ]
    if not report["findings"]:
        lines.append("    No security weaknesses detected by configured baseline checks.")
    else:
        for idx, f in enumerate(report["findings"], 1):
            lines.append(f"### {idx}. [{safe(f['severity'])}] {safe(f['title'])}")
            lines.append(f"- **Standard:** {safe(f.get('cwe', ''))} | {safe(f.get('owasp', ''))}")
            lines.append(f"- **Evidence:** `{safe(f.get('evidence', ''))}`")
            lines.append(f"- **Remediation:** {safe(f.get('remediation', ''))}")
            lines.append("")
    if report["discovered_endpoints"]:
        lines.extend(["## Discovered Client-Referenced Endpoints", "", *[f"    {safe(ep)}" for ep in report["discovered_endpoints"]], ""])
    return "\n".join(lines)


class _SelfTestSuite(unittest.TestCase):
    def test_ssrf_and_audit_pipeline(self):
        with self.assertRaises(ValueError):
            validate_and_resolve_url("http://169.254.169.254/latest/meta-data/")

        class LabHandler(BaseHTTPRequestHandler):
            def log_message(self, format, *args):
                pass

            def do_OPTIONS(self):
                self.send_response(200)
                self.send_header("Allow", "GET, HEAD, OPTIONS, TRACE")
                self.end_headers()

            def do_GET(self):
                if self.path == "/static/app.js":
                    body = b'/*! jQuery v3.4.1 */ const s="sk_live_DEMOSECRETKEY123456789"; fetch("/api/v1/users/profile");'
                    ctype = "application/javascript"
                    code = 200
                elif self.path == "/.env":
                    body = b"DB_PASS=demo_only_test"
                    ctype = "text/plain"
                    code = 200
                elif self.path.startswith("/__threatlens_nonexistent"):
                    body = b"Traceback (most recent call last): demo error"
                    ctype = "text/html"
                    code = 404
                else:
                    body = b'<html><body><form><input type="password" name="pw"></form><script src="/static/app.js"></script></body></html>'
                    ctype = "text/html"
                    code = 200
                self.send_response(code)
                self.send_header("Content-Type", ctype)
                self.send_header("Set-Cookie", "sessionid=abc123")
                self.send_header("Access-Control-Allow-Origin", "https://untrusted-audit-probe.invalid")
                self.send_header("Access-Control-Allow-Credentials", "true")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        srv = ThreadingHTTPServer(("127.0.0.1", 0), LabHandler)
        port = srv.server_address[1]
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        try:
            rep = run_web_audit(f"http://127.0.0.1:{port}/")
            ids = {f["ruleId"] for f in rep["findings"]}
            self.assertIn("ACT-CORS-REFLECT-CREDS", ids)
            self.assertIn("ACT-HTTP-TRACE-ENABLED", ids)
            self.assertIn("ACT-EXPOSED-ENV", ids)
            self.assertIn("SECRET-STRIPE", ids)
            self.assertIn("LIB-OUTDATED-JQUERY", ids)
            self.assertIn("COOKIE-NO-HTTPONLY", ids)
            self.assertIn("/api/v1/users/profile", rep["discovered_endpoints"])
            stripe = next(f for f in rep["findings"] if f["ruleId"] == "SECRET-STRIPE")
            self.assertNotIn("DEMOSECRETKEY123456789", stripe["evidence"])
            md = render_markdown_report(rep)
            self.assertIn("# ThreatLens Web & Surface Audit Report", md)
        finally:
            srv.shutdown()
            srv.server_close()


def main() -> int:
    parser = argparse.ArgumentParser(description="ThreatLens Web Security, TLS & Client Bundle Auditor (Zero Dependencies)")
    parser.add_argument("target", nargs="?", help="Authorized target URL or hostname (e.g. http://127.0.0.1:3000)")
    parser.add_argument("--authorized", action="store_true", help="Confirm written permission for non-local targets")
    parser.add_argument("--json", dest="json_out", help="Write full structured JSON report to file")
    parser.add_argument("--md", dest="md_out", help="Write clean Markdown report to file")
    parser.add_argument("--self-test", action="store_true", help="Run built-in offline unittest verification suite")
    args = parser.parse_args()

    if args.self_test:
        res = unittest.TextTestRunner(verbosity=2).run(unittest.defaultTestLoader.loadTestsFromTestCase(_SelfTestSuite))
        return 0 if res.wasSuccessful() else 1

    if not args.target:
        parser.print_help()
        return 2

    try:
        report = run_web_audit(args.target, authorized=args.authorized)
    except Exception as exc:
        print(f"[ThreatLens Error] {exc}", file=sys.stderr)
        return 1

    print(f"\n=== ThreatLens Web & Surface Audit: {report['target']} ({report['ip']}) ===")
    print(f"HTTP {report['http_status']} | Grade: {report['security_grade']} (Risk {report['risk_score']}/100) | Findings: {len(report['findings'])} | {report['duration_ms']}ms\n")
    for idx, f in enumerate(report["findings"], 1):
        print(f"  {idx:2d}. [{f['severity']:<13}] {f['title']} ({f.get('cwe', '')})")
        print(f"      Evidence: {f['evidence']}")
        print(f"      Fix:      {f['remediation']}")

    if args.json_out:
        Path(args.json_out).write_text(json.dumps(report, indent=2), encoding="utf-8")
        print(f"\n[+] JSON report saved: {args.json_out}")
    if args.md_out:
        Path(args.md_out).write_text(render_markdown_report(report), encoding="utf-8")
        print(f"[+] Markdown report saved: {args.md_out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
