"""Bounded, single-resource defensive configuration checks."""
import asyncio
import ipaddress
import json
import re
import socket
import ssl
from hashlib import sha256
from datetime import datetime, timezone
from html.parser import HTMLParser
from urllib.parse import quote, urljoin, urlsplit, urlunsplit

import dns.asyncresolver
import h11

PROFILES = {
    "quick": {"label": "Quick Public Assessment", "limit": 3, "dns": False},
    "comprehensive": {"label": "Comprehensive Configuration Audit", "limit": 4, "dns": True},
    "private": {"label": "Private Configuration Review", "limit": 1, "dns": False},
    "demo": {"label": "Offline Demonstration", "limit": 0, "dns": False},
}

REFERENCES = "https://cheatsheetseries.owasp.org/cheatsheets/HTTP_Headers_Cheat_Sheet.html"
BODY_LIMIT = 65536
PRIVATE_NETWORKS = tuple(ipaddress.ip_network(value) for value in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "fc00::/7"))


HTTP_PORTS = {"http": 80, "https": 443}
LOOPBACK_HOSTS = {"localhost", "127.0.0.1", "::1"}


def _parse_target(url):
    if not url or len(url) > 2048 or re.search(r"[\x00-\x20\x7f\\]", url):
        raise ValueError("Enter an HTTP or HTTPS URL without spaces or control characters.")
    return urlsplit(url if "://" in url else "https://" + url)


def normalize(url):
    return _normalize_network_target(_parse_target(url))


def _normalize_network_target(parsed):
    default_port = HTTP_PORTS.get(parsed.scheme)
    if default_port is None or parsed.port not in (None, default_port):
        raise ValueError("Use HTTP or HTTPS on its standard port.")
    if not parsed.hostname or parsed.username is not None or parsed.query:
        raise ValueError("Provide a hostname and optional path. Remove credentials and query parameters.")
    host = parsed.hostname.rstrip(".").encode("idna").decode("ascii")
    if not re.fullmatch(r"(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", host):
        raise ValueError("Provide a fully qualified DNS hostname.")
    if not re.search(r"[a-z]", host.rsplit(".", 1)[-1]):
        raise ValueError("Use the DNS name instead of an IP address.")
    if re.search(r"%(?:00|25|2f|5c)", parsed.path, re.IGNORECASE):
        raise ValueError("Encoded separators and nested escapes are outside assessment scope.")
    path = quote(parsed.path or "/", safe="/:@!$&'()*+,;=-._~%")
    return urlunsplit((parsed.scheme, host, path, "", ""))


def _normalize_lab_origin(url, parsed):
    if ("://" not in url or parsed.scheme not in HTTP_PORTS or parsed.hostname not in LOOPBACK_HOSTS
            or parsed.username is not None or "?" in url or "#" in url or parsed.path not in ("", "/")):
        raise ValueError("Use the registered HTTP or HTTPS lab origin and its root URL. Remove any credentials or server query.")
    port = parsed.port
    authority = "[::1]" if parsed.hostname == "::1" else parsed.hostname
    if port is not None:
        authority += f":{port}"
    if port == 0 or parsed.netloc.lower() != authority:
        raise ValueError("Enter a valid laboratory host and port.")
    return urlunsplit((parsed.scheme, authority, "/", "", ""))


def _socket_address(address, port):
    if address.version == 6:
        return socket.AF_INET6, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", (str(address), port, 0, 0)
    return socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", (str(address), port)


def registered_private_address(url, configuration):
    """Accept an administrator-registered URL and pin its socket to the recorded IP."""
    try:
        entries = json.loads(configuration)
        if not isinstance(entries, dict):
            raise ValueError("Expected a URL-to-address object")
        endpoints = {normalize(endpoint): ipaddress.ip_address(ip) for endpoint, ip in entries.items() if isinstance(ip, str)}
        if len(endpoints) != len(entries) or any(
            not any(address in network for network in PRIVATE_NETWORKS) or getattr(address, "scope_id", None)
            for address in endpoints.values()
        ):
            raise ValueError("Expected unique URLs with private unscoped IPs")
    except (TypeError, ValueError) as error:
        raise ValueError("The server's private endpoint allowlist is invalid. Ask the administrator to review it.") from error
    address = endpoints.get(url)
    if address is None:
        raise PermissionError("This exact private URL needs to be registered by the CyberGuard administrator.")
    return _socket_address(address, HTTP_PORTS[urlsplit(url).scheme])


def _registered_lab_address(url, configuration):
    try:
        entries = json.loads(configuration)
        if not isinstance(entries, dict):
            raise ValueError("Expected an origin-to-address object")
        endpoints = {}
        for endpoint, ip in entries.items():
            parsed = _parse_target(endpoint)
            origin = _normalize_lab_origin(endpoint, parsed)
            if not isinstance(ip, str) or origin in endpoints:
                raise ValueError("Expected unique laboratory origins with numeric pins")
            address = ipaddress.ip_address(ip)
            if not address.is_loopback or getattr(address, "scope_id", None) or getattr(address, "ipv4_mapped", None):
                raise ValueError("Expected an unscoped numeric loopback address")
            if parsed.hostname != "localhost" and address != ipaddress.ip_address(parsed.hostname):
                raise ValueError("The pin must match the literal loopback host")
            endpoints[origin] = address
    except (TypeError, ValueError) as error:
        raise ValueError("The server's laboratory allowlist is invalid. Ask the administrator to review it.") from error
    address = endpoints.get(url)
    if address is None:
        raise PermissionError("This exact laboratory origin needs to be registered by the CyberGuard administrator.")
    parsed = urlsplit(url)
    return _socket_address(address, parsed.port or HTTP_PORTS[parsed.scheme])


def authorize_private_target(url, private_configuration, lab_configuration):
    """Select an exact private endpoint or local laboratory without resolving its hostname."""
    parsed = _parse_target(url)
    if parsed.hostname in LOOPBACK_HOSTS:
        # A copied browser fragment is client-side. Validate the exact origin
        # and root request path before pinning the socket.
        origin = _normalize_lab_origin(url.partition("#")[0], parsed)
        return origin, _registered_lab_address(origin, lab_configuration), True
    target = _normalize_network_target(parsed)
    return target, registered_private_address(target, private_configuration), False



def public_address(raw):
    address = ipaddress.ip_address(raw)
    if address.version == 6 and address.ipv4_mapped:
        return public_address(str(address.ipv4_mapped))
    if address.version == 6 and (address.is_site_local or address.sixtofour or address.teredo or
                                 address in ipaddress.ip_network("64:ff9b::/96") or
                                 address in ipaddress.ip_network("64:ff9b:1::/48")):
        return False
    return address.is_global and not address.is_multicast and not address.is_reserved


async def resolve(host, port):
    try:
        addresses = await asyncio.wait_for(
            asyncio.get_running_loop().getaddrinfo(host, port, type=socket.SOCK_STREAM),
            timeout=4,
        )
    except socket.gaierror as error:
        if error.errno in {socket.EAI_NONAME, getattr(socket, "EAI_NODATA", socket.EAI_NONAME)}:
            raise ValueError(f"DNS could not find {host}. Check the website address and try again.") from error
        raise ValueError(f"DNS lookup failed for {host}. Check your DNS connection and try again.") from error
    except asyncio.TimeoutError as error:
        raise ValueError(f"DNS lookup timed out for {host}. Try the assessment again.") from error
    if not addresses or any(not public_address(record[4][0]) for record in addresses):
        raise ValueError("The target resolves to an address outside public assessment scope.")
    # Use the vetted numeric socket address directly. The TCP session performs no DNS lookup.
    return next((record for record in addresses if record[0] == socket.AF_INET), addresses[0])


async def receive(url, address, request_sent, *, captured=None):
    parsed = urlsplit(url)
    family, kind, proto, _, sockaddr = address
    sock = socket.socket(family, kind, proto)
    sock.setblocking(False)
    writer = None
    started = datetime.now(timezone.utc)
    try:
        async with asyncio.timeout(7):
            await asyncio.get_running_loop().sock_connect(sock, sockaddr)
            secure = parsed.scheme == "https"
            options = {"ssl": ssl.create_default_context(), "server_hostname": parsed.hostname} if secure else {}
            reader, writer = await asyncio.open_connection(sock=sock, **options)
            certificate = writer.get_extra_info("peercert") if secure else None
            protocol = h11.Connection(h11.CLIENT, max_incomplete_event_size=32 * 1024)
            request = h11.Request(method="GET", target=parsed.path, headers=[
                ("Host", parsed.netloc), ("User-Agent", "CyberGuardAI/1.0 (configuration audit)"),
                ("Accept-Encoding", "identity"), ("Connection", "close"),
            ])
            writer.write(protocol.send(request) + protocol.send(h11.EndOfMessage()))
            await writer.drain()
            request_sent()
            body = bytearray()
            response = None
            complete = False
            while True:
                event = protocol.next_event()
                if event is h11.NEED_DATA:
                    protocol.receive_data(await reader.read(8192))
                elif isinstance(event, h11.Response):
                    response = event
                elif isinstance(event, h11.Data):
                    body.extend(event.data[:BODY_LIMIT - len(body)])
                    if len(body) >= BODY_LIMIT:
                        break
                elif isinstance(event, h11.EndOfMessage):
                    complete = not event.headers
                    break
                elif isinstance(event, h11.ConnectionClosed) or event is h11.PAUSED:
                    break
            if response is None:
                raise OSError("No HTTP response")
            headers = [(name.decode("ascii"), value.decode("latin-1")) for name, value in response.headers]
            duration = round((datetime.now(timezone.utc) - started).total_seconds() * 1000)
            if captured and complete:
                captured(url, started, request, response, bytes(body), duration)
            return response.status_code, headers, bytes(body), certificate, duration
    except h11.RemoteProtocolError as error:
        raise OSError("Invalid HTTP response") from error
    finally:
        if writer is None:
            sock.close()
        else:
            writer.transport.abort()


class PageSample(HTMLParser):
    def __init__(self):
        super().__init__()
        self.insecure = set()

    def handle_starttag(self, tag, attrs):
        for attribute, value in attrs:
            if tag in {"script", "img", "iframe", "audio", "video", "source", "embed", "link"} and attribute in {"src", "href"} and value and value.lower().startswith("http://"):
                self.insecure.add(tag)


def finding(key, title, severity, category, url, evidence, remediation, cwe=None):
    resource_key = sha256(url.encode()).hexdigest()[:12]
    return dict(id=f"{key}-{resource_key}", rule=key, title=title, severity=severity, category=category, resource=url,
                evidence=evidence, remediation=remediation, status="Observed", confidence="High",
                cwe=cwe, cve=None, cvss=None, method="HTTP response configuration review",
                references=[REFERENCES])


def inspect_response(url, status, headers, body, cert, duration):
    values = {}
    cookies = []
    for name, value in headers:
        name = name.lower()
        if name == "set-cookie":
            attributes = {part.partition("=")[0].strip().lower() for part in value.split(";")[1:]}
            cookies.append(attributes)
        else:
            values[name] = value
    secure = url.startswith("https://")
    is_html = "text/html" in values.get("content-type", "").lower()
    findings = []
    checks = [
        ("hsts", "HSTS policy absent", secure and "strict-transport-security" not in values,
         "Transport", "Introduce Strict-Transport-Security after confirming HTTPS support across the intended scope.", "CWE-319"),
        ("csp", "Content Security Policy header absent", is_html and "content-security-policy" not in values,
         "Headers", "Develop a site-specific policy, review violations in report-only mode, and then enforce it.", None),
        ("mime", "Content type sniffing protection absent", is_html and values.get("x-content-type-options", "").lower() != "nosniff",
         "Headers", "Serve the correct Content-Type and add X-Content-Type-Options: nosniff.", None),
    ]
    for key, title, detected, category, fix, cwe in checks:
        if detected:
            findings.append(finding(key, title, "Low", category, url, f"HTTP {status} response was missing the expected header or directive.", fix, cwe))
    if values.get("access-control-allow-origin", "").strip() == "*":
        findings.append(finding(
            "cors-wildcard", "Wildcard CORS origin observed", "Info", "Headers", url,
            "The sampled response advertises access from any origin.",
            "Confirm the response exposes only the data intended for arbitrary cross-origin callers.",
        ))
    for attribute, title, fix, applies in [
        ("secure", "Cookie issued without Secure", "Add Secure to HTTPS session cookies.", secure),
        ("httponly", "Cookie issued without HttpOnly", "Review cookies for sensitivity and apply HttpOnly to cookies JavaScript does not need.", True),
        ("samesite", "Cookie issued without explicit SameSite", "Choose a SameSite policy appropriate to legitimate cross-site flows.", True),
    ]:
        count = sum(attribute not in cookie for cookie in cookies)
        if applies and count:
            findings.append(finding("cookie-" + attribute, title, "Low", "Cookies", url,
                                    f"{count} of {len(cookies)} Set-Cookie headers omit this attribute. Names and values were discarded.", fix))
    if secure and is_html:
        page = PageSample()
        page.feed(body.decode("utf-8", "replace"))
        if page.insecure:
            findings.append(finding("mixed", "HTTP subresource references in HTTPS markup", "Medium", "Transport",
                                    url, "Explicit HTTP references appeared in: " + ", ".join(sorted(page.insecure)),
                                    "Use HTTPS resource URLs and verify each dependency can be served over HTTPS.", "CWE-319"))
    certificate = None
    if cert:
        expires = datetime.fromtimestamp(ssl.cert_time_to_seconds(cert["notAfter"]), timezone.utc)
        days = (expires - datetime.now(timezone.utc)).days
        certificate = {"expires": expires.isoformat(), "days": days, "hostname_verified": True}
        if days < 30:
            findings.append(finding("certificate-renewal", "TLS certificate expires within 30 days", "Medium", "Transport",
                                    url, f"{days} days remaining.", "Confirm automated renewal and certificate rollout."))
    safe_header_names = {"content-type", "content-length", "strict-transport-security", "content-security-policy",
                         "x-content-type-options", "x-frame-options", "referrer-policy", "permissions-policy", "server",
                         "x-powered-by", "access-control-allow-origin"}
    evidence = {
        "url": url, "status": status, "duration": duration, "method": "GET", "sample_bytes": len(body),
        "headers": {key: value[:350] for key, value in values.items() if key in safe_header_names - {"content-security-policy", "access-control-allow-origin"}},
        "certificate": certificate, "cookies": len(cookies),
        "cookie_policy": {flag: sum(flag in cookie for cookie in cookies)
                          for flag in ("secure", "httponly", "samesite")},
        "technologies": [{"header": name, "value": values[name][:150], "confidence": "Self-reported"}
                         for name in ("server", "x-powered-by") if values.get(name)],
    }
    if "access-control-allow-origin" in values:
        evidence["headers"]["access-control-allow-origin"] = "*" if values["access-control-allow-origin"].strip() == "*" else "[present; origin omitted]"
    if "content-security-policy" in values:
        evidence["headers"]["content-security-policy"] = "[present; value omitted]"
    return findings, evidence


async def dns_summary(host):
    resolver = dns.asyncresolver.Resolver()

    async def query(name, kind, expected=None):
        try:
            answers = list(await resolver.resolve(name, kind, lifetime=3, search=False))
            if expected:
                return sum(b"".join(item.strings).lower().startswith(expected) for item in answers)
            return len(answers)
        except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
            return 0
        except (dns.exception.DNSException, OSError):
            return None

    return dict(zip(("A", "AAAA", "MX", "SPF", "DMARC"), await asyncio.gather(
        query(host, "A"), query(host, "AAAA"), query(host, "MX"),
        query(host, "TXT", b"v=spf1"), query("_dmarc." + host, "TXT", b"v=dmarc1"),
    )))


def redirect(source, location, hostname):
    target = normalize(urljoin(source, location))
    if urlsplit(target).hostname != hostname:
        raise ValueError("Redirect points outside the approved hostname.")
    if source.startswith("https://") and not target.startswith("https://"):
        raise ValueError("HTTPS downgrade redirect was blocked.")
    return target
