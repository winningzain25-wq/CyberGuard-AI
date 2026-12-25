"""Submit one verified, privacy-filtered HTTP exchange to a fresh managed ZAP session."""
import asyncio
from dataclasses import dataclass
from http import HTTPStatus
from hashlib import sha256
from pathlib import Path
import json
import re
import tempfile
from urllib.parse import urlsplit, urlunsplit

import httpx

from . import passive_zap, zap_runtime

SUPPORTED_RULES = {"zap-passive-10021", "zap-passive-10038-1", "zap-passive-10035-1"}
HTML = re.compile(rb"(?:<!doctype html>\s*)?<html>\s*(?:<head>\s*</head>\s*)?(?:<body>\s*</body>\s*)?</html>", re.I)
RESPONSE_HEADERS = {
    b"content-type": rb"text/html(?:; charset=utf-8)?",
    b"content-length": rb"[0-9]{1,3}",
    b"connection": rb"close",
    b"cache-control": rb"no-store",
    b"date": rb"[A-Z][a-z]{2}, [0-9]{2} [A-Z][a-z]{2} [0-9]{4} [0-9:]{8} GMT",
    b"server": rb"BaseHTTP/[0-9.]+ Python/[0-9.]+",
    b"content-security-policy": rb"default-src '(?:self|none)'(?:; frame-ancestors 'none')?;?",
    b"x-content-type-options": rb"nosniff",
    b"x-frame-options": rb"SAMEORIGIN|DENY",
    b"strict-transport-security": rb"max-age=[0-9]{1,10}(?:; includeSubDomains)?",
    b"referrer-policy": rb"no-referrer|same-origin|strict-origin-when-cross-origin|unsafe-url",
}


def eligible_exchange(url, started, request, response, body, duration):
    """Only accept complete root exchanges with no arbitrary text, credentials or cookies."""
    parsed = urlsplit(url)
    if parsed.path != "/" or parsed.query or parsed.fragment or request.method != b"GET":
        return None
    if response.status_code != 200 or response.reason != b"OK" or len(body) > 128:
        return None
    if body and not HTML.fullmatch(body):
        return None
    raw_headers = list(response.headers.raw_items())
    headers = dict(response.headers)
    if len(headers) != len(raw_headers):
        return None
    for name, value in headers.items():
        pattern = RESPONSE_HEADERS.get(name)
        if pattern is None or not re.fullmatch(pattern, value, re.I):
            return None
    if headers.get(b"content-length") != str(len(body)).encode() or b"content-type" not in headers:
        return None
    sent_headers = list(request.headers.raw_items())
    if {name.lower() for name, _ in sent_headers} != {b"host", b"user-agent", b"accept-encoding", b"connection"}:
        return None
    return {
        "startedDateTime": started.isoformat(), "time": duration,
        "request": {"method": "GET", "url": url, "httpVersion": "HTTP/" + request.http_version.decode(),
                    "cookies": [], "headers": pack_headers(sent_headers), "queryString": [],
                    "headersSize": -1, "bodySize": 0},
        "response": {"status": response.status_code, "statusText": response.reason.decode(),
                     "httpVersion": "HTTP/" + response.http_version.decode(),
                     "cookies": [], "headers": pack_headers(raw_headers), "redirectURL": "",
                     "content": {"size": len(body), "mimeType": "text/html", "text": body.decode("ascii")},
                     "headersSize": -1, "bodySize": len(body)},
        "cache": {}, "timings": {"send": -1, "wait": -1, "receive": -1},
    }


def pack_headers(headers):
    return [{"name": key.decode("ascii"), "value": value.decode("ascii")} for key, value in headers]


COOKIE_RULES = {"zap-passive-10010", "zap-passive-10011", "zap-passive-10054-1"}
MEDIA_TYPES = {"text/html", "application/json", "text/plain", "text/css", "application/javascript",
               "application/xhtml+xml", "application/xml", "image/png", "image/jpeg", "application/octet-stream"}
CHARSETS = {"utf-8", "us-ascii", "iso-8859-1", "windows-1252"}
UNSUPPORTED_MEDIA = "The response media type is outside the supported metadata projection."


@dataclass(frozen=True)
class AssessmentExchange:
    har: dict
    resource: str
    rules: frozenset[str]
    representation: str


def media_type(value):
    primary = value.split(";", 1)[0].strip().lower()
    return primary if primary in MEDIA_TYPES else None


def redirect_kind(url, status, location):
    if not 300 <= status < 400:
        return None
    if not location:
        return "location-missing"
    from urllib.parse import urljoin
    try:
        source, destination = urlsplit(url), urlsplit(urljoin(url, location))
        if destination.username is not None or destination.scheme not in {"http", "https"}:
            return "unsupported-location"
        return "same-origin" if (source.scheme, source.hostname, source.port) == (
            destination.scheme, destination.hostname, destination.port) else "different-origin"
    except ValueError:
        return "unsupported-location"


def cookie_projection(raw, index):
    first, *attributes = raw.split(b";")
    name, equal, value = first.partition(b"=")
    if not equal or not re.fullmatch(rb"[!#$%&'*+.^_`|~0-9A-Za-z-]+", name.strip()):
        return None
    # Quoted/ambiguous values are intentionally skipped rather than guessing at their attributes.
    if not re.fullmatch(rb"[\x21\x23-\x2B\x2D-\x3A\x3C-\x5B\x5D-\x7E]*", value.strip()):
        return None
    fields = [f"cg{index}=redacted"]
    seen = set()
    for field in attributes:
        key, eq, val = field.strip().partition(b"=")
        key = key.lower()
        if key in seen:
            return None
        seen.add(key)
        if key in {b"secure", b"httponly"}:
            if eq:
                return None
            fields.append("Secure" if key == b"secure" else "HttpOnly")
        if key == b"samesite":
            if not eq or val.strip().lower() not in {b"strict", b"lax", b"none"}:
                return None
            fields.append("SameSite=" + val.strip().decode("ascii").title())
    return "; ".join(fields).encode("ascii")


def prepare_exchange(url, started, request, response, body, duration):
    exact = eligible_exchange(url, started, request, response, body, duration)
    if exact:
        return AssessmentExchange(exact, url, frozenset(SUPPORTED_RULES), "recorded"), None
    parsed = urlsplit(url)
    if parsed.query or parsed.fragment or parsed.username is not None or request.method != b"GET":
        return None, "The request is outside the metadata projection."
    if not 200 <= response.status_code < 300:
        return None, "Only terminal successful responses are eligible for the ZAP metadata projection."

    headers = {}
    for name, value in response.headers:
        headers.setdefault(name, []).append(value)
    declarations = headers.get(b"content-type", [])
    if len(declarations) != 1:
        return None, "The response lacks a single supported Content-Type declaration."
    raw_media = declarations[0].decode("latin-1")
    media = media_type(raw_media)
    if media is None:
        return None, UNSUPPORTED_MEDIA
    charset = re.search(r"(?:^|;) *charset *= *[\x22']?([a-zA-Z0-9-]+)", raw_media)
    mime_header = media
    if charset and charset[1].lower() in CHARSETS:
        mime_header += "; charset=" + charset[1].lower()

    rules = set()
    if media in {"text/html", "application/xhtml+xml"} and b"content-security-policy" not in headers:
        rules.add("zap-passive-10038-1")
    if parsed.scheme == "https" and b"strict-transport-security" not in headers:
        rules.add("zap-passive-10035-1")
    if b"x-content-type-options" not in headers:
        rules.add("zap-passive-10021")

    # Only the approved origin, method and selected metadata reach ZAP. Never forward arbitrary
    # body text, response header values, original cookie identifiers or the requested path.
    origin_root = urlunsplit((parsed.scheme, parsed.netloc, "/", "", ""))
    output_headers = [(b"Content-Type", mime_header.encode("ascii")), (b"Content-Length", b"0")]
    opt = headers.get(b"x-content-type-options", [])
    if opt and all(value.lower() == b"nosniff" for value in opt):
        output_headers.extend((b"X-Content-Type-Options", value) for value in opt)
    for header in (b"content-security-policy", b"strict-transport-security"):
        output_headers.extend((header, value) for value in headers.get(header, [])
                              if re.fullmatch(RESPONSE_HEADERS[header], value, re.I))
    cookies = headers.get(b"set-cookie", [])
    for index, raw in enumerate(cookies[:16], 1):
        value = cookie_projection(raw, index)
        if value is not None:
            output_headers.append((b"Set-Cookie", value))
            rules.update(COOKIE_RULES if parsed.scheme == "https" else COOKIE_RULES - {"zap-passive-10011"})

    har = {
        "startedDateTime": started.isoformat(), "time": duration,
        "request": {"method": "GET", "url": origin_root, "httpVersion": "HTTP/" + request.http_version.decode(),
                    "cookies": [], "headers": pack_headers([(b"Host", parsed.netloc.encode("ascii"))]),
                    "queryString": [], "headersSize": -1, "bodySize": 0},
        "response": {"status": response.status_code,
                     "statusText": HTTPStatus._value2member_map_.get(response.status_code, HTTPStatus.OK).phrase,
                     "httpVersion": "HTTP/" + response.http_version.decode(),
                     "cookies": [], "headers": pack_headers(output_headers), "redirectURL": "",
                     "content": {"size": 0, "mimeType": media, "text": ""},
                     "headersSize": -1, "bodySize": 0},
        "cache": {}, "timings": {"send": -1, "wait": -1, "receive": -1},
    }
    return AssessmentExchange(har, url, frozenset(rules), "sanitized-metadata"), None


async def submit(settings, payload, client):
    port, key = settings
    # Dedicated offline import only. The body is built internally, and requests are never sent.
    response = await client.post(
        f"http://127.0.0.1:{port}/JSON/exim/action/importHar/",
        headers={"X-ZAP-API-Key": key},
        data={"data": payload, "sendRequests": "false", "maxMessages": "1"},
    )
    response.raise_for_status()
    if response.json().get("Result") != "OK":
        raise passive_zap.ZapUnavailable("ZAP rejected the recorded exchange.")


async def analyze(exchange, response_ref):
    payload = json.dumps({"log": {"version": "1.2", "creator": {"name": "CyberGuard", "version": "1"},
                                   "entries": [exchange.har]}})
    target = exchange.har["request"]["url"]
    # The runtime secures this dedicated profile before writing exchange data or credentials.
    with tempfile.TemporaryDirectory(prefix="assessment-", dir=zap_runtime.DIRECTORY,
                                     ignore_cleanup_errors=True) as directory:
        process, settings = await zap_runtime.isolated_process(Path(directory))
        step = "starting its local service"
        try:
            async with httpx.AsyncClient(trust_env=False, follow_redirects=False, timeout=10) as client:
                async with asyncio.timeout(150):
                    while process.returncode is None:
                        try:
                            status = await passive_zap.health(settings, client=client)
                            break
                        except passive_zap.ZapUnavailable:
                            await asyncio.sleep(.75)
                    else:
                        raise passive_zap.ZapUnavailable("The isolated ZAP process exited.")
                if status["version"] != zap_runtime.VERSION:
                    raise passive_zap.ZapUnavailable("The isolated ZAP process reported an unexpected version.")
                step = "importing the recorded exchange"
                await submit(settings, payload, client)
                step = "waiting for recorded evidence and the passive queue"
                async with asyncio.timeout(45):
                    quiet = False
                    while True:
                        try:
                            messages = await passive_zap.fetch(settings, passive_zap.MESSAGES_PATH, {"baseurl": target}, client=client)
                            queue = await passive_zap.fetch(settings, passive_zap.QUEUE_PATH, client=client)
                        except passive_zap.ZapUnavailable:
                            quiet = False
                            await asyncio.sleep(.75)
                            continue
                        telemetry = {"traffic": passive_zap.read_count(messages, "numberOfMessages"),
                                     "pending": passive_zap.read_count(queue, "recordsToScan")}
                        if telemetry["traffic"] not in {0, 1}:
                            raise passive_zap.ZapUnavailable("ZAP did not identify one isolated recorded exchange.")
                        idle = telemetry == {"traffic": 1, "pending": 0}
                        if quiet and idle:
                            break
                        quiet = idle
                        await asyncio.sleep(.75)
                step = "reading passive alert evidence"
                async with asyncio.timeout(16):
                    while True:
                        try:
                            page = await passive_zap.fetch(settings, passive_zap.ALERT_PATH, {
                                "baseurl": target, "start": 0, "count": passive_zap.MAX_ALERTS,
                            }, client=client)
                            break
                        except passive_zap.ZapUnavailable:
                            await asyncio.sleep(.75)
                alerts = page.get("alerts")
                if not isinstance(alerts, list) or len(alerts) >= passive_zap.MAX_ALERTS:
                    raise passive_zap.ZapUnavailable("ZAP returned incomplete alert evidence.")
                findings = []
                seen = set()
                for alert in alerts:
                    item = passive_zap.safe_finding(alert, None, target, exact_exchange=True)
                    if item:
                        seen.update(item["source_alert_ids"])
                    if item and item["rule"] in exchange.rules:
                        item.update(source_exchange_sha256=sha256(payload.encode()).hexdigest(),
                                    source_kind="current-passive-exchange", response_ref=response_ref,
                                    evidence_representation=exchange.representation,
                                    resource=exchange.resource,
                                    id=f'{item["rule"]}-{sha256(exchange.resource.encode()).hexdigest()[:12]}')
                        if exchange.representation == "sanitized-metadata":
                            item["evidence"] = (
                                f'ZAP returned passive alert {item["source_alert_ids"][0]} from the '
                                "sanitized metadata for the current response."
                            )
                        findings.append(item)
                return findings, {**status, **telemetry, "engine_alert_count": len(seen)}
        except TimeoutError:
            raise passive_zap.ZapUnavailable(f"ZAP timed out while {step}.") from None
        finally:
            await zap_runtime.stop_process(process)
