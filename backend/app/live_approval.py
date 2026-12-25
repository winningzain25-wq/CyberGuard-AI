"""Operator-managed scopes and DNS proof for bounded configuration reviews."""
from dataclasses import dataclass
from datetime import datetime, timezone
import json
import os
import re
from urllib.parse import urlsplit, urlunsplit

import dns.asyncresolver
import dns.exception
import dns.resolver

from .assessment import authorize_private_target, normalize

ENV = "CYBERGUARD_LIVE_APPROVALS"
PATH = re.compile(r"/[A-Za-z0-9._~/-]{0,249}")
TOKEN = re.compile(r"[a-f0-9]{32,64}")


def utc_now():
    return datetime.now(timezone.utc)


def strict_path(path):
    if not isinstance(path, str) or not PATH.fullmatch(path) or "//" in path or (
        {".", ".."} & set(path.split("/"))
    ):
        raise ValueError("Use an exact, plain URL path without escapes or dot segments in the approved scope.")
    return path


def url_origin(url):
    parsed = urlsplit(url)
    return urlunsplit((parsed.scheme, parsed.netloc, "", "", ""))


@dataclass(frozen=True)
class Approval:
    project: str
    origin: str
    paths: frozenset[str]
    expiry: datetime
    mode: str
    token: str | None

    def require(self, target):
        if self.expiry <= utc_now():
            raise PermissionError("Website authorization expired. Renew the approval before sending another request.")
        if url_origin(target) != self.origin or urlsplit(target).path not in self.paths:
            raise PermissionError("The URL is outside the approved origin and exact path scope.")


def read_approvals():
    try:
        raw = os.getenv(ENV, "[]")
        if len(raw) > 64_000:
            raise ValueError()
        rows = json.loads(raw)
        if not isinstance(rows, list) or len(rows) > 100:
            raise ValueError()
        output = {}
        for row in rows:
            if not isinstance(row, dict) or set(row) - {"project", "origin", "paths", "expires", "mode", "token"}:
                raise ValueError()
            origin = row["origin"]
            if not isinstance(origin, str) or "://" not in origin or url_origin(normalize(origin)) != origin or (
                urlsplit(origin).path not in {"", "/"} or urlsplit(origin).fragment
            ):
                raise ValueError()
            project, paths, mode = row["project"], row["paths"], row.get("mode", "public")
            token = row.get("token")
            if not isinstance(project, str) or not 1 <= len(project) <= 80 or project.strip() != project:
                raise ValueError()
            if not isinstance(paths, list) or not 1 <= len(paths) <= 20 or mode not in {"public", "private"}:
                raise ValueError()
            expiry = datetime.fromisoformat(row["expires"])
            if expiry.tzinfo is None or (mode == "public" and (not isinstance(token, str) or not TOKEN.fullmatch(token))):
                raise ValueError()
            if mode == "private" and token is not None:
                raise ValueError()
            key = project, origin, mode
            if key in output:
                raise ValueError()
            output[key] = Approval(project, origin, frozenset(strict_path(path) for path in paths), expiry, mode, token)
        return output
    except (TypeError, ValueError, KeyError, RecursionError):
        raise ValueError(f"The server's {ENV} approval registry is invalid.") from None


async def confirm_ownership(host, token):
    resolver = dns.asyncresolver.Resolver()
    try:
        answer = await resolver.resolve(f"_cyberguard-verification.{host}.", "TXT", search=False, lifetime=3)
    except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
        return False
    except (dns.exception.DNSException, OSError):
        raise PermissionError("Domain ownership could not be verified because the DNS lookup failed.") from None
    expected = f"cyberguard-verification={token}".encode()
    return any(b"".join(record.strings) == expected for record in answer)


async def authorize(target, profile, project):
    mode = "private" if profile == "private" else "public"
    address, lab = None, False
    if mode == "private":
        target, address, lab = authorize_private_target(
            target, os.getenv("PRIVATE_ASSESSMENT_SCOPES") or "{}", os.getenv("LOCAL_LAB_SCOPES") or "{}")
        if lab:
            return target, address, lab, None
    else:
        target = normalize(target)
    strict_path(urlsplit(target).path)
    approval = read_approvals().get((project, url_origin(target), mode))
    if approval is None:
        raise PermissionError("This website origin needs operator approval for the selected project.")
    approval.require(target)
    if approval.token and not await confirm_ownership(urlsplit(target).hostname, approval.token):
        raise PermissionError("The configured DNS TXT ownership proof was not found.")
    approval.require(target)
    return target, address, lab, approval
