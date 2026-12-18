"""Review sanitized response metadata without making requests to captured URLs."""
from datetime import timezone
from typing import Annotated, Literal
from urllib.parse import urlsplit, urlunsplit

from pydantic import AwareDatetime, AnyHttpUrl, BaseModel, ConfigDict, Field, UrlConstraints

from .assessment import inspect_response
from .jobs import create, now

Header = Literal["strict-transport-security", "content-security-policy", "x-content-type-options"]
CookieFlag = Literal["secure", "httponly", "samesite"]


class CapturedResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")
    url: Annotated[AnyHttpUrl, UrlConstraints(max_length=2048)]
    method: Literal["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"]
    status: int = Field(ge=200, le=299)
    html: bool
    collected_at: AwareDatetime | None = None
    headers: list[Header] = Field(max_length=3)
    cookies: list[list[CookieFlag]] = Field(max_length=50)


class CaptureImport(BaseModel):
    model_config = ConfigDict(extra="forbid")
    project: str = Field(default="Default workspace", min_length=1, max_length=80)
    responses: list[CapturedResponse] = Field(min_length=1, max_length=20)


def review_capture(capture: CaptureImport):
    first = urlsplit(str(capture.responses[0].url))
    origin = first.scheme, first.netloc
    target = urlunsplit((*origin, "/", "", ""))
    job = create(target, "capture", capture.project.strip() or "Default workspace", [])
    seen = set()
    for entry in capture.responses:
        parsed = urlsplit(str(entry.url))
        if (parsed.scheme, parsed.netloc) != origin or parsed.username is not None or parsed.query or parsed.fragment:
            raise ValueError("Capture responses must share one origin and exclude URL credentials, query strings, and fragments.")
        url = urlunsplit((*origin, parsed.path or "/", "", ""))
        key = (entry.method, url)
        if key in seen:
            raise ValueError("Import at most one response per method and URL path.")
        seen.add(key)
        headers = [(name, "nosniff" if name == "x-content-type-options" else "[present; value omitted]") for name in entry.headers]
        if entry.html:
            headers.append(("content-type", "text/html"))
        headers.extend(("set-cookie", "redacted=redacted; " + "; ".join(flags)) for flags in entry.cookies)
        findings, evidence = inspect_response(url, entry.status, headers, b"", None, 0)
        if entry.method != "GET":
            for finding in findings:
                finding["id"] += "-" + entry.method.lower()
        for finding in findings:
            finding["method"] = entry.method + " · Imported response configuration review"
            finding["evidence"] = "Captured " + entry.method + " response. " + finding["evidence"]
        evidence.update(method=entry.method, duration=None)
        if entry.collected_at:
            evidence["collected_at"] = entry.collected_at.astimezone(timezone.utc).isoformat()
        job["responses"].append(evidence)
        job["findings"].extend(findings)
    times = [row.get("collected_at") for row in job["responses"]]
    if all(times):
        job["collection_time"] = max(times)
    stage = "Offline capture review complete"
    job.update(status="Complete", stage=stage, progress=100, finished=now())
    job["logs"].append({"time": now(), "level": "SUCCESS", "message": stage})
    job["errors"].append("The review uses imported headers and cookie flags. TLS, response bodies, authentication and access controls were outside the review.")
    return job

