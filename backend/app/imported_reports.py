
"""Allowlisted normalization for saved third-party JSON reports."""
from dataclasses import dataclass
import re

TOOLS = {"gitleaks": "Gitleaks", "osv": "OSV-Scanner", "trivy": "Trivy", "semgrep": "Semgrep CE"}
LIMIT = 400
SEVERITY = {"CRITICAL": "Critical", "HIGH": "High", "MEDIUM": "Medium", "LOW": "Low",
            "ERROR": "High", "WARNING": "Medium", "INFO": "Info", "UNKNOWN": "Info", "INVENTORY": "Info"}
PUBLIC_ID = re.compile(r"(?:CVE-[0-9]{4}-[0-9]{4,10}|GHSA-[23456789cfghjmpqrvwx]{4}(?:-[23456789cfghjmpqrvwx]{4}){2})\Z")


@dataclass(frozen=True)
class Observation:
    locator: str
    severity: str = "Info"
    advisory_id: str | None = None


def object_at(value):
    if not isinstance(value, dict):
        raise ValueError("A report entry must be a JSON object.")
    return value


def rows(value):
    if not isinstance(value, list) or len(value) > LIMIT:
        raise ValueError("A report array must contain at most 400 entries.")
    for index, item in enumerate(value):
        yield index, object_at(item)


def string_present(value):
    return isinstance(value, str) and bool(value.strip())


def advisory(locator, value, severity=None):
    if not string_present(value):
        raise ValueError("A dependency observation requires a reported advisory identifier.")
    identifier = value if PUBLIC_ID.fullmatch(value) else None
    level = SEVERITY.get(severity, "Info") if isinstance(severity, str) else "Info"
    return Observation(locator, level, identifier)


def gitleaks(document):
    for index, item in rows(document):
        if not string_present(item.get("RuleID")) or not string_present(item.get("File")):
            raise ValueError("A Gitleaks entry requires RuleID and File fields.")
        yield Observation(f"/{index}")


def osv(document):
    for index, result in rows(object_at(document).get("results")):
        object_at(result.get("source"))
        for package_index, package in rows(result.get("packages")):
            package_info = object_at(package.get("package"))
            if not string_present(package_info.get("name")):
                raise ValueError("An OSV-Scanner package entry requires a package name.")
            for finding_index, item in rows(package.get("vulnerabilities", [])):
                yield advisory(f"/results/{index}/packages/{package_index}/vulnerabilities/{finding_index}", item.get("id"))


def trivy(document):
    report = object_at(document)
    if type(report.get("SchemaVersion")) is not int or report["SchemaVersion"] != 2:
        raise ValueError("Supply a Trivy report with SchemaVersion 2.")
    if "Results" not in report:
        raise ValueError("A Trivy report requires the Results field.")
    results = report["Results"]
    for index, result in rows([] if results is None else results):
        if not string_present(result.get("Target")):
            raise ValueError("A Trivy result requires a Target field.")
        vulnerabilities = result.get("Vulnerabilities")
        for finding_index, item in rows([] if vulnerabilities is None else vulnerabilities):
            yield advisory(f"/Results/{index}/Vulnerabilities/{finding_index}", item.get("VulnerabilityID"), item.get("Severity"))


def semgrep(document):
    report = object_at(document)
    if not string_present(report.get("version")):
        raise ValueError("A Semgrep CLI report requires the producer version field.")
    for index, item in rows(report.get("results")):
        if not string_present(item.get("check_id")) or not string_present(item.get("path")):
            raise ValueError("A Semgrep entry requires check_id and path fields.")
        severity = object_at(item.get("extra")).get("severity")
        if not isinstance(severity, str) or severity not in SEVERITY:
            raise ValueError("The Semgrep entry has an unsupported severity.")
        yield Observation(f"/results/{index}", SEVERITY[severity])


PARSERS = {"gitleaks": gitleaks, "osv": osv, "trivy": trivy, "semgrep": semgrep}


def normalize(format_name, document):
    output = []
    for item in PARSERS[format_name](document):
        if len(output) == LIMIT:
            raise ValueError("A named report supports at most 400 observations.")
        output.append(item)
    return output
