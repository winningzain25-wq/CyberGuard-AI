"""Bounded offline reviews of one explicitly supplied artifact."""

import ast
import hashlib
import json
import math
import re
from collections.abc import Callable
from dataclasses import dataclass
from typing import Literal

import yaml
from yaml.events import AliasEvent, CollectionEndEvent, CollectionStartEvent, NodeEvent
from pydantic import BaseModel, ConfigDict, Field

from .assessment import finding
from . import imported_reports, saved_report_adapters
from .jobs import create, now

Mode = Literal["api", "dependency", "source", "container", "artifact"]
MAX_CONTENT = 700_000
MAX_ROWS = 1500
METHODS = ("get", "head", "post", "put", "patch", "delete", "options", "trace")
IDENTIFIER = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9_.@+/-]{0,119}$")
VERSION = re.compile(r"^\d[\da-zA-Z.+-]{0,79}$")
PATH_SEGMENT = re.compile(r"^[A-Za-z0-9_.{}-]{1,55}$")
IMPORT_LABEL = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9 _.-]{0,79}$")
CREDENTIAL_NAME = re.compile(r"(?:^|_)(?:password|secret|api_key|access_token|client_secret)(?:$|_)", re.I)


class ArtifactInput(BaseModel):
    model_config = ConfigDict(extra="forbid")

    mode: Mode
    report_format: Literal["gitleaks", "osv", "trivy", "semgrep", "zap-json", "zap-xml", "nmap-xml"] | None = None
    project: str = Field(default="Default workspace", min_length=1, max_length=80)
    asset: str = Field(pattern=IMPORT_LABEL.pattern, max_length=80)
    authorized: Literal[True]
    content: str = Field(min_length=1, max_length=MAX_CONTENT)


class EngineDescriptor(BaseModel):
    id: Mode
    name: str
    version: str = "1.0.0"
    inputs: list[str]
    available: bool = True
    scope: str = "One supplied artifact for an asset the operator is authorized to review"
    network: bool = False
    execution: bool = False
    max_content_bytes: int = MAX_CONTENT


@dataclass
class Result:
    fields: dict
    findings: list[dict]
    limitations: list[str]


@dataclass(frozen=True)
class Engine:
    descriptor: EngineDescriptor
    analyze: Callable[[str], Result]


def unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("JSON object keys must be unique.")
        result[key] = value
    return result


def reject_nonfinite(_value):
    raise ValueError("Non-finite JSON numbers are invalid.")


def finite_float(value):
    parsed = float(value)
    if not math.isfinite(parsed):
        reject_nonfinite(value)
    return parsed


def parsed_json(content):
    try:
        value = json.loads(content, object_pairs_hook=unique_object, parse_constant=reject_nonfinite, parse_float=finite_float)
    except (ValueError, RecursionError):
        raise ValueError("Supply a valid JSON object with unique keys.") from None
    return value


def document(content):
    value = parsed_json(content)
    if not isinstance(value, dict):
        raise ValueError("Supply a JSON object.")
    return value


def mapping(value):
    return value if isinstance(value, dict) else {}


def sequence(value):
    return value if isinstance(value, list) else []


def identifier(value, fallback="unavailable"):
    return value if isinstance(value, str) and IDENTIFIER.fullmatch(value) else fallback


def redacted_path(value):
    if not isinstance(value, str) or len(value) > 250 or "\\" in value or ":" in value or value.startswith("//"):
        return None
    parts = value.strip("/").split("/")
    if len(parts) > 12 or any(part in {".", ".."} for part in parts):
        return None
    clean = [
        part if PATH_SEGMENT.fullmatch(part) and not part.isdecimal() and len(part) <= 32 else "{redacted}"
        for part in parts if part
    ]
    return ("/" if value.startswith("/") else "") + "/".join(clean)


def observation(rule, title, severity, category, location, evidence, recommendation, cwe=None):
    record = finding(rule, title, severity, category, location, evidence, recommendation, cwe)
    record.update(rule=rule, method="Offline artifact review", references=[])
    return record


def api_review(content):
    data = document(content)
    version = data.get("openapi")
    paths = data.get("paths")
    if not isinstance(version, str) or not re.fullmatch(r"3\.[01]\.\d{1,3}", version) or not isinstance(paths, dict):
        raise ValueError("Supply OpenAPI 3.0 or 3.1 JSON with a paths object.")
    if not 1 <= len(paths) <= 300:
        raise ValueError("The contract must contain 1 to 300 paths.")
    schemes = mapping(mapping(data.get("components")).get("securitySchemes"))
    scheme_types = {"apiKey", "http", "mutualTLS", "oauth2", "openIdConnect"}
    types = sorted({kind for item in schemes.values() if isinstance(kind := mapping(item).get("type"), str) and kind in scheme_types})
    operations = []
    findings = []
    skipped = 0
    for path, path_item in paths.items():
        clean_path = redacted_path(path)
        if not path.startswith("/") or clean_path is None:
            skipped += 1
            continue
        if not isinstance(path_item, dict):
            raise ValueError("Each OpenAPI path item must be an object.")
        if "$ref" in path_item:
            skipped += 1
        for method in METHODS:
            if method not in path_item:
                continue
            operation = path_item[method]
            if not isinstance(operation, dict) or len(operations) >= 400:
                raise ValueError("Supply up to 400 valid OpenAPI operations.")
            security = operation.get("security", data.get("security"))
            if security is not None and (
                not isinstance(security, list) or any(not isinstance(entry, dict) for entry in security)
            ):
                raise ValueError("OpenAPI security requirements must be arrays of objects.")
            requirements = sequence(security)
            optional = any(not entry for entry in requirements)
            undefined_scheme = any(name not in schemes for entry in requirements for name in entry)
            authentication = "Optional" if optional else "Undeclared" if not requirements else "Declared"
            if undefined_scheme:
                authentication = "Unresolved scheme"
            location = method.upper() + " " + clean_path
            operations.append({"method": method.upper(), "path": clean_path, "authentication": authentication,
                               "responses_declared": bool(mapping(operation.get("responses")))})
            if authentication != "Declared":
                findings.append(observation(
                    "api-auth-documentation", "Review the operation authentication declaration", "Info",
                    "API contract", location, "Contract authentication coverage: " + authentication + ".",
                    "Document the intended access policy and verify enforcement independently.",
                ))
    return Result({"openapi": version, "scheme_types": types, "operations": operations, "skipped_paths": skipped}, findings,
                  ["This is a partial contract review. It does not dereference references, validate the full schema, or test runtime authentication or authorization."])


def dependencies(content):
    data = document(content)
    packages = data.get("packages")
    if data.get("lockfileVersion") not in (2, 3) or not isinstance(packages, dict) or "" not in packages:
        raise ValueError("Supply npm package-lock.json version 2 or 3 with a root package entry.")
    if len(packages) > MAX_ROWS * 2:
        raise ValueError("This npm lockfile exceeds the package inventory limit.")
    root = mapping(packages[""])
    direct = set().union(*(mapping(root.get(key)) for key in ("dependencies", "devDependencies", "optionalDependencies", "peerDependencies")))
    component_map = {}
    skipped = 0
    for location, value in packages.items():
        if location == "" or not isinstance(value, dict):
            continue
        candidate = location.rsplit("node_modules/", 1)
        name = identifier(candidate[1] if len(candidate) == 2 else None, "")
        version = value.get("version")
        if not name or not re.fullmatch(r"(?:@[a-zA-Z0-9_.-]+/)?[a-zA-Z0-9_.-]+", name) or not isinstance(version, str) or not VERSION.fullmatch(version):
            skipped += 1
            continue
        key = (name, version)
        component = component_map.setdefault(key, {"name": name, "version": version, "direct": False,
                                                   "license": None, "development_only": True})
        component["direct"] |= name in direct and location == "node_modules/" + name
        component["development_only"] &= value.get("dev") is True
        license_value = value.get("license")
        if isinstance(license_value, str) and re.fullmatch(r"[A-Za-z0-9 .()+-]{1,80}", license_value):
            component["license"] = license_value
    if len(component_map) > MAX_ROWS:
        raise ValueError("The inventory supports up to 1,500 distinct component versions.")
    return Result({"ecosystem": "npm", "components": [component_map[key] for key in sorted(component_map)], "skipped": skipped}, [],
                  ["Versions come from the lockfile. No installed packages, advisory applicability, or repository licenses were independently verified."])


def python_source(content):
    if len(content) > 140_000:
        raise ValueError("Python source review supports up to 140,000 characters.")
    try:
        tree = ast.parse(content, filename="artifact.py")
    except (SyntaxError, ValueError, RecursionError):
        raise ValueError("The supplied file is not supported Python source.") from None
    findings = []
    for index, node in enumerate(ast.walk(tree)):
        if index >= 30_000:
            raise ValueError("The Python syntax tree exceeds the review limit.")
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id in {"eval", "exec"}:
            findings.append(observation(
                "python-dynamic-evaluation", "Dynamic Python evaluation requires review", "Low", "Source code",
                f"artifact.py:{node.lineno}", "The syntax tree contains a direct eval or exec name call.",
                "Review name binding and data flow. Prefer explicit parsing or fixed operations where practical.", "CWE-95",
            ))
        targets = node.targets if isinstance(node, ast.Assign) else [node.target] if isinstance(node, ast.AnnAssign) else []
        if targets and isinstance(node.value, ast.Constant) and isinstance(node.value.value, str) and node.value.value and any(
            isinstance(target, ast.Name) and CREDENTIAL_NAME.search(target.id) for target in targets
        ):
            findings.append(observation(
                "python-credential-literal", "Review a credential-like literal assignment", "Low", "Source code",
                f"artifact.py:{node.lineno}", "A credential-like variable name was assigned a nonempty literal. Value omitted.",
                "Confirm whether the value is a secret. If real, rotate it and load the replacement from secret storage.", "CWE-798",
            ))
        if len(findings) > 250:
            raise ValueError("The source artifact exceeds the findings limit.")
    return Result({"language": "Python", "lines": len(content.splitlines())}, findings,
                  ["This syntax-only review does not resolve name binding or track data flow. Source and literal values are not retained."])


class ComposeLoader(yaml.BaseLoader):
    def construct_mapping(self, node, deep=False):
        result = super().construct_mapping(node, deep=deep)
        if len(result) != len(node.value) or "<<" in result:
            raise ValueError("Compose YAML keys must be unique and cannot use merge keys.")
        return result


def compose_yaml(content):
    try:
        depth = 0
        for count, event in enumerate(yaml.parse(content, Loader=ComposeLoader), 1):
            if isinstance(event, AliasEvent) or (isinstance(event, NodeEvent) and event.anchor is not None):
                raise ValueError("Compose YAML anchors and aliases are not supported.")
            if isinstance(event, (yaml.events.ScalarEvent, CollectionStartEvent)) and event.tag is not None:
                raise ValueError("Explicit Compose YAML tags are not supported.")
            if isinstance(event, CollectionStartEvent):
                depth += 1
            elif isinstance(event, CollectionEndEvent):
                depth -= 1
            if count > 20_000 or depth > 25:
                raise ValueError("Compose YAML exceeds the document nesting or node limit.")
        return yaml.load(content, Loader=ComposeLoader)
    except (yaml.YAMLError, RecursionError):
        raise ValueError("Supply a valid single Compose YAML document.") from None


def compose_review(data, format_name):
    services = mapping(mapping(data).get("services"))
    if not 1 <= len(services) <= 150:
        raise ValueError("Supply a Compose document with 1 to 150 services.")
    findings = []
    for index, settings in enumerate(services.values(), 1):
        if not isinstance(settings, dict):
            raise ValueError("Each Compose service must be an object.")
        privileged = settings.get("privileged")
        for key, enabled, title in (
            ("privileged", privileged is True or (format_name == "Compose YAML" and
             isinstance(privileged, str) and privileged.lower() == "true"), "Compose service requests privileged mode"),
            ("network_mode", settings.get("network_mode") == "host", "Compose service requests host networking"),
            ("pid", settings.get("pid") == "host", "Compose service requests the host PID namespace"),
        ):
            if enabled:
                findings.append(observation(
                    "compose-" + key, title, "Medium", "Infrastructure", f"Compose service {index}",
                    f"The submitted service declaration explicitly sets {key}.",
                    "Remove the setting where possible and document the least privileges the service needs.",
                ))
    return Result({"format": format_name, "services": len(services)}, findings,
                  ["Static review of three explicit service settings. No interpolation, includes or extends are resolved.",
                   "No image was pulled, built, inspected, or started."])


def container_review(content):
    if content.lstrip().startswith("{"):
        return compose_review(document(content), "Compose JSON")
    if re.search(r"(?m)^[ '\"\t]*services['\"]?\s*:", content):
        return compose_review(compose_yaml(content), "Compose YAML")
    stages = 0
    final_user = None
    for line in content.splitlines():
        directive = line.strip().split(None, 1)
        if len(directive) != 2:
            continue
        instruction, value = directive
        if instruction.upper() == "FROM":
            stages += 1
            final_user = None
        elif instruction.upper() == "USER" and stages:
            final_user = value.split("#", 1)[0].strip().split(":", 1)[0]
    if not stages:
        raise ValueError("Supply a Dockerfile with a FROM instruction or a Compose JSON or YAML artifact.")
    findings = []
    if not final_user or final_user.lower() == "root" or re.fullmatch(r"0+", final_user):
        findings.append(observation(
            "docker-final-user", "Review the final container user", "Low", "Infrastructure", "Dockerfile final stage",
            "The final stage sets root or has no explicit non-root USER instruction.",
            "Confirm the base image user and set an explicit least-privilege runtime user where appropriate.",
        ))
    return Result({"format": "Dockerfile", "stages": stages}, findings,
                  ["This review does not resolve base-image users, build arguments or package vulnerabilities."])


def imported_sarif(data):
    runs = data.get("runs")
    if data.get("version") != "2.1.0" or not isinstance(runs, list) or not 1 <= len(runs) <= 20:
        raise ValueError("Supply SARIF 2.1.0 JSON with 1 to 20 runs.")
    findings = []
    seen = set()
    identities = {}
    count = 0
    for run_index, run in enumerate(runs):
        if not isinstance(run, dict):
            raise ValueError("Each SARIF run must be an object.")
        results = run.get("results", [])
        if not isinstance(results, list):
            raise ValueError("SARIF results must be an array.")
        for result_index, raw in enumerate(results):
            count += 1
            if count > 400:
                raise ValueError("This SARIF import supports at most 400 results.")
            if not isinstance(raw, dict):
                raise ValueError("Each SARIF result must be an object.")
            rule = identifier(raw.get("ruleId"), "unlabeled")
            severity = {"error": "High", "warning": "Medium", "note": "Info", "none": "Info"}.get(
                identifier(raw.get("level"), ""), "Info"
            )
            first = next(iter(sequence(raw.get("locations"))), {})
            physical = mapping(mapping(first).get("physicalLocation"))
            uri = mapping(physical.get("artifactLocation")).get("uri")
            path = redacted_path(uri) if isinstance(uri, str) and not uri.startswith("/") else None
            line = mapping(physical.get("region")).get("startLine")
            resource = (path or "Imported result") + (f":{line}" if type(line) is int and 1 <= line <= 10_000_000 else "")
            # Redacted locations are for display. They cannot establish identity.
            canonical = json.dumps(raw, sort_keys=True, ensure_ascii=True, separators=(",", ":"))
            exact = (run_index, hashlib.sha256(canonical.encode()).digest())
            if exact in seen:
                continue
            seen.add(exact)
            key = (rule, resource, severity)
            ordinal = identities.get(key, 0)
            identities[key] = ordinal + 1
            identity = key if ordinal == 0 else (*key, ordinal)
            result = observation(
                "import-" + hashlib.sha256(repr(identity).encode()).hexdigest()[:16], "Imported security observation",
                severity, "Imported evidence", resource, "An external report supplied rule " + rule + ".",
                "Review the original record locally and confirm the rule applies before assigning remediation.",
            )
            result.update(confidence="Unverified", reported_rule=rule,
                          source_locator=f"/runs/{run_index}/results/{result_index}")
            findings.append(result)
    return Result({"format": "SARIF 2.1.0", "reported": count, "deduplicated": count - len(findings)}, findings,
                  ["Reported severities are unverified. Messages, code snippets, absolute paths and arbitrary properties were omitted.",
                   "Only exact duplicate results within the same run were collapsed."])



PACKAGE_NAME = re.compile(r"(?:@[a-zA-Z0-9_.-]+/)?[a-zA-Z0-9_.-]{1,120}")
IMPORTED_SEVERITY = {"critical": "Critical", "high": "High", "moderate": "Medium",
                     "low": "Low", "info": "Info"}


def package_name(value):
    return isinstance(value, str) and len(value) <= 120 and bool(PACKAGE_NAME.fullmatch(value))


def imported_npm_audit(data):
    entries = data.get("vulnerabilities")
    if type(data.get("auditReportVersion")) is not int or data["auditReportVersion"] != 2 or not isinstance(entries, dict):
        raise ValueError("Supply an npm audit version 2 JSON report with a vulnerabilities object.")
    if len(entries) > 400:
        raise ValueError("This npm audit import supports up to 400 package results.")
    findings = []
    for name, raw in sorted(entries.items()):
        item = mapping(raw)
        severity = item.get("severity")
        if (not package_name(name) or item.get("name", name) != name
                or not isinstance(severity, str) or severity not in IMPORTED_SEVERITY):
            raise ValueError("Each npm audit result needs a valid package name and reported severity.")
        result = observation(
            "npm-audit-package", "Imported npm audit package observation", IMPORTED_SEVERITY[severity],
            "Imported evidence", name, "The submitted npm audit report lists this package.",
            "Confirm the applicable version and dependency path against the local lockfile before assigning remediation.",
        )
        result.update(confidence="Unverified", source_locator="/vulnerabilities/" + name.replace("~", "~0").replace("/", "~1"))
        findings.append(result)
    return Result({"format": "npm audit v2", "reported": len(findings)}, findings,
                  ["One row per package in the supplied report. Advisory text, URLs, dependency paths and fix commands are omitted.",
                   "Reported severity and advisory applicability have not been independently verified."])


def imported_cyclonedx(data):
    components = data.get("components", [])
    if data.get("specVersion") not in ("1.4", "1.5", "1.6") or type(data.get("version")) is not int or data["version"] < 1:
        raise ValueError("Supply a CycloneDX 1.4 to 1.6 JSON BOM with a positive document version.")
    if not isinstance(components, list) or len(components) > MAX_ROWS:
        raise ValueError("Supply up to 1,500 top-level CycloneDX components.")
    rows = {}
    for index, raw in enumerate(components):
        item = mapping(raw)
        kind, name, version = (item.get(key) for key in ("type", "name", "version"))
        if (not isinstance(kind, str) or not re.fullmatch(r"[a-z-]{1,32}", kind)
                or not package_name(name)
                or (version is not None and (not isinstance(version, str) or not
                    re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9.+_~-]{0,79}", version)))):
            raise ValueError("CycloneDX components need a supported type, name and optional version.")
        rows.setdefault((kind, name, version), {"type": kind, "name": name, "version": version,
                                                  "source_locator": f"/components/{index}"})
    return Result({"format": "CycloneDX " + data["specVersion"], "reported": len(components),
                   "normalized_display_rows": len(rows), "components": list(rows.values())}, [],
                  ["Top-level component inventory only. Identical displayed type, name and version are grouped.",
                   "Nested components, pedigree, dependency edges, vulnerabilities and arbitrary properties were omitted."])


def evidence_document(content):
    data = document(content)
    formats = [parse for marker, parse in (("runs", imported_sarif), ("auditReportVersion", imported_npm_audit),
                                           ("bomFormat", imported_cyclonedx)) if marker in data]
    if len(formats) != 1 or ("bomFormat" in data and data["bomFormat"] != "CycloneDX"):
        raise ValueError("Supply one supported report: SARIF 2.1.0, npm audit v2, or CycloneDX JSON.")
    return formats[0](data)


ENGINES = {
    "api": Engine(EngineDescriptor(id="api", name="API Contract Security", inputs=["OpenAPI 3.0/3.1 JSON"]), api_review),
    "dependency": Engine(EngineDescriptor(id="dependency", name="Dependency Inventory", inputs=["npm lockfile v2/v3 JSON"]), dependencies),
    "source": Engine(EngineDescriptor(id="source", name="Python Source Review", inputs=["Single Python source file"]), python_source),
    "container": Engine(EngineDescriptor(id="container", name="Container Configuration", inputs=["Dockerfile", "Docker Compose JSON/YAML"]), container_review),
    "artifact": Engine(EngineDescriptor(id="artifact", name="Imported Security Evidence", version="1.1.0", inputs=["SARIF 2.1.0 JSON", "npm audit v2 JSON", "CycloneDX 1.4?1.6 JSON", "Gitleaks JSON", "OSV-Scanner JSON", "Trivy JSON", "Semgrep CE JSON", "OWASP ZAP JSON/XML", "Nmap XML"]), evidence_document),
}


REPORT_TOOLS = {**imported_reports.TOOLS, **saved_report_adapters.FORMATS}


def saved_report(content, report_format):
    tool = REPORT_TOOLS[report_format]
    records = saved_report_adapters.normalize(report_format, content, parsed_json)
    inventory_only = report_format == "nmap-xml"
    title = "Saved open service inventory" if inventory_only else "Imported OWASP ZAP observation"
    findings = []
    for index, row in enumerate(records, 1):
        result = observation("import-" + report_format, title, row.severity, "Imported evidence",
                             f"Report item {index}", f"{row.subject}. {row.count} matching saved entries.",
                             "Review the original saved entry and confirm scope and applicability.")
        result.update(confidence="Unverified", source_locator=row.locator, source_tool=tool,
                      source_occurrences=row.count)
        findings.append(result)
    fields = {"format": f"{tool} {report_format.rsplit('-', 1)[1].upper()}", "reported": len(findings),
              "duplicates_collapsed": sum(row.count - 1 for row in records)}
    return Result(fields, findings, [
        "Saved source observations and producer severities remain unverified.",
        "Addresses, URLs, payloads, messages, commands and script output are omitted.",
        "Open service records are inventory, with no vulnerability determination." if inventory_only
        else "Duplicate ZAP entries use source site, rule, resource, method and parameter within the report.",
    ])


def named_report(content, report_format):
    if report_format in saved_report_adapters.FORMATS:
        return saved_report(content, report_format)
    tool = REPORT_TOOLS[report_format]
    records = imported_reports.normalize(report_format, parsed_json(content))
    findings = []
    for index, row in enumerate(records, 1):
        evidence = f"{tool} reported a saved observation."
        if row.advisory_id:
            evidence += f" Reported advisory: {row.advisory_id}."
        result = observation(
            "import-" + report_format, f"Imported {tool} observation", row.severity, "Imported evidence",
            f"Report item {index}", evidence,
            "Review the matching source-report entry locally and confirm applicability before remediation.",
        )
        result.update(confidence="Unverified", source_locator=row.locator, source_tool=tool,
                      source_advisory=row.advisory_id)
        findings.append(result)
    limitations = ["Producer selected by the operator. Findings and any reported severity remain unverified.",
                   "Files, code, package details, messages, secret material and arbitrary report fields were omitted."]
    if report_format == "trivy":
        limitations.append("This importer includes vulnerability entries only; other Trivy result types are omitted.")
    return Result({"format": f"{tool} JSON", "reported": len(findings)}, findings, limitations)


def review_artifact(body: ArtifactInput):
    engine = ENGINES[body.mode]
    try:
        content_bytes = body.content.encode("utf-8")
    except UnicodeError:
        raise ValueError("The supplied artifact must be valid UTF-8 text.") from None
    if len(content_bytes) > MAX_CONTENT:
        raise ValueError("The supplied artifact exceeds the 700,000 byte review limit.")
    if body.report_format and body.mode != "artifact":
        raise ValueError("Named report formats are available only in Imported Security Evidence.")
    result = named_report(body.content, body.report_format) if body.report_format else engine.analyze(body.content)
    descriptor = engine.descriptor
    if body.report_format:
        descriptor = descriptor.model_copy(update={"version": "1.0.0",
                                                      "name": REPORT_TOOLS[body.report_format] + " Report Import"})
    job = create(body.asset, body.mode, body.project.strip() or "Default workspace", [])
    finished = now()
    distinct = {item["id"]: item for item in result.findings}
    for item in distinct.values():
        item.update(engine=descriptor.id, engine_version=descriptor.version, observed_at=finished,
                    evidence_id=hashlib.sha256(f"{job['id']}:{item['id']}".encode()).hexdigest()[:24])
    job.update(
        status="Complete", progress=100, stage="Offline artifact review complete", finished=finished,
        findings=list(distinct.values()), errors=result.limitations,
        artifact={"engine": descriptor.model_dump(), "sha256": hashlib.sha256(content_bytes).hexdigest(),
                  "bytes": len(content_bytes), "inventory": result.fields},
    )
    job["logs"].extend([
        {"time": job["created"], "level": "INFO", "message": "Operator recorded authorization for the supplied artifact"},
        {"time": finished, "level": "SUCCESS", "message": job["stage"]},
    ])
    return job
