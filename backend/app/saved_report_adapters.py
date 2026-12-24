"""Bounded offline readers for saved ZAP reports and Nmap service inventory."""
from collections import defaultdict
from dataclasses import dataclass
from ipaddress import ip_address
import re
from xml.etree import ElementTree as xml


FORMATS = {"zap-json": "OWASP ZAP", "zap-xml": "OWASP ZAP", "nmap-xml": "Nmap"}
MAX_ENTRIES = 400
LEVELS = ("Info", "Low", "Medium", "High")


@dataclass(frozen=True)
class Entry:
    locator: str
    severity: str
    count: int
    subject: str


class BoundedTree(xml.TreeBuilder):
    def __init__(self):
        super().__init__()
        self.depth = 0
        self.nodes = 0

    def start(self, tag, attrs):
        self.depth += 1
        self.nodes += 1
        if self.depth > 24 or self.nodes > 12000:
            raise ValueError("XML report is too deeply nested or has too many elements.")
        return super().start(tag, attrs)

    def end(self, tag):
        self.depth -= 1
        return super().end(tag)

    def doctype(self, *_):
        raise ValueError("External and custom XML declarations are disabled.")


def tree(content, root_tag):
    if root_tag == "nmaprun":
        # Nmap emits an empty declaration. Accept only this literal form.
        content = re.sub(r"\A(\ufeff?(?:<\?xml[^?]*\?>)?\s*)<!DOCTYPE nmaprun>", r"\1", content, count=1)
    try:
        root = xml.fromstring(content, parser=xml.XMLParser(target=BoundedTree()))
    except (xml.ParseError, LookupError, RecursionError):
        raise ValueError("Supply valid XML in the selected report format.") from None
    if root.tag != root_tag:
        raise ValueError("The XML root does not match the selected report format.")
    return root


def list_of_objects(value):
    if not isinstance(value, list) or len(value) > MAX_ENTRIES or any(not isinstance(row, dict) for row in value):
        raise ValueError("Expected a report array of at most 400 objects.")
    return value


def number(value, maximum, minimum=0):
    if type(value) is int:
        result = value
    elif isinstance(value, str) and re.fullmatch(r"[0-9]{1,10}", value):
        result = int(value)
    else:
        raise ValueError("A required numeric report field is invalid.")
    if not minimum <= result <= maximum:
        raise ValueError("A numeric report field is outside its supported range.")
    return result


def required_text(value):
    if not isinstance(value, str) or not value.strip() or len(value) > 4096:
        raise ValueError("A required report identifier is missing or too long.")
    return value


def zap_json(doc):
    if not isinstance(doc, dict):
        raise ValueError("Supply a ZAP JSON report with a site array.")
    for s, site in enumerate(list_of_objects(doc.get("site"))):
        name = required_text(site.get("@name"))
        for a, alert in enumerate(list_of_objects(site.get("alerts"))):
            plugin = number(alert.get("pluginid"), 999999999, 1)
            risk = number(alert.get("riskcode"), 3)
            for i, item in enumerate(list_of_objects(alert.get("instances", [])) or [None]):
                locator = f"/site/{s}/alerts/{a}"
                resource = ("", "", "") if item is None else (
                    required_text(item.get("uri")), required_text(item.get("method", "GET")), required_text(item.get("param") or "-"))
                yield (name, plugin, *resource), risk, locator if item is None else f"{locator}/instances/{i}"


def zap_xml(content):
    root = tree(content, "OWASPZAPReport")
    if any(element.tag != "site" for element in root) and not root.findall("site"):
        raise ValueError("No supported ZAP site elements were found.")
    for s, site in enumerate(root.findall("site")):
        name = required_text(site.get("name"))
        alerts = site.find("alerts")
        if alerts is None:
            raise ValueError("The ZAP site is missing its alerts element.")
        for a, alert in enumerate(alerts.findall("alertitem")):
            plugin = number(alert.findtext("pluginid"), 999999999, 1)
            risk = number(alert.findtext("riskcode"), 3)
            for i, item in enumerate(alert.findall("instances/instance") or [None]):
                locator = f"/site/{s}/alerts/{a}"
                resource = ("", "", "") if item is None else (
                    required_text(item.findtext("uri")), required_text(item.findtext("method", default="GET")),
                    required_text(item.findtext("param") or "-"))
                yield (name, plugin, *resource), risk, locator if item is None else f"{locator}/instances/{i}"


def nmap_xml(content):
    root = tree(content, "nmaprun")
    if root.get("scanner") != "nmap":
        raise ValueError("The selected inventory is missing the Nmap scanner identifier.")
    for h, host in enumerate(root.findall("host")):
        addresses = host.findall("address")
        candidates = []
        for address in addresses:
            if address.get("addrtype") in {"ipv4", "ipv6"}:
                try:
                    candidates.append(ip_address(address.get("addr")))
                except ValueError:
                    raise ValueError("Invalid saved Nmap IP address.") from None
        ports = host.findall("ports/port")
        if ports and not candidates:
            raise ValueError("A saved Nmap host with ports requires an IP address.")
        identity = tuple(sorted(str(address) for address in candidates))
        for p, item in enumerate(ports):
            protocol = item.get("protocol")
            if protocol not in {"tcp", "udp", "sctp", "ip"}:
                raise ValueError("Unsupported saved port protocol.")
            port = number(item.get("portid"), 255 if protocol == "ip" else 65535)
            state = item.find("state")
            if state is None or state.get("state") not in {"open", "closed", "filtered", "unfiltered", "open|filtered", "closed|filtered"}:
                raise ValueError("Unsupported or missing saved port state.")
            if state.get("state") == "open":
                yield (identity, protocol, port), 0, f"/host/{h}/ports/{p}"


def normalize(format_name, content, json_parser):
    if format_name == "zap-json":
        entries = zap_json(json_parser(content))
    elif format_name == "zap-xml":
        entries = zap_xml(content)
    else:
        entries = nmap_xml(content)
    saved = {}
    counts = defaultdict(int)
    for index, (key, risk, locator) in enumerate(entries):
        if index == MAX_ENTRIES:
            raise ValueError("Saved reports support at most 400 source observations.")
        counts[key] += 1
        if key not in saved or risk > saved[key][0]:
            saved[key] = (risk, locator)
    output = []
    for key, (risk, locator) in saved.items():
        subject = f"Saved open {key[1].upper()} port {key[2]}" if format_name == "nmap-xml" else f"ZAP rule {key[1]}"
        output.append(Entry(locator, LEVELS[risk], counts[key], subject))
    return output
