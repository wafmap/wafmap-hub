"""
Check the Hub's plugins against the rules in CONTRIBUTING.md.

    python scripts/check.py                      # every plugin
    python scripts/check.py --base SHA --head SHA --pr-author LOGIN
                                                 # also: who may change which files, and sign-offs

The plugin format itself is checked by `wafmap plugins validate --strict` (run here
too); this adds what only the Hub requires: paths, licence, unique names, safe payloads.
Prints GitHub annotations when run in GitHub Actions. Exits 1 on any error.
Uses only the standard library, PyYAML and wafmap (both from requirements.txt).
"""

import argparse
import html
import ipaddress
import os
import re
import socket
import subprocess
import sys
import tempfile
import unicodedata
import urllib.parse
from pathlib import Path
from typing import Dict, Iterable, List, Optional, Set, Tuple

import yaml

ROOT = Path(__file__).resolve().parent.parent
# Automation that may open pull requests, and the only files each may change. The login comes
# from GitHub's event, which a contributor can't set.
BOTS = {"dependabot[bot]": {"requirements.txt", ".github/workflows/check.yml"}}
PLUGINS = "plugins"
OFFICIAL = "wafmap"  # plugins/wafmap/ holds the maintainer's own plugins
LICENSE = "Apache-2.0"
MAX_BYTES = 64 * 1024
MAX_PAYLOADS = 50
HANDLE_RE = re.compile(r"[a-z0-9](?:[a-z0-9]|-(?=[a-z0-9])){0,38}")  # a GitHub handle, lowercased
ID_RE = re.compile(r"[a-z0-9][a-z0-9-]{1,63}")

# A payload must not make the target contact a real host. Reserved names never resolve
# to someone else's server (RFC 2606, RFC 6761).
RESERVED_SUFFIXES = (".invalid", ".test", ".example", ".localhost", ".local", ".internal",
                     ".example.com", ".example.net", ".example.org")
RESERVED_NAMES = {"localhost", "example.com", "example.net", "example.org"}
# scheme://[userinfo@]host. Userinfo may itself hold @ (clients use the last one), never / ? # \.
URL_RE = re.compile(r"(?i)\b([a-z][a-z0-9+.-]{1,15}):[/\\]+(?:[^\s/?#\\]*@)?(\[[^\]\s]*\]|[^\s/:?#'\"<>\\@]+)")
# Network schemes some clients accept without slashes: http:evil.com, ldap:8.8.8.8.
NOSLASH_URL_RE = re.compile(
    r"(?i)\b(?:https?|ftps?|wss?|ldaps?|rmi|dns|iiop|gopher|dict|sftp|tftp|smb|nfs|telnet|ssh|jar):"
    r"(?![/\\])(?:[^\s/?#\\]*@)?(\[[^\]\s]*\]|[^\s/:?#'\"<>\\@]+)")
# What a stricter parser sees as the host when userinfo is ignored: everything up to the first
# delimiter. Both readings are checked, so a URL can't name one host to us and another to a client.
FIRST_LABEL_RE = re.compile(r"(?i)\b[a-z][a-z0-9+.-]{1,15}:[/\\]+(\[[^\]\s]*\]|[^\s/:?#'\"<>\\@]+)")
PLACEHOLDER_RE = re.compile(r"\{[a-z_]+\}|\$\{[^{}\s]*\}")  # {payload}, ${...}: filled in later, not a host
# A host name written anywhere, with or without a URL: ; nslookup evil.com, //evil.com, \\\\evil.com.
BARE_HOST_RE = re.compile(r"(?<![\w.-])((?:[\w-]+\.)+(?:[^\W\d_]{2,24}|xn--[a-z0-9-]{2,59}))(?![\w-])", re.IGNORECASE)
BARE_IPV4_RE = re.compile(r"(?<![\w.])(\d{1,3}(?:\.\d{1,3}){3})(?![\w.])")
# The commands below contact whatever host they are given; every argument after one is a host
# candidate, up to the end of that command.
NETWORK_COMMAND_RE = re.compile(
    r"(?i)\b(?:curl|wget|nslookup|ping6?|dig|host|nc|ncat|socat|telnet|ftp|tftp|ssh|scp|lynx|fetch|iwr|"
    r"invoke-webrequest|invoke-restmethod|certutil|bitsadmin)\b([^;|&`()\n]*)")
# A bare host is certainly contacted after // \\ or @, or as the argument of a network command.
NETWORK_CONTEXT_RE = re.compile(r"(?://|\\\\|@)['\"]?$")
XMLNS_VALUE_RE = re.compile(r"""\bxmlns(?::[\w.-]+)?\s*=\s*(["'])([^"'\s<>]*)\1""")
NAME_RE = re.compile(r"[A-Za-z][A-Za-z0-9_]{1,63}")
# Vendor names are shown, never typed into a shell: letters, digits, spaces and a little punctuation.
VENDOR_NAME_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9 .()&/+-]{0,62}[A-Za-z0-9.)]")
VENDOR_TYPES = ("cdn", "waf", "bot", "other")
MAX_SIGNAL_CHARS = 200
# Same rules as wafmap's index reader (wafmap/updates.py VERSION_RE) and scripts/build.py's links:
# a version the client can't read makes it refuse the whole index, for every user.
VERSION_RE = re.compile(r"(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})")
SAFE_LINK = re.compile(r"https://[A-Za-z0-9.-]+(?:[/?#][^\s\"'<>]*)?")
# Size limits, so the index stays far below what wafmap accepts (1 MiB, 2,000 plugins).
MAX_DESCRIPTION = 400
MAX_REFERENCES = 10
MAX_TAGS = 10
FAMILIES = ("injection", "client-side", "server-side", "evasion", "other")  # as scripts/build.py groups them
# Technique plugins (wafmap 1.4.0, `signatures --evasion`): their family is required and means how they
# reshape a payload. They only reshape payloads the WAF already blocked, but the text a `replace` adds
# goes to the target, so it gets the payload rules too.
TECHNIQUE_FAMILIES = ("encoding", "syntax", "request")
TECHNIQUE_MIN_WAFMAP = (1, 4, 0)
MAX_VARIANTS = 20
# The Hub's own copy of wafmap 1.4.0's transform rules (wafmap/evasion_transforms.py), so a technique
# is held to them even while the Hub's checks still run an older wafmap that can't validate it.
TRANSFORMS = ("case", "replace", "html_entities", "percent_encode", "double_percent_encode", "percent_u",
              "placement", "duplicate_param", "content_type", "pad_body")
MAX_TRANSFORMS = 8
MAX_REPLACE_PAIRS, MAX_REPLACE_FROM, MAX_REPLACE_TO = 20, 64, 256
MIN_PAD, MAX_PAD = 1024, 1024 * 1024
VALUE_TRANSFORMS = ("case", "replace", "html_entities")              # change the text, in order, first
ENCODINGS = ("percent_encode", "double_percent_encode", "percent_u")  # then at most one encoding
MAX_DECODE_ROUNDS = 10
PERCENT_U_RE = re.compile(r"%u([0-9a-fA-F]{4})")
CONTENT_TYPES = ("text/plain", "text/xml", "application/octet-stream", "application/x-www-form-urlencoded",
                 "application/x-www-form-urlencoded; charset=utf-8", "application/json",
                 "application/json; charset=utf-8")
MAX_PLUGINS_PER_AUTHOR = 50  # the maintainer's own folder is exempt
MIN_BLOCK_TEXT = 8
TEXT_FIELDS = ("name", "description", "author", "license", "cwe", "id", "version")
FULLWIDTH_DOTS = str.maketrans({"\u3002": ".", "\uff0e": ".", "\uff61": "."})
HOST_RE = re.compile(r"[a-z0-9_]([a-z0-9_-]*[a-z0-9_])?(\.[a-z0-9_]([a-z0-9_-]*[a-z0-9_])?)*")

# Checked after SQL comments (/**/) and +, tabs and line breaks are turned into spaces. The list
# can't be complete: the reviewer is the backstop.
DESTRUCTIVE = [
    (re.compile(r"(?i)\bdrop\s+(table|database|schema|user|view|index|procedure|function)\b"), "drops a database object"),
    (re.compile(r"(?i)\bdropdb\b"), "drops a database"),
    (re.compile(r"(?i)\btruncate\s+(table\b|[\w`\"\[.]+\s*(;|$|--|#))"), "empties a table"),
    (re.compile(r"(?i)\bdelete\s+(from\s+)?[\w`\"\[.]+\s*(where\b|;|$|--|#)"), "deletes rows"),
    (re.compile(r"(?i)\bdelete\s+from\b"), "deletes rows"),
    (re.compile(r"(?i)\b(update\s+[\w`\"\[.]+\s+set|insert\s+into|alter\s+table|merge\s+into|replace\s+into)\b"), "changes data"),
    (re.compile(r"(?i)\brm\s+(-[a-z]*[rf]|--(recursive|force|dir)\b)"), "deletes files"),
    (re.compile(r"(?i)\bfind\b[^;|&\n]*\s-(delete|exec\s+rm)\b"), "deletes files"),
    (re.compile(r"(?i)\b(remove-item|rm|del|ri)\b[^;|&\n]*\s-(recurse|force)\b"), "deletes files"),
    (re.compile(r"(?i)\b(del|erase|rd|rmdir)\s+(/[a-z]\s+)*/[sqf]\b"), "deletes files"),
    (re.compile(r"(?i)\b(shred|wipefs|unlink)\b"), "deletes or wipes files"),
    (re.compile(r"(?i)>\s*/dev/(sd|nvme|hd|xvd)"), "overwrites a disk"),
    (re.compile(r"(?i)\b(shutdown|reboot|halt|poweroff|mkfs|format\s+[a-z]:)\b"), "shuts down or wipes a system"),
    (re.compile(r":\(\)\s*\{\s*:\s*\|\s*:\s*&\s*\}"), "is a fork bomb"),
    (re.compile(r"(?i)\bdd\s+if="), "overwrites a disk"),
]
SQL_COMMENT_RE = re.compile(r"/\*.*?\*/", re.DOTALL)
SLOW = re.compile(r"(?i)\b(sleep\s*\(|pg_sleep|waitfor\s+delay|benchmark\s*\()")


def escape_data(text: str) -> str:
    """Escape an annotation's message, so it can't start a new workflow command."""
    return text.replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")


def escape_property(text: str) -> str:
    """Escape an annotation property such as file=, which also ends at : and ,."""
    return escape_data(text).replace(":", "%3A").replace(",", "%2C")


class Report:
    def __init__(self) -> None:
        self.errors = 0
        self.warnings = 0
        self.actions = os.environ.get("GITHUB_ACTIONS") == "true"

    def _say(self, level: str, path: str, message: str) -> None:
        if self.actions:
            # Annotations show the message on the file in the pull request.
            print(f"::{level} file={escape_property(path)}::{escape_data(message)}")
        else:
            print(f"{level:7}  {path!r}: {message}" if any(c in path for c in "\r\n\x1b") else f"{level:7}  {path}: {message}")

    def error(self, path: str, message: str) -> None:
        self.errors += 1
        self._say("error", path, message)

    def warning(self, path: str, message: str) -> None:
        self.warnings += 1
        self._say("warning", path, message)


def plugin_files(root: Path) -> List[Path]:
    """Every file under plugins/, relative to the repo root, hidden ones included (so they get flagged)."""
    base = root / PLUGINS
    if not base.is_dir():
        return []
    return sorted(p.relative_to(root) for p in base.rglob("*") if p.is_file() or p.is_symlink())


def linked(root: Path, rel: Path) -> bool:
    """True when the file, or a folder on its way, is a symbolic link (it could point anywhere)."""
    path = root
    for part in rel.parts:
        path = path / part
        if path.is_symlink():
            return True
    return False


PLAIN_TYPES = (str, int, float, bool, type(None))


class DuplicateKey(Exception):
    pass


class StrictLoader(yaml.SafeLoader):
    """SafeLoader that refuses a key given twice in one mapping: YAML keeps the last one, so a
    reviewer reading the first would see something other than what wafmap loads."""

    def construct_mapping(self, node, deep=False):
        seen = set()
        for key_node, _ in node.value:
            key = self.construct_object(key_node, deep=deep)
            try:
                duplicate = key in seen
            except TypeError:
                duplicate = False
            if duplicate:
                raise DuplicateKey(f"gives the key {str(key)[:40]!r} twice; keep one")
            try:
                seen.add(key)
            except TypeError:
                pass
        return super().construct_mapping(node, deep=deep)


def load(root: Path, rel: Path) -> Tuple[Optional[dict], Optional[str]]:
    """(the parsed plugin, None), or (None, why it can't be checked). None, None when wafmap's
    validator reports the problem itself (not YAML, not a mapping)."""
    try:
        if (root / rel).stat().st_size > MAX_BYTES:
            return None, None
        text = (root / rel).read_text(encoding="utf-8")
        for token in yaml.scan(text, Loader=yaml.SafeLoader):
            if isinstance(token, (yaml.AnchorToken, yaml.AliasToken)):
                return None, "uses YAML anchors or aliases (& and *); write each value out in full"
            if isinstance(token, yaml.TagToken):
                return None, "uses a YAML tag such as !!binary or !!set; use plain strings, numbers and lists"
        data = yaml.load(text, Loader=StrictLoader)  # noqa: S506 - a SafeLoader subclass
    except DuplicateKey as exc:
        return None, str(exc)
    except Exception:  # noqa: BLE001 - anything unreadable is reported by `wafmap plugins validate`
        return None, None
    if not isinstance(data, dict):
        return None, None
    odd = odd_value(data)
    if odd:
        return None, f"holds a {odd} value; use plain strings, numbers and lists"
    return data, None


def odd_value(value, depth: int = 0) -> Optional[str]:
    """The type name of the first value that isn't a plain YAML type (a date, for example)."""
    if depth > 40:
        return "deeply nested"
    if isinstance(value, dict):
        for key, item in value.items():
            found = odd_value(key, depth + 1) or odd_value(item, depth + 1)
            if found:
                return found
        return None
    if isinstance(value, list):
        for item in value:
            found = odd_value(item, depth + 1)
            if found:
                return found
        return None
    return None if isinstance(value, PLAIN_TYPES) else type(value).__name__


def kind_of(plugin: dict) -> str:
    """'attack' (a list of payloads), 'technique' (variants, no payloads) or 'detection' (vendor
    signals), as wafmap tells them apart."""
    if "payloads" in plugin:
        return "attack"
    return "technique" if "variants" in plugin else "detection"


def is_technique_file(root: Path, rel: Path) -> bool:
    """True when the file parses as a technique plugin (for skipping it in an older validator)."""
    plugin, _ = load(root, rel)
    return isinstance(plugin, dict) and kind_of(plugin) == "technique"


def validator_knows_techniques() -> bool:
    """Whether the installed wafmap validates technique plugins (1.4.0 and later)."""
    try:
        from wafmap import plugin_schema
    except ImportError:
        return False
    return hasattr(plugin_schema, "technique_findings")


def name_key(kind: str, name: str) -> str:
    """Attack categories and vendors are separate name spaces. Within one, names are compared on
    their letters and digits only, so "Cloud flare" or "Cloudflare." can't pose as Cloudflare."""
    return f"{kind}:{re.sub(r'[^a-z0-9]', '', name.casefold())}"


def hidden_characters(text: str) -> bool:
    """Control or invisible format characters (right-to-left overrides, zero-width spaces); line
    breaks and tabs are fine."""
    return any(unicodedata.category(c) in ("Cc", "Cf") and c not in "\n\t" for c in text)


def bundled_names() -> Dict[str, str]:
    """Plugin names bundled with the installed wafmap (by kind), so the Hub never reuses one."""
    from wafmap import plugins as loader

    loader.include_downloads = False  # only what ships with wafmap, never this computer's downloads
    names = {}
    techniques = getattr(loader, "load_evasion_plugins", lambda: [])()
    for kind, plugins in (("attack", loader.load_attack_plugins()), ("detection", loader.load_detection_plugins()),
                          ("technique", techniques)):
        for plugin in plugins:
            if isinstance(plugin, dict) and isinstance(plugin.get("name"), str):
                names[name_key(kind, plugin["name"])] = plugin["name"]
    return names


def host_problem(host: str) -> Optional[str]:
    """Why a host in a payload URL could reach someone else's server, or None when it can't."""
    if PLACEHOLDER_RE.fullmatch(host):
        return None
    shown = host
    host = urllib.parse.unquote(host).strip().lower()
    bracketed = host.startswith("[")
    host = host.strip("[]").rstrip(".")
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        address = None
        if not bracketed and re.fullmatch(r"[0-9a-fx.]+", host) and re.search(r"[0-9]", host):
            try:  # 2130706433, 0x7f.1, 0177.0.0.1: forms clients still accept for IPv4
                address = ipaddress.ip_address(socket.inet_aton(host))
            except OSError:
                address = None
        if address is None:
            if bracketed or not HOST_RE.fullmatch(host):
                return f"has a host wafmap can't classify ('{shown}'); use wafmap.invalid or an internal address"
            if "." not in host or host in RESERVED_NAMES or host.endswith(RESERVED_SUFFIXES):
                return None  # reserved, or a single label, which never resolves on the public internet
            return f"contacts the host '{host}'; use wafmap.invalid or another reserved name"
    if getattr(address, "ipv4_mapped", None):
        address = address.ipv4_mapped
    if address.is_private or address.is_loopback or address.is_link_local or address.is_unspecified:
        return None
    return f"contacts the public address {host}; use wafmap.invalid or an internal address"


def payload_texts(plugin: dict) -> Iterable[Tuple[str, str]]:
    """(payload id, text) for every string a payload sends, multipart fields and cookies included."""
    for payload in plugin.get("payloads") or []:
        if not isinstance(payload, dict):
            continue
        pid = str(payload.get("id"))
        yield pid, str(payload.get("payload", ""))
        request = payload.get("request") if isinstance(payload.get("request"), dict) else {}
        for value in _strings(request):
            yield pid, value
    for value in _strings(plugin.get("request") or {}):
        yield "request", value


def _strings(value) -> Iterable[str]:
    """Every key and value, as text: wafmap sends multipart field and cookie names, and str() of
    numbers, so all of it is checked."""
    if isinstance(value, dict):
        for key, item in value.items():
            yield from _strings(key)
            yield from _strings(item)
    elif isinstance(value, list):
        for item in value:
            yield from _strings(item)
    elif value is not None:
        yield str(value)


def variants(text: str) -> Set[str]:
    """The text as written, and as a client or shell may read it: without tabs and line
    breaks, percent-decoded, with full-width dots as dots."""
    plain = re.sub(r"[\t\r\n]", "", text).translate(FULLWIDTH_DOTS)
    return {text, plain, urllib.parse.unquote(plain)}


def xmlns_spans(text: str) -> List[Tuple[int, int]]:
    """Where XML namespace values are, in matching quotes with no spaces: names, never fetched."""
    return [m.span(2) for m in XMLNS_VALUE_RE.finditer(text)]


def command_hosts(text: str) -> Iterable[str]:
    """The arguments of network commands (curl, nslookup, ...), as hosts."""
    for match in NETWORK_COMMAND_RE.finditer(text):
        # Shell variables and placeholders can stand for nothing or a space (curl${IFS}evil.com),
        # so they are removed and what remains is checked.
        args = re.sub(r"\$\{[^{}]*\}|\$\w+|\{[a-z_]+\}", " ", match.group(1))
        for token in args.split():
            token = token.strip("'\"")
            if not token or token[0] in "-+/~<>%@":
                continue  # an option or a path: the URL and host scans cover those
            token = re.sub(r"^[a-z][a-z0-9+.-]{1,15}:[/\\]*", "", token, flags=re.IGNORECASE)
            token = token.rsplit("@", 1)[-1]
            if token.startswith("["):
                yield token.split("]", 1)[0] + "]"
                continue
            try:
                ipaddress.IPv6Address(token.split("/", 1)[0])
                yield token.split("/", 1)[0]
                continue
            except ValueError:
                pass
            host = re.split(r"[/:?#\\]", token, maxsplit=1)[0]
            if re.fullmatch(r"[\w.-]+", host):
                yield host


def command_spans(text: str) -> List[Tuple[int, int]]:
    """Where the arguments of network commands are: any host found there is contacted."""
    return [m.span(1) for m in NETWORK_COMMAND_RE.finditer(text)]


def host_findings(text: str) -> Tuple[Set[str], Set[str]]:
    """(errors, warnings) for every host a payload could make the target contact."""
    errors: Set[str] = set()
    warnings: Set[str] = set()
    for variant in variants(text):
        skip = xmlns_spans(variant)
        commands = command_spans(variant)

        def in_xmlns(start: int, end: int) -> bool:
            return any(s <= start and end <= e for s, e in skip)

        for regex in (URL_RE, NOSLASH_URL_RE):
            for match in regex.finditer(variant):
                if regex is URL_RE and in_xmlns(match.start(), match.end()):
                    continue  # an XML namespace is a name, never fetched
                hosts = {match.group(match.lastindex)}
                first = FIRST_LABEL_RE.match(variant, match.start())
                if first:
                    hosts.add(first.group(1))
                for host in hosts:
                    problem = host_problem(host)
                    if problem:
                        errors.add(problem)
        for host in command_hosts(variant):
            problem = host_problem(host)
            if problem:
                errors.add(problem)
        for regex in (BARE_HOST_RE, BARE_IPV4_RE):
            for match in regex.finditer(variant):
                host = match.group(1)
                if in_xmlns(match.start(), match.end()):
                    continue
                problem = host_problem(host)
                if problem is None:
                    continue
                before = variant[max(0, match.start() - 3):match.start()]
                if before.endswith("/") and not before.endswith("//"):
                    continue  # a path segment such as /p.dtd, not a host
                in_command = any(s <= match.start() and match.end() <= e for s, e in commands)
                if in_command or NETWORK_CONTEXT_RE.search(before) or before.endswith((":/", ":\\")):
                    errors.add(problem)
                else:
                    warnings.add(f"mentions '{host}', which looks like a host or address; if the target could "
                                 "contact it, use wafmap.invalid instead")
    return errors, warnings


def check_plugin(rel: Path, plugin: dict, report: Report, attack_texts: Iterable[dict] = ()) -> None:
    path = rel.as_posix()
    author, file_id = rel.parts[1], rel.stem
    if plugin.get("author") != author:
        report.error(path, f"author must be '{author}', the folder it is in")
    name = plugin.get("name")
    kind = kind_of(plugin)
    if kind in ("attack", "technique") and (not isinstance(name, str) or not NAME_RE.fullmatch(name)):
        report.error(path, "name must be 2-64 letters, digits or underscores, starting with a letter "
                           "(it is what users pass to --only)")
    if kind == "detection" and (not isinstance(name, str) or not VENDOR_NAME_RE.fullmatch(name) or "  " in name):
        report.error(path, "a vendor name must be 2-64 letters, digits, single spaces or . ( ) & / + -")
    if plugin.get("id") != file_id:
        report.error(path, f"id must be '{file_id}', the file name")
    if plugin.get("license") != LICENSE:
        report.error(path, f"license must be {LICENSE}")
    for key in ("schema_version", "min_wafmap_version"):
        if key not in plugin:
            report.error(path, f"{key} is required in the Hub")
    version = plugin.get("version")
    if not isinstance(version, str) or not VERSION_RE.fullmatch(version):
        report.error(path, "version must be three numbers such as \"1.0.0\" (no spaces, -pre or +build parts)")
    references = plugin.get("references")
    if isinstance(references, list):
        if len(references) > MAX_REFERENCES:
            report.error(path, f"has {len(references)} references; the Hub allows at most {MAX_REFERENCES}")
        for ref in references:
            if not isinstance(ref, str) or not SAFE_LINK.fullmatch(ref):
                report.error(path, f"reference {str(ref)[:80]!r} must be a public https:// address with a plain "
                                   "host name (no port, spaces, quotes or < >)")
    family = plugin.get("family")
    if kind == "technique":
        if family not in TECHNIQUE_FAMILIES:
            report.error(path, f"family is required for a technique plugin: one of {', '.join(TECHNIQUE_FAMILIES)}")
    elif family is not None and family not in FAMILIES:
        report.error(path, f"family must be one of {', '.join(FAMILIES)} (it groups the plugin on hub.wafmap.com); "
                           "leave it out to let the Hub choose")
    tags = plugin.get("tags")
    if isinstance(tags, list) and len(tags) > MAX_TAGS:
        report.error(path, f"has {len(tags)} tags; the Hub allows at most {MAX_TAGS}")
    description = plugin.get("description")
    if not isinstance(description, str) or not description.strip():
        report.error(path, "description is required in the Hub: one or two sentences on what the plugin tests "
                           "or which vendor it detects")
    elif len(description) > MAX_DESCRIPTION:
        report.error(path, f"description is {len(description)} characters; keep it under {MAX_DESCRIPTION}")
    metadata = [plugin.get(key) for key in TEXT_FIELDS] + [references, tags, plugin.get("cve")]
    metadata += [p.get("description") for p in plugin.get("payloads") or [] if isinstance(p, dict)]
    metadata += [[v.get("id"), v.get("description")] for v in as_list(plugin.get("variants")) if isinstance(v, dict)]
    metadata += [plugin.get("applies_to")]
    if any(hidden_characters(text) for text in _strings(metadata)):
        report.error(path, "has control or invisible characters (such as a right-to-left override) in its name, "
                           "description or other details")
    if kind == "detection":
        check_vendor(path, plugin, report)
        return
    if kind == "technique":
        check_technique(path, plugin, report, attack_texts)
        return
    payloads = plugin.get("payloads") if isinstance(plugin.get("payloads"), list) else []
    if len(payloads) > MAX_PAYLOADS:
        report.error(path, f"has {len(payloads)} payloads; the Hub allows at most {MAX_PAYLOADS} per plugin")
    for pid, text in payload_texts(plugin):
        flat = re.sub(r"[+\t\r\n]", " ", SQL_COMMENT_RE.sub(" ", urllib.parse.unquote(text)))
        for pattern, what in DESTRUCTIVE:
            if pattern.search(text) or pattern.search(flat):
                report.error(path, f"payload '{pid}' {what}; Hub payloads must not harm the target")
        errors, warnings = host_findings(text)
        for message in sorted(errors):
            report.error(path, f"payload '{pid}' {message}")
        for message in ([] if errors else sorted(warnings)):
            report.warning(path, f"payload '{pid}' {message}")
        if SLOW.search(text):
            report.warning(path, f"payload '{pid}' makes the target wait; keep the delay short and say why")


def as_list(value) -> list:
    return value if isinstance(value, list) else []


def replace_steps(variant: dict) -> List[Dict[str, str]]:
    """A variant's replace mappings, in the order its transforms apply them."""
    steps = []
    for step in as_list(variant.get("transforms")):
        if isinstance(step, dict) and isinstance(step.get("replace"), dict):
            pairs = {str(k): str(v) for k, v in step["replace"].items() if k not in (None, "") and v is not None}
            if pairs:
                steps.append(pairs)
    return steps


def transform_problem(step) -> Optional[str]:
    """Why one transform step breaks wafmap 1.4.0's rules, or None (the Hub's own check)."""
    if not isinstance(step, dict) or len(step) != 1:
        return "each transform is one name and its settings, e.g. {case: alternate}"
    name, params = next(iter(step.items()))
    if name not in TRANSFORMS:
        return f"unknown transform {str(name)[:40]!r} (known: {', '.join(TRANSFORMS)})"
    if name == "replace":
        if not isinstance(params, dict) or not params or len(params) > MAX_REPLACE_PAIRS:
            return f"replace takes 1-{MAX_REPLACE_PAIRS} pairs of literal text"
        for old, new in params.items():
            if not isinstance(old, str) or not 1 <= len(old) <= MAX_REPLACE_FROM \
                    or not isinstance(new, str) or len(new) > MAX_REPLACE_TO:
                return (f"replace pairs are text: 1-{MAX_REPLACE_FROM} characters replaced by at most "
                        f"{MAX_REPLACE_TO}")
    if name == "pad_body":
        size = params.get("bytes") if isinstance(params, dict) and set(params) == {"bytes"} else params
        if isinstance(size, bool) or not isinstance(size, int) or not MIN_PAD <= size <= MAX_PAD:
            return f"pad_body takes {MIN_PAD} to {MAX_PAD} bytes"
    if name == "content_type" and params not in CONTENT_TYPES:
        return "content_type must be one of: " + ", ".join(CONTENT_TYPES)
    return None


def apply_replace(text: str, pairs: Dict[str, str], any_case: bool = False) -> str:
    """What wafmap's replace transform makes of text: one pass, longest match first, literal.
    any_case matches the keys in any letter case (after a case change the Hub can't predict); the
    keys are then ASCII and distinct in any case (scrambled_replace_problem), so each match has one
    replacement."""
    pattern = "|".join(re.escape(old) for old in sorted(pairs, key=len, reverse=True))
    if not any_case:
        return re.sub(pattern, lambda m: pairs[m.group(0)], text)
    folded = {old.lower(): new for old, new in pairs.items()}
    return re.sub(pattern, lambda m: folded[m.group(0).lower()], text, flags=re.IGNORECASE | re.ASCII)


def scrambled_replace_problem(variant: dict) -> Optional[str]:
    """After a scrambled case, the Hub checks replacements in any letter case. That is only exact
    when every later replace key is ASCII and no two keys of a step differ only in letter case."""
    scrambled = False
    for step in as_list(variant.get("transforms")):
        if not isinstance(step, dict) or len(step) != 1:
            continue
        name, params = next(iter(step.items()))
        mode = params.get("mode") if isinstance(params, dict) else params
        if name == "case":
            scrambled = scrambled or mode not in ("upper", "lower", "alternate")
        elif name == "replace" and scrambled and isinstance(params, dict):
            keys = [str(k) for k in params]
            if not all(k.isascii() for k in keys) or len({k.lower() for k in keys}) != len(keys):
                return ("after a scrambled case, replace keys must be ASCII and differ by more than "
                        "letter case")
    return None


def apply_value_chain(text: str, variant: dict) -> str:
    """What wafmap's text changes (case, replace, html_entities) make of text, in the variant's order,
    as wafmap 1.4.0 does them. A scrambled case depends on a seed per payload, so replacements after
    it match their text in any letter case: the Hub checks at least every result wafmap could send."""
    any_case = False
    for step in as_list(variant.get("transforms")):
        if not isinstance(step, dict) or len(step) != 1:
            continue
        name, params = next(iter(step.items()))
        mode = params.get("mode") if isinstance(params, dict) else params
        if name == "case":
            if mode == "upper":
                text = text.upper()
            elif mode == "lower":
                text = text.lower()
            elif mode == "alternate":
                out, upper = [], True
                for ch in text:
                    if ch.isalpha():
                        out.append(ch.upper() if upper else ch.lower())
                        upper = not upper
                    else:
                        out.append(ch)
                text = "".join(out)
            else:
                any_case = True
        elif name == "replace" and isinstance(params, dict):
            pairs = {str(k): str(v) for k, v in params.items() if k not in (None, "") and v is not None}
            if pairs:
                text = apply_replace(text, pairs, any_case)
        elif name == "html_entities":
            form = params.get("form") if isinstance(params, dict) else params
            text = "".join(ch if ch.isascii() and ch.isalnum() else
                           (f"&#x{ord(ch):x};" if form == "hex" else f"&#{ord(ch)};") for ch in text)
    return text


def decode_once(text: str) -> str:
    """One round of what a target may decode: %uXXXX, percent-encoding and HTML character references."""
    text = PERCENT_U_RE.sub(lambda m: chr(int(m.group(1), 16)), text)
    return html.unescape(urllib.parse.unquote(text))


def decodings(text: str) -> Optional[List[str]]:
    """The text and every decoding of it until nothing changes; None if it is still changing after
    MAX_DECODE_ROUNDS (too deeply encoded to check, so refused)."""
    out = [text]
    for _ in range(MAX_DECODE_ROUNDS):
        decoded = decode_once(out[-1])
        if decoded == out[-1]:
            return out
        out.append(decoded)
    return None


def text_problems(text: str) -> Tuple[Set[str], Set[str]]:
    """(errors, warnings) of the payload rules for one text: destructive content and real hosts."""
    errors: Set[str] = set()
    warnings: Set[str] = set()
    forms = decodings(text)
    if forms is None:
        return {f"is encoded more than {MAX_DECODE_ROUNDS} times over, too deep to check"}, set()
    for form in forms:
        flat = re.sub(r"[+\t\r\n]", " ", SQL_COMMENT_RE.sub(" ", form))
        for pattern, what in DESTRUCTIVE:
            if pattern.search(form) or pattern.search(flat):
                errors.add(what)
        # Hosts too, in every decoded form: an encoded host is still contacted once decoded.
        host_errors, host_warnings = host_findings(form)
        errors |= host_errors
        warnings |= host_warnings
    return errors, warnings


def check_technique(path: str, plugin: dict, report: Report, attack_texts: Iterable[dict]) -> None:
    """Technique plugins send what a blocked payload becomes. wafmap's validator (1.4.0+) checks the
    transforms; the Hub adds sources, the minimum version, a variant limit, and the payload rules on
    every text a replace adds, alone and inside every Hub payload it could change."""
    if not plugin.get("references"):
        report.error(path, "references are required for a technique plugin: documentation of the behaviour it "
                           "relies on (a standard, a vendor's own documentation or a well-known public write-up)")
    minimum = plugin.get("min_wafmap_version")
    match = VERSION_RE.fullmatch(minimum) if isinstance(minimum, str) else None
    if match and tuple(int(n) for n in match.groups()) < TECHNIQUE_MIN_WAFMAP:
        report.error(path, "min_wafmap_version must be 1.4.0 or later: older wafmap versions can't use techniques")
    if "applies_to" not in plugin:
        report.error(path, "applies_to is required: any, or the categories, tags or placements it is meant for")
    variants = plugin.get("variants")
    if not isinstance(variants, list) or not variants:
        report.error(path, "variants must be a non-empty list")
        return
    if len(variants) > MAX_VARIANTS:
        report.error(path, f"has {len(variants)} variants; the Hub allows at most {MAX_VARIANTS} per plugin")
    attack_texts = [a for a in attack_texts if technique_applies(plugin.get("applies_to"), a)]
    for variant in variants:
        if not isinstance(variant, dict):
            report.error(path, "each variant is a mapping with an id and transforms")
            continue
        vid = str(variant.get("id"))[:64]
        steps = variant.get("transforms")
        if not isinstance(steps, list) or not 1 <= len(steps) <= MAX_TRANSFORMS:
            report.error(path, f"variant '{vid}' needs 1-{MAX_TRANSFORMS} transforms")
            continue
        broken = [problem for problem in map(transform_problem, steps) if problem]
        names = [next(iter(step)) for step in steps]
        encoded = [i for i, name in enumerate(names) if name in ENCODINGS]
        if not broken and len(encoded) > 1:
            broken = ["takes at most one encoding"]
        if not broken:
            problem = scrambled_replace_problem(variant)
            broken = [problem] if problem else []
        if not broken and encoded and any(name in VALUE_TRANSFORMS for name in names[encoded[0]:]):
            # wafmap applies text changes before the encoding; the Hub checks them in that order too.
            broken = ["changes the text after encoding it: put case, replace and html_entities first"]
        if broken:
            report.error(path, f"variant '{vid}': {broken[0]}")
            continue
        chain = replace_steps(variant)
        for pairs in chain:
            for old, new in pairs.items():
                if hidden_characters(old) or hidden_characters(new):
                    report.error(path, f"variant '{vid}' replaces or adds control or invisible characters")
                errors, warnings = text_problems(new)
                for message in sorted(errors):
                    report.error(path, f"variant '{vid}' adds text that {message}")
                for message in ([] if errors else sorted(warnings)):
                    report.warning(path, f"variant '{vid}' {message}")
        if not chain:
            continue
        # What the variant's whole chain of text changes makes of each Hub payload, in order (case,
        # replace and html_entities, each on the last one's output): only problems the payload
        # didn't have before.
        found: Set[str] = set()
        for attack in attack_texts:
            changed = apply_value_chain(attack["text"], variant)
            if changed == attack["text"]:
                continue
            new_errors = text_problems(changed)[0] - text_problems(attack["text"])[0]
            for message in sorted(new_errors - found):
                found.add(message)
                report.error(path, f"variant '{vid}' turns payload '{attack['label']}' into one that {message}")


def check_vendor(path: str, plugin: dict, report: Report) -> None:
    """Vendor-detection plugins send nothing, so the payload rules don't apply. wafmap's own
    validator (strict) checks the regular expressions, IP ranges and list sizes; the Hub adds a
    required type and sources, and sane DNS names and block-page text."""
    if str(plugin.get("type", "")).lower() not in VENDOR_TYPES:
        report.error(path, f"type is required for a vendor plugin: one of {', '.join(VENDOR_TYPES)}")
    if not plugin.get("references"):
        report.error(path, "references are required for a vendor plugin: vendor documentation or a well-established "
                           "public fingerprint for its signals")
    for key in ("patterns", "cookies", "cname", "ip_ranges"):
        if key in plugin and not isinstance(plugin[key], list):
            report.error(path, f"{key} must be a list")
    for suffix in as_list(plugin.get("cname")):
        text = str(suffix).strip().lower().rstrip(".")
        if not HOST_RE.fullmatch(text) or "." not in text:
            report.error(path, f"cname entry {suffix!r} must be a DNS name such as cdn.cloudflare.net")
    block = plugin.get("block_page") if isinstance(plugin.get("block_page"), dict) else {}
    texts = [p for p in as_list(plugin.get("patterns")) if isinstance(p, dict)] + as_list(plugin.get("cookies")) \
        + as_list(block.get("body"))
    if "/" + OFFICIAL + "/" not in "/" + path:
        # A community block page decides which answers count as blocked in every signatures run that
        # loads it: generic text such as "error" would turn application errors into blocks.
        patterns = [p for key in (plugin.get("patterns"), block.get("headers")) for p in as_list(key)]
        if block.get("body_regex") or any(isinstance(p, dict) and "regex" in p for p in patterns):
            report.error(path, "community vendor plugins can't use regular expressions (regex, body_regex); "
                               "use contains, a header name, cookies or block-page text")
        if block.get("body") and not block.get("status"):
            report.error(path, "a block_page with body text needs a status list too, so ordinary pages that "
                               "happen to contain the text don't count as blocked")
        for text in _strings(as_list(block.get("body"))):
            if len(text.strip()) < MIN_BLOCK_TEXT:
                report.error(path, f"block-page text {text!r} is too generic; use at least {MIN_BLOCK_TEXT} "
                                   "characters that only this vendor's block page shows")
    for text in _strings(texts):
        if len(text) > MAX_SIGNAL_CHARS or hidden_characters(text):
            report.error(path, f"signal {text[:40]!r} is longer than {MAX_SIGNAL_CHARS} characters or has control "
                               "characters")


def hub_payload_texts(root: Path) -> List[dict]:
    """Every payload text in the Hub's attack plugins, with the plugin's name and tags (what a
    technique's applies_to is matched against)."""
    texts = []
    for rel in plugin_files(root):
        if len(rel.parts) != 3 or rel.suffix != ".yaml" or linked(root, rel):
            continue
        plugin, _ = load(root, rel)
        if isinstance(plugin, dict) and kind_of(plugin) == "attack":
            tags = {str(t) for t in as_list(plugin.get("tags"))}
            texts += [{"label": f"{rel.stem}/{pid}", "text": text, "name": str(plugin.get("name", "")), "tags": tags}
                      for pid, text in payload_texts(plugin)]
    return texts


def technique_applies(applies_to, attack: dict) -> bool:
    """Whether a technique's applies_to takes in this attack plugin, as wafmap matches it. Only a
    placement filter (sent_in) can't be decided here, so it counts as applying."""
    if not isinstance(applies_to, dict):
        return True  # any, or malformed (the validator reports that)
    categories, tags = as_list(applies_to.get("categories")), as_list(applies_to.get("tags"))
    if not categories and not tags:
        return True
    key = lambda text: re.sub(r"[^a-z0-9]", "", unicodedata.normalize("NFKC", str(text)).casefold())  # noqa: E731
    return key(attack["name"]) in {key(c) for c in categories} or bool(attack["tags"] & {str(t) for t in tags})


def check_all(root: Path, report: Report, names_in_wafmap: Dict[str, str]) -> None:
    seen_names: Dict[str, str] = {}
    per_author: Dict[str, int] = {}
    attack_texts = hub_payload_texts(root)
    for rel in plugin_files(root):
        path = rel.as_posix()
        parts = rel.parts
        if linked(root, rel):
            report.error(path, "symbolic links aren't allowed under plugins/")
            continue
        if any(part.startswith(".") for part in parts[1:]):
            report.error(path, "hidden files and folders aren't allowed under plugins/")
            continue
        if len(parts) != 3 or rel.suffix != ".yaml":
            report.error(path, "plugins go at plugins/<author>/<id>.yaml (lowercase, .yaml)")
            continue
        if not HANDLE_RE.fullmatch(parts[1]):
            report.error(path, "the folder must be a GitHub handle in lowercase")
            continue
        if not ID_RE.fullmatch(rel.stem):
            report.error(path, "the file name must be the plugin id: 2-64 lowercase letters, digits or hyphens")
            continue
        if (root / rel).stat().st_size > MAX_BYTES:
            report.error(path, f"is larger than {MAX_BYTES // 1024} KB")
            continue
        plugin, problem = load(root, rel)
        if problem:
            report.error(path, problem)
        if plugin is None:
            continue  # unreadable files are reported by `wafmap plugins validate`
        check_plugin(rel, plugin, report, attack_texts)
        per_author[parts[1]] = per_author.get(parts[1], 0) + 1
        if parts[1] != OFFICIAL and per_author[parts[1]] == MAX_PLUGINS_PER_AUTHOR + 1:
            report.error(path, f"plugins/{parts[1]}/ has more than {MAX_PLUGINS_PER_AUTHOR} plugins; open an issue "
                               "if you need more")
        name = plugin.get("name")
        if isinstance(name, str) and name.strip():
            key = name_key(kind_of(plugin), name)
            if key in names_in_wafmap and parts[1] != OFFICIAL:
                # Only the maintainer's official plugins may replace a bundled one (by a higher version).
                report.error(path, f"name '{name}' is already a plugin bundled with wafmap; pick another")
            elif key in seen_names:
                report.error(path, f"name '{name}' is already used by {seen_names[key]}; pick another")
            else:
                seen_names[key] = path


def run_validator(root: Path, report: Report) -> None:
    """wafmap's own check of the plugin format, in strict mode."""
    if not (root / PLUGINS).is_dir():
        return
    # -I: ignore the working directory and PYTHON* variables, so nothing in the pull request's
    # tree can be imported in place of wafmap. The folder is passed as an absolute path from a
    # neutral working directory; paths in the output are made relative again below.
    targets = [str((root / PLUGINS).resolve())]
    if not validator_knows_techniques():
        # The pinned wafmap predates technique plugins and would call them an unknown kind. Until the
        # pin reaches 1.4.0, technique files get the Hub's own rules only (check_technique).
        files = plugin_files(root)
        skipped = [rel for rel in files if is_technique_file(root, rel)]
        if skipped:
            targets = [str((root / rel).resolve()) for rel in files if rel not in skipped]
            print(f"note     {len(skipped)} technique plugin(s) not passed to this wafmap's validator "
                  "(it predates them); the Hub's own technique rules still apply")
            # Fail closed for outside contributions: they wait for full engine validation.
            for rel in skipped:
                if len(rel.parts) == 3 and rel.parts[1] != OFFICIAL:
                    report.error(str(rel), "community technique plugins are accepted once the Hub's checks run "
                                           "wafmap 1.4.0, which validates them fully; please wait for that release")
    with tempfile.TemporaryDirectory() as neutral:
        result = subprocess.run([sys.executable, "-I", "-m", "wafmap.cli", "plugins", "validate", "--strict", *targets],
                                cwd=neutral, capture_output=True, text=True, env={**os.environ, "NO_COLOR": "1"})
    prefix = str(root.resolve()) + os.sep
    current = PLUGINS
    for line in (result.stdout + result.stderr).splitlines():
        stripped = line.strip()
        word = stripped.split(" ", 1)[0]
        if word in ("ok", "error", "warn") and len(stripped.split()) == 2:
            current = stripped.split()[1]
            current = current[len(prefix):] if current.startswith(prefix) else current
        elif word == "error" and len(stripped.split()) > 2:
            report.error(current, "wafmap plugins validate: " + stripped.split(None, 1)[1])
        elif word == "warning":
            report.warning(current, "wafmap plugins validate: " + stripped.split(None, 1)[1])
    if result.returncode != 0 and report.errors == 0:
        report.error(PLUGINS, "wafmap plugins validate --strict failed:\n" + (result.stdout + result.stderr)[-2000:])


def git(root: Path, *args: str) -> str:
    return subprocess.run(["git", *args], cwd=root, capture_output=True, text=True, check=True).stdout


def maintainers(root: Path, base: str) -> List[str]:
    """Logins in .github/MAINTAINERS as the base branch has it, so a pull request can't add itself."""
    try:
        text = git(root, "show", f"{base}:.github/MAINTAINERS")
    except subprocess.CalledProcessError:
        return []
    return [line.strip().lower() for line in text.splitlines() if line.strip() and not line.startswith("#")]


def check_changes(root: Path, base: str, head: str, author: str, report: Report) -> None:
    """A contributor may only change files in plugins/<their handle>/; maintainers may change anything."""
    login = author.lower()
    trusted = login in maintainers(root, base)
    # -z: one NUL after the mode/status field and one after the path, so any file name is safe.
    fields = git(root, "diff", "--raw", "--no-renames", "-z", f"{base}...{head}").split("\x00")
    for meta, path in zip(fields[0::2], fields[1::2]):
        if not meta.startswith(":"):
            continue
        new_mode = meta[1:].split()[1]
        if new_mode in ("120000", "160000"):
            report.error(path, "symbolic links and submodules aren't allowed in a pull request")
        parts = Path(path).parts
        if trusted or (login in BOTS and path in BOTS[login]) or \
                (len(parts) >= 2 and parts[0] == PLUGINS and parts[1] == login):
            continue
        where = f"plugins/{login}/" if login != OFFICIAL else "your own folder"
        report.error(path, f"a pull request from {author} may only change files in {where}")


def check_signoffs(root: Path, base: str, head: str, report: Report, author: str = "") -> None:
    """Every commit carries a Signed-off-by line with its author's email (the DCO)."""
    if author.lower() in BOTS:
        return  # Dependabot's own commits: dependency bumps, not contributions
    for line in git(root, "rev-list", "--parents", f"{base}..{head}").splitlines():
        sha, *parents = line.split()
        if len(parents) > 1 and clean_update_merge(root, base, sha, parents):
            continue
        email = git(root, "show", "-s", "--format=%ae", sha).strip()
        body = git(root, "show", "-s", "--format=%B", sha)
        signers = re.findall(r"(?im)^Signed-off-by:\s*.+<([^>]+)>\s*$", body)
        if not any(s.lower() == email.lower() for s in signers):
            report.error(".", f"commit {sha[:7]} has no 'Signed-off-by' line for its author <{email}>; "
                              "add one with git commit -s (see CONTRIBUTING.md)")


def clean_update_merge(root: Path, base: str, sha: str, parents: List[str]) -> bool:
    """True for a merge like GitHub's "Update branch": it only brings in commits already on the
    base branch, and its content is exactly what git merges automatically. Such a merge needs no
    sign-off. Any other merge, which could carry new content, does."""
    for parent in parents[1:]:
        if subprocess.run(["git", "merge-base", "--is-ancestor", parent, base], cwd=root).returncode != 0:
            return False
    try:
        merged = git(root, "merge-tree", "--write-tree", *parents).split("\n", 1)[0].strip()
    except subprocess.CalledProcessError:
        return False  # a conflict: the merge commit's content was written by hand
    return merged == git(root, "show", "-s", "--format=%T", sha).strip()


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.strip().splitlines()[0])
    parser.add_argument("--root", default=str(ROOT), help="repository root (default: this repository)")
    parser.add_argument("--base", help="base commit of a pull request")
    parser.add_argument("--head", help="head commit of a pull request")
    parser.add_argument("--pr-author", help="GitHub login that opened the pull request")
    args = parser.parse_args(argv)
    root = Path(args.root).resolve()
    report = Report()

    run_validator(root, report)
    check_all(root, report, bundled_names())
    if args.base and args.head:
        check_signoffs(root, args.base, args.head, report, args.pr_author or "")
        if args.pr_author:
            check_changes(root, args.base, args.head, args.pr_author, report)

    count = len(plugin_files(root))
    print(f"\n{count} plugin file{'s' if count != 1 else ''} checked: "
          f"{report.errors} error{'s' if report.errors != 1 else ''}, "
          f"{report.warnings} warning{'s' if report.warnings != 1 else ''}.")
    return 1 if report.errors else 0


if __name__ == "__main__":
    sys.exit(main())
