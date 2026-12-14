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
import ipaddress
import os
import re
import socket
import subprocess
import sys
import tempfile
import urllib.parse
from pathlib import Path
from typing import Dict, Iterable, List, Optional, Set, Tuple

import yaml

ROOT = Path(__file__).resolve().parent.parent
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
XMLNS_RE = re.compile(r"""\bxmlns(?::[\w.-]+)?\s*=\s*["']$""")
URL_RE = re.compile(r"(?i)\b([a-z][a-z0-9+.-]{1,15}):[/\\]+(?:[^\s/@?#\\]*@)?(\[[^\]\s]*\]|[^\s/:?#'\"<>\\@]+)")
# What a stricter parser sees as the host when userinfo is ignored: everything up to the first
# delimiter. Both readings are checked, so a URL can't name one host to us and another to a client.
FIRST_LABEL_RE = re.compile(r"(?i)\b[a-z][a-z0-9+.-]{1,15}:[/\\]+(\[[^\]\s]*\]|[^\s/:?#'\"<>\\@]+)")
PLACEHOLDER_RE = re.compile(r"\{[a-z_]+\}|\$\{[^{}\s]*\}")  # {payload}, ${...}: filled in later, not a host
# A host name written anywhere, with or without a URL: ; nslookup evil.com, //evil.com, \\\\evil.com.
BARE_HOST_RE = re.compile(r"(?<![\w.-])((?:[\w-]+\.)+[^\W\d_]{2,24})(?![\w-])")
# A bare host is certainly contacted after // \\ or @, or as the argument of a network command.
NETWORK_CONTEXT_RE = re.compile(
    r"(?i)(?://|\\\\|@)['\"]?$|\b(curl|wget|nslookup|ping|dig|host|nc|ncat|socat|telnet|ftp|tftp|ssh|scp|"
    r"lynx|fetch|iwr|invoke-webrequest|certutil|bitsadmin)\b[^;|&`()\n]*$")
NAME_RE = re.compile(r"[A-Za-z][A-Za-z0-9_]{1,63}")
FULLWIDTH_DOTS = str.maketrans({"\u3002": ".", "\uff0e": ".", "\uff61": "."})
HOST_RE = re.compile(r"[a-z0-9_]([a-z0-9_-]*[a-z0-9_])?(\.[a-z0-9_]([a-z0-9_-]*[a-z0-9_])?)*")

DESTRUCTIVE = [
    (re.compile(r"(?i)\bdrop\s+(table|database|schema|user)\b"), "drops a table or database"),
    (re.compile(r"(?i)\btruncate\s+table\b"), "empties a table"),
    (re.compile(r"(?i)\bdelete\s+from\b"), "deletes rows"),
    (re.compile(r"(?i)\b(update\s+\w+\s+set|insert\s+into|alter\s+table)\b"), "changes data"),
    (re.compile(r"(?i)\brm\s+-[a-z]*[rf]"), "deletes files"),
    (re.compile(r"(?i)\b(del|rd|rmdir)\s+/[sq]\b"), "deletes files"),
    (re.compile(r"(?i)\b(shutdown|reboot|halt|poweroff|mkfs|format\s+[a-z]:)\b"), "shuts down or wipes a system"),
    (re.compile(r":\(\)\s*\{\s*:\s*\|\s*:\s*&\s*\}"), "is a fork bomb"),
    (re.compile(r"(?i)\bdd\s+if="), "overwrites a disk"),
]
SLOW = re.compile(r"(?i)\b(sleep\s*\(|pg_sleep|waitfor\s+delay|benchmark\s*\()")


class Report:
    def __init__(self) -> None:
        self.errors = 0
        self.warnings = 0
        self.actions = os.environ.get("GITHUB_ACTIONS") == "true"

    def _say(self, level: str, path: str, message: str) -> None:
        if self.actions:
            # Annotations show the message on the file in the pull request.
            safe = message.replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")
            print(f"::{level} file={path}::{safe}")
        else:
            print(f"{level:7}  {path}: {message}")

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


def load(root: Path, rel: Path) -> Optional[dict]:
    """The parsed plugin, or None when it can't be read (wafmap's validator reports why)."""
    try:
        if (root / rel).stat().st_size > MAX_BYTES:
            return None
        data = yaml.safe_load((root / rel).read_text(encoding="utf-8"))
    except Exception:  # noqa: BLE001 - anything unreadable is reported by `wafmap plugins validate`
        return None
    return data if isinstance(data, dict) else None


def bundled_names() -> Dict[str, str]:
    """Plugin names bundled with the installed wafmap, upper-cased, so the Hub never reuses one."""
    from wafmap.plugins import load_attack_plugins, load_detection_plugins

    names = {}
    for plugin in load_attack_plugins() + load_detection_plugins():
        if isinstance(plugin, dict) and isinstance(plugin.get("name"), str):
            names[plugin["name"].strip().upper()] = plugin["name"]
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
    if isinstance(value, str):
        yield value
    elif isinstance(value, dict):
        for item in value.values():
            yield from _strings(item)
    elif isinstance(value, list):
        for item in value:
            yield from _strings(item)


def variants(text: str) -> Set[str]:
    """The text as written, and as a client or shell may read it: without tabs and line
    breaks, percent-decoded, with full-width dots as dots."""
    plain = re.sub(r"[\t\r\n]", "", text).translate(FULLWIDTH_DOTS)
    return {text, plain, urllib.parse.unquote(plain)}


def xmlns_spans(text: str) -> List[Tuple[int, int]]:
    """Where XML namespace values are: names, never fetched."""
    return [m.span(1) for m in re.finditer(r"""\bxmlns(?::[\w.-]+)?\s*=\s*["']([^"']*)["']""", text)]


def host_findings(text: str) -> Tuple[Set[str], Set[str]]:
    """(errors, warnings) for every host a payload could make the target contact."""
    errors: Set[str] = set()
    warnings: Set[str] = set()
    for variant in variants(text):
        skip = xmlns_spans(variant)

        def in_xmlns(pos: int) -> bool:
            return any(start <= pos < end for start, end in skip)

        for match in URL_RE.finditer(variant):
            if in_xmlns(match.start()) or XMLNS_RE.search(variant, 0, match.start()):
                continue
            hosts = {match.group(2)}
            first = FIRST_LABEL_RE.match(variant, match.start())
            if first:
                hosts.add(first.group(1))
            for host in hosts:
                problem = host_problem(host)
                if problem:
                    errors.add(problem)
        for match in BARE_HOST_RE.finditer(variant):
            host = match.group(1)
            if in_xmlns(match.start()) or host_problem(host) is None:
                continue
            before = variant[max(0, match.start() - 80):match.start()]
            if before.endswith("/") and not before.endswith("//"):
                continue  # a path segment such as /p.dtd, not a host
            if NETWORK_CONTEXT_RE.search(before) or variant[max(0, match.start() - 3):match.start()].endswith((":/", ":\\")):
                errors.add(host_problem(host))
            else:
                warnings.add(f"mentions '{host}', which looks like a host name; if the target could contact it, "
                             "use wafmap.invalid instead")
    return errors, warnings


def check_plugin(rel: Path, plugin: dict, report: Report) -> None:
    path = rel.as_posix()
    author, file_id = rel.parts[1], rel.stem
    if plugin.get("author") != author:
        report.error(path, f"author must be '{author}', the folder it is in")
    name = plugin.get("name")
    if not isinstance(name, str) or not NAME_RE.fullmatch(name):
        report.error(path, "name must be 2-64 letters, digits or underscores, starting with a letter "
                           "(it is what users pass to --only)")
    if plugin.get("id") != file_id:
        report.error(path, f"id must be '{file_id}', the file name")
    if plugin.get("license") != LICENSE:
        report.error(path, f"license must be {LICENSE}")
    for key in ("schema_version", "min_wafmap_version"):
        if key not in plugin:
            report.error(path, f"{key} is required in the Hub")
    description = plugin.get("description")
    if not isinstance(description, str) or not description.strip():
        report.error(path, "description is required in the Hub: one or two sentences on what the plugin tests")
    if "payloads" not in plugin:
        report.error(path, "the Hub takes attack plugins only (a list of payloads); vendor detection belongs in wafmap")
        return
    payloads = plugin.get("payloads") if isinstance(plugin.get("payloads"), list) else []
    if len(payloads) > MAX_PAYLOADS:
        report.error(path, f"has {len(payloads)} payloads; the Hub allows at most {MAX_PAYLOADS} per plugin")
    for pid, text in payload_texts(plugin):
        for pattern, what in DESTRUCTIVE:
            if pattern.search(text):
                report.error(path, f"payload '{pid}' {what}; Hub payloads must not harm the target")
        errors, warnings = host_findings(text)
        for message in sorted(errors):
            report.error(path, f"payload '{pid}' {message}")
        for message in sorted(warnings - errors):
            report.warning(path, f"payload '{pid}' {message}")
        if SLOW.search(text):
            report.warning(path, f"payload '{pid}' makes the target wait; keep the delay short and say why")


def check_all(root: Path, report: Report, names_in_wafmap: Dict[str, str]) -> None:
    seen_names: Dict[str, str] = {}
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
        plugin = load(root, rel)
        if plugin is None:
            continue  # `wafmap plugins validate` reports why
        check_plugin(rel, plugin, report)
        name = plugin.get("name")
        if isinstance(name, str) and name.strip():
            key = name.strip().upper()
            if key in names_in_wafmap:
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
    target = str((root / PLUGINS).resolve())
    with tempfile.TemporaryDirectory() as neutral:
        result = subprocess.run([sys.executable, "-I", "-m", "wafmap.cli", "plugins", "validate", "--strict", target],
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
    if login in maintainers(root, base):
        return
    changed = [line.split("\t") for line in git(root, "diff", "--name-status", "--no-renames", f"{base}...{head}").splitlines()]
    for status, *paths in changed:
        for path in paths:
            parts = Path(path).parts
            if len(parts) >= 2 and parts[0] == PLUGINS and parts[1] == login:
                continue
            where = f"plugins/{login}/" if login != OFFICIAL else "your own folder"
            report.error(path, f"a pull request from {author} may only change files in {where}")


def check_signoffs(root: Path, base: str, head: str, report: Report) -> None:
    """Every commit carries a Signed-off-by line with its author's email (the DCO)."""
    log = git(root, "log", "--format=%H%x1f%ae%x1f%B%x1e", f"{base}..{head}")
    for entry in filter(None, (e.strip() for e in log.split("\x1e"))):
        sha, email, body = entry.split("\x1f", 2)
        signers = re.findall(r"(?im)^Signed-off-by:\s*.+<([^>]+)>\s*$", body)
        if not any(s.lower() == email.lower() for s in signers):
            report.error(".", f"commit {sha[:7]} has no 'Signed-off-by' line for its author <{email}>; "
                              "add one with git commit -s (see CONTRIBUTING.md)")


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
        check_signoffs(root, args.base, args.head, report)
        if args.pr_author:
            check_changes(root, args.base, args.head, args.pr_author, report)

    count = len(plugin_files(root))
    print(f"\n{count} plugin file{'s' if count != 1 else ''} checked: "
          f"{report.errors} error{'s' if report.errors != 1 else ''}, "
          f"{report.warnings} warning{'s' if report.warnings != 1 else ''}.")
    return 1 if report.errors else 0


if __name__ == "__main__":
    sys.exit(main())
