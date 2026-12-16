"""
Build hub.wafmap.com: a static catalogue of the Hub's plugins.

    python scripts/build.py                 # writes site/
    python scripts/build.py --root DIR --out DIR

Writes, for every plugin in plugins/<author>/<id>.yaml (attack categories, vendor detection and,
from wafmap 1.4.0, evasion techniques):
  site/plugins/<author>/<id>.html   its page
  site/plugins/<author>/<id>.yaml   the file itself, to download (techniques: site/techniques/<author>/<id>.yaml)
plus site/index.html (the catalogue: every plugin, grouped by attack family and vendor type, with
filters and sorting in app.js), site/vendors.html (the same catalogue opened on vendors),
site/index.json (the machine-readable index, which scripts/sign.py signs: attack and vendor plugins in
`plugins`, technique plugins in a separate `techniques` list that wafmap 1.2 and 1.3 ignore),
the 404 page, sitemap, security headers, styles, script and brand icons.

Everything taken from a plugin is HTML-escaped; only https:// references become links.
The output depends only on the commit (the plugin files, and git history for the date each plugin
was first added), so two builds of the same commit are identical.
Uses only the standard library, PyYAML and the installed wafmap (for its brand icons).
"""

import argparse
import datetime as dt
import hashlib
import html
import json
import re
import shlex
import shutil
import subprocess
import sys
from importlib import resources
from pathlib import Path
from typing import Dict, List, Optional

import yaml

ROOT = Path(__file__).resolve().parent.parent
SITE_SRC = "site_src"
SITE_URL = "https://hub.wafmap.com"
REPO = "https://github.com/wafmap/wafmap-hub"
RAW = "https://raw.githubusercontent.com/wafmap/wafmap-hub/main"
WAFMAP = "https://github.com/wafmap/wafmap"
INDEX_SCHEMA = 1
BRAND_FILES = ["favicon.svg", "favicon.ico", "apple-touch-icon.png", "wafmap-logo-dark.svg"]
SAFE_LINK = re.compile(r"https://[A-Za-z0-9.-]+(?:[/?#][^\s\"'<>]*)?")
ID_RE = re.compile(r"[a-z0-9][a-z0-9-]{1,63}")
HANDLE_RE = re.compile(r"[a-z0-9](?:[a-z0-9]|-(?=[a-z0-9])){0,38}")
NAME_RE = re.compile(r"[A-Za-z][A-Za-z0-9_]{1,63}")  # the same rule as scripts/check.py
VENDOR_NAME_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9 .()&/+-]{0,62}[A-Za-z0-9.)]")  # also as check.py
VERSION_RE = re.compile(r"(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})")  # as wafmap reads it
# wafmap refuses an index over 1 MiB or 2,000 plugins; stay well under both.
MAX_INDEX_BYTES = 512 * 1024
MAX_INDEX_PLUGINS = 1500
CHANNEL_LABELS = {"official": "Official", "community": "Community"}
VENDOR_TYPES = {"cdn": "CDN / edge", "waf": "WAF", "bot": "Bot protection", "other": "Other infrastructure"}
VENDOR_BLURBS = {"cdn": "Networks that cache and serve the site.", "waf": "Firewalls that filter requests.",
                 "bot": "Services that challenge automated clients.",
                 "other": "Load balancers, gateways and hosting platforms."}
# Attack families for the catalogue. A plugin may name one with an optional `family` field (one of
# these keys); otherwise its name is looked up here, and anything else goes under "other".
FAMILIES = {
    "injection": ("Injection", "Strings that try to change a query or command the app runs."),
    "client-side": ("Client-side", "Scripts and headers aimed at the visitor\u2019s browser."),
    "server-side": ("Server-side and files", "Requests that make the server fetch, include or reveal files."),
    "evasion": ("Evasion and scanners", "Tricks to slip past signatures, and scanner or malware traffic."),
    "other": ("Other attacks", "Categories that don\u2019t fit the families above."),
}
FAMILY_OF = {name: family for family, names in {
    "injection": ["SQL_INJECTION", "NOSQL_INJECTION", "COMMAND_EXECUTION", "LDAP_INJECTION", "XPATH_INJECTION",
                  "SERVER_SIDE_CODE_INJECTION", "LOG4SHELL", "AUTH_ATTACK"],
    "client-side": ["XSS_INLINE", "HTTP_RESPONSE_SPLITTING", "PROTOTYPE_POLLUTION"],
    "server-side": ["SSRF", "XXE", "REMOTE_FILE_INCLUDE", "PATH_TRAVERSAL", "OTHER_APP_ATTACK", "PREDICTABLE_RESOURCE"],
    "evasion": ["DETECTION_EVASION", "NON_BROWSER_CLIENT", "VULNERABILITY_SCAN", "TROJAN_BACKDOOR_SPYWARE"],
}.items() for name in names}
# Technique plugins (wafmap 1.4.0, `signatures --evasion`), grouped by how they reshape a payload.
TECHNIQUE_FAMILIES = {
    "encoding": ("Encodings", "The same payload written with other character encodings."),
    "syntax": ("Syntax", "The same payload rewritten in syntax the target reads the same way."),
    "request": ("Request shape", "The same payload sent in another part or shape of the request."),
}
CARDS_PER_GROUP = 6  # app.js shows this many per group until "Show all"; without JavaScript every card shows
MONTHS = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"]


def e(value) -> str:
    """Escape any value for HTML text or a quoted attribute."""
    return html.escape("" if value is None else str(value), quote=True)


def text_list(value) -> List[str]:
    if isinstance(value, str):
        return [value]
    if isinstance(value, list):
        return [str(v) for v in value if isinstance(v, (str, int, float))]
    return []


def read_plugins(root: Path) -> List[dict]:
    """Every plugin at plugins/<author>/<id>.yaml that loads as an attack plugin, sorted."""
    found = []
    base = root / "plugins"
    for path in sorted(base.glob("*/*.yaml")) if base.is_dir() else []:
        author, plugin_id = path.parent.name, path.stem
        if not (HANDLE_RE.fullmatch(author) and ID_RE.fullmatch(plugin_id)):
            continue
        if path.is_symlink() or path.parent.is_symlink() or base.is_symlink():
            print(f"skipped {path.relative_to(root)}: a symbolic link", file=sys.stderr)
            continue
        raw = path.read_bytes()
        try:
            data = yaml.safe_load(raw.decode("utf-8"))
        except Exception:  # noqa: BLE001 - check.py reports unreadable files; the site skips them
            print(f"skipped {path.relative_to(root)}: not readable", file=sys.stderr)
            continue
        if not isinstance(data, dict):
            print(f"skipped {path.relative_to(root)}: not a plugin", file=sys.stderr)
            continue
        if "payloads" in data:
            kind = "attack"
        else:
            kind = "technique" if "variants" in data else "detection"
        if (kind == "attack" and not isinstance(data.get("payloads"), list)) or \
                (kind == "technique" and not isinstance(data.get("variants"), list)):
            print(f"skipped {path.relative_to(root)}: payloads or variants isn't a list", file=sys.stderr)
            continue
        name_rule = VENDOR_NAME_RE if kind == "detection" else NAME_RE
        if not isinstance(data.get("name"), str) or not name_rule.fullmatch(data["name"]):
            # An attack name goes into commands people copy into a shell: never publish an unsafe one.
            print(f"skipped {path.relative_to(root)}: unsafe name", file=sys.stderr)
            continue
        if not isinstance(data.get("version"), str) or not VERSION_RE.fullmatch(data["version"]):
            # One version wafmap can't read would make it refuse the whole index.
            print(f"skipped {path.relative_to(root)}: version isn't X.Y.Z", file=sys.stderr)
            continue
        found.append({"author": author, "id": plugin_id, "data": data, "raw": raw, "kind": kind,
                      "path": path.relative_to(root).as_posix()})
    return found


def served_path(plugin: dict) -> str:
    """Where the file is downloaded from: technique plugins under techniques/, the rest under plugins/."""
    folder = "techniques" if plugin["kind"] == "technique" else "plugins"
    return f"{folder}/{plugin['author']}/{plugin['id']}.yaml"


def applies_text(applies_to) -> str:
    """A technique's applies_to in a few words."""
    if not isinstance(applies_to, dict):
        return "every blocked payload"
    parts = []
    if applies_to.get("categories"):
        parts.append(", ".join(text_list(applies_to["categories"])))
    if applies_to.get("tags"):
        parts.append("tagged " + ", ".join(text_list(applies_to["tags"])))
    if applies_to.get("sent_in"):
        parts.append("sent in " + ", ".join(text_list(applies_to["sent_in"])))
    return "; ".join(parts) or "every blocked payload"


def summary(plugin: dict) -> dict:
    """The plugin's entry in index.json."""
    data, author, plugin_id = plugin["data"], plugin["author"], plugin["id"]
    payloads = [p for p in data.get("payloads") or [] if isinstance(p, dict)]
    request = data.get("request") if isinstance(data.get("request"), dict) else {}
    kind = plugin["kind"]
    vendor_type = str(data.get("type", "other")).lower() if kind == "detection" else ""
    technique = {}
    if kind == "technique":
        family = data.get("family")
        technique = {"family": family if family in TECHNIQUE_FAMILIES else "",
                     "variants": sum(1 for v in data.get("variants") or [] if isinstance(v, dict)),
                     "applies_to": applies_text(data.get("applies_to"))}
    entry = {
        "id": plugin_id,
        "author": author,
        "kind": kind,
        "vendor_type": vendor_type if vendor_type in VENDOR_TYPES or not vendor_type else "other",
        "signals": signal_counts(data) if kind == "detection" else {},
        "name": str(data.get("name", "")),
        "version": str(data.get("version", "")),
        "description": " ".join(str(data.get("description", "")).split()),
        "license": str(data.get("license", "")),
        "tags": text_list(data.get("tags")),
        "cwe": str(data.get("cwe", "")),
        "cve": text_list(data.get("cve")),
        "references": [r for r in text_list(data.get("references")) if SAFE_LINK.fullmatch(r)],
        "min_wafmap_version": str(data.get("min_wafmap_version", "")),
        "schema_version": str(data.get("schema_version", "")),
        "payloads": len(payloads),
        "sent_as": sent_as(request) if kind == "attack" else "",
        "path": served_path(plugin),
        "page": f"{SITE_URL}/plugins/{author}/{plugin_id}",
        "download": f"{SITE_URL}/{served_path(plugin)}",
        "source": f"{REPO}/blob/main/{plugin['path']}",
        "sha256": hashlib.sha256(plugin["raw"]).hexdigest(),
        # Trust label read by `wafmap plugins update`: the maintainer's own folder is official,
        # every other folder community. sequence and generated are added by scripts/sign.py.
        "channel": "official" if author == "wafmap" else "community",
    }
    entry.update(technique)
    return entry


def signal_counts(data: dict) -> Dict[str, int]:
    block = data.get("block_page") if isinstance(data.get("block_page"), dict) else {}
    counts = {"headers": len(data.get("patterns") or []), "cookies": len(data.get("cookies") or []),
              "dns": len(data.get("cname") or []), "ip_ranges": len(data.get("ip_ranges") or []),
              "block_page": int(bool(block))}
    return {k: v for k, v in counts.items() if v}


def sent_as(request: dict) -> str:
    """How the plugin's payloads are sent, in a few words."""
    method = str(request.get("method", "GET")).upper()
    if request.get("multipart"):
        return f"{method} multipart upload"
    if request.get("header"):
        return f"{method}, in the {request['header']} header"
    if request.get("location") == "path":
        return f"{method}, as the URL path"
    if method == "POST":
        return f"POST, form field {request.get('param', 'q')}"
    return f"{method}, query parameter {request.get('param', 'q')}"


def page(title: str, description: str, canonical: str, body: str, depth: int) -> str:
    up = "../" * depth
    return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{e(title)}</title>
<meta name="description" content="{e(description)}">
<link rel="canonical" href="{e(canonical)}">
<meta property="og:title" content="{e(title)}">
<meta property="og:description" content="{e(description)}">
<meta property="og:url" content="{e(canonical)}">
<meta property="og:type" content="website">
<link rel="icon" href="/favicon.ico" sizes="16x16 32x32 48x48 64x64">
<link rel="icon" href="/favicon.svg" type="image/svg+xml">
<link rel="apple-touch-icon" href="/apple-touch-icon.png">
<meta name="theme-color" content="#080F26">
<link rel="stylesheet" href="{up}styles.css">
</head>
<body>
<a class="skip" href="#main">Skip to content</a>
<header class="site-header"><div class="wrap">
  <a class="logo" href="/" aria-label="wafmap Hub home"><img src="/wafmap-logo-dark.svg" alt="wafmap" width="142" height="32"><span>Hub</span></a>
  <nav aria-label="Main">
    <a href="/">Plugins</a>
    <a href="/vendors">Vendors</a>
    <a href="{REPO}/blob/main/CONTRIBUTING.md">Contribute</a>
    <a href="{WAFMAP}">wafmap</a>
    <a href="{REPO}">GitHub</a>
  </nav>
</div></header>
<main id="main" class="wrap">
{body}
</main>
<footer class="site-footer"><div class="wrap">
  <p>Plugins are reviewed before they are added, but not validated against real WAFs. Read a plugin before you run it, and test only sites you are authorised to test.</p>
  <p><a href="{REPO}/blob/main/SECURITY.md">Report an unsafe plugin</a> · <a href="{REPO}/blob/main/LICENSE">Apache-2.0</a> · <a href="/index.json">index.json</a></p>
</div></footer>
<script src="/app.js" defer></script>
</body>
</html>
"""


def breakable(name: str) -> str:
    """An attack name, escaped, that may wrap only after an underscore (never mid-word)."""
    return e(name).replace("_", "_<wbr>")


def family_of(plugin: dict) -> str:
    """The catalogue group of a plugin: an attack family, or the vendor type."""
    data = plugin["data"]
    if plugin["kind"] == "detection":
        vendor_type = str(data.get("type", "other")).lower()
        return vendor_type if vendor_type in VENDOR_TYPES else "other"
    if plugin["kind"] == "technique":
        family = data.get("family")
        return family if family in TECHNIQUE_FAMILIES else "syntax"
    family = data.get("family")
    if isinstance(family, str) and family in FAMILIES:
        return family
    return FAMILY_OF.get(str(data.get("name", "")).upper(), "other")


def added_times(root: Path) -> Dict[str, int]:
    """When each plugin file was first added, from git history (Unix seconds), keyed by its path.
    Empty when root isn't a git checkout: the catalogue then has no dates and Newest sorts by name."""
    try:
        result = subprocess.run(["git", "-c", "core.quotePath=false", "log", "--diff-filter=A", "--name-only",
                                 "--format=%x00%at", "--", "plugins/"], cwd=root, capture_output=True, text=True,
                                timeout=60, check=False)
    except (OSError, subprocess.SubprocessError):
        return {}
    if result.returncode != 0:
        return {}
    times: Dict[str, int] = {}
    for chunk in result.stdout.split("\x00")[1:]:
        lines = [line.strip() for line in chunk.strip().splitlines() if line.strip()]
        if not lines or not re.fullmatch(r"[0-9]{1,12}", lines[0]):
            continue
        for path in lines[1:]:
            times[path] = int(lines[0])  # newest first, so the last write is the first addition
    return times


def day(seconds: int) -> str:
    d = dt.datetime.fromtimestamp(seconds, dt.timezone.utc)
    return f"{d.day} {MONTHS[d.month - 1]} {d.year}"


def catalogue_page(entries: List[dict], extras: Dict[str, dict], kind: str = "all") -> str:
    """The catalogue: every plugin, grouped. kind "vendor" is the /vendors page: the same catalogue,
    opened on vendors (without JavaScript it shows only them)."""
    attacks = [entry for entry in entries if entry["kind"] == "attack"]
    vendors = [entry for entry in entries if entry["kind"] == "detection"]
    techniques = [entry for entry in entries if entry["kind"] == "technique"]
    group_of = lambda entry: extras[entry["path"]]["group"]  # noqa: E731

    def group_section(key: str, label: str, blurb: str, items: List[dict]) -> str:
        items = sorted(items, key=lambda entry: entry["name"].lower())
        cards = "\n".join(card(entry, extras[entry["path"]]) for entry in items)
        more = (f'\n      <button type="button" class="more" data-more="{e(key)}" hidden>Show all {len(items)} '
                f'{e(label)}</button>' if len(items) > CARDS_PER_GROUP + 2 else "")
        return f"""    <section class="group" data-group="{e(key)}" aria-labelledby="group-{e(key)}">
      <div class="group-head">
        <h3 id="group-{e(key)}">{e(label)} <span class="n" data-count>{len(items)}</span></h3>
        <p>{e(blurb)}</p>
      </div>
      <ul class="cards">
{cards}
      </ul>{more}
    </section>"""

    attack_groups = "\n".join(
        group_section(key, label, blurb, [x for x in attacks if group_of(x) == key])
        for key, (label, blurb) in FAMILIES.items() if any(group_of(x) == key for x in attacks))
    technique_groups = "\n".join(
        group_section(key, label, blurb, [x for x in techniques if group_of(x) == key])
        for key, (label, blurb) in TECHNIQUE_FAMILIES.items() if any(group_of(x) == key for x in techniques))
    vendor_groups = "\n".join(
        group_section(key, label, VENDOR_BLURBS[key], [x for x in vendors if group_of(x) == key])
        for key, label in VENDOR_TYPES.items() if any(group_of(x) == key for x in vendors))

    def checks(groups: List[tuple], items: List[dict]) -> str:
        return "\n".join(
            f'          <label class="check"><input type="checkbox" name="group" value="{e(key)}">'
            f'<span>{e(label)}</span><span class="n">{sum(1 for x in items if group_of(x) == key)}</span></label>'
            for key, label in groups if any(group_of(x) == key for x in items))

    official = sum(1 for x in entries if x["channel"] == "official")
    dated = sorted((extras[x["path"]]["added"], x["name"].lower()) for x in entries if extras[x["path"]]["added"])
    banner = ""
    if dated and day(dated[0][0]) != day(dated[-1][0]):
        # News only once the Hub has a history: the plugins added on the most recent day, by name.
        last = day(dated[-1][0])
        latest = sorted((x for x in entries if extras[x["path"]]["added"] and day(extras[x["path"]]["added"]) == last),
                        key=lambda x: x["name"].lower())
        names = ", ".join(f'<a href="/plugins/{e(x["author"])}/{e(x["id"])}">'
                          f'{e(x["name"]) if x["kind"] == "detection" else breakable(x["name"])}</a>' for x in latest[:3])
        more = f" and {len(latest) - 3} more" if len(latest) > 3 else ""
        banner = (f'<p class="banner"><span class="pill">New</span><span class="banner-text">Added {e(last)}: '
                  f'{names}{more}.</span><a class="btn-ghost" href="/?sort=new" data-newest>See the newest</a></p>')
    vendor_only = kind == "vendor"
    technique_fieldset = technique_section = ""
    if techniques:
        technique_fieldset = f"""    <fieldset data-kind="technique">
      <legend>Technique families</legend>
{checks([(k, v[0]) for k, v in TECHNIQUE_FAMILIES.items()], techniques)}
    </fieldset>
"""
        technique_section = f"""    <section class="kind" data-kind="technique" aria-labelledby="kind-technique"{" hidden" if vendor_only else ""}>
      <h2 id="kind-technique">Techniques</h2>
      <p class="kind-blurb">What <code>wafmap signatures --evasion</code> does to payloads the WAF blocks: encoded and reshaped versions, to see whether it still holds them. wafmap 1.4.0 and later.</p>
{technique_groups}
    </section>"""
    tabs = [("all", "/", "All", len(entries)), ("attack", "/?kind=attack", "Attack categories", len(attacks))]
    if techniques:
        tabs.append(("technique", "/?kind=technique", "Techniques", len(techniques)))
    tabs.append(("vendor", "/vendors", "Vendors", len(vendors)))
    tab_links = "\n".join(
        f'          <a href="{href}" data-kind="{key}"{" aria-current=\"page\"" if key == kind else ""}>{label} '
        f'<span class="n" data-tab-count>{count}</span></a>' for key, href, label, count in tabs)
    body = f"""<section class="hero">
  <div class="hero-text">
    <h1>Plugins for wafmap</h1>
    <p class="lead">Attack categories test which requests a site's WAF blocks{', and techniques whether it still blocks them encoded or reshaped' if techniques else ''}. Vendor plugins identify the CDN, WAF and bot protection in front of it. Every plugin is data only, reviewed, and cites its sources.</p>
  </div>
  <dl class="stats">
    <div><dt>plugins</dt><dd>{len(entries)}</dd></div>
    <div><dt>attack categories</dt><dd>{len(attacks)}</dd></div>
    {f'<div><dt>techniques</dt><dd>{len(techniques)}</dd></div>' if techniques else ''}
    <div><dt>vendors</dt><dd>{len(vendors)}</dd></div>
  </dl>
</section>
{banner}
<div class="catalogue" id="catalogue" data-kind="{e(kind)}" data-per-group="{CARDS_PER_GROUP}">
  <aside class="filters" id="filters" aria-label="Filters" hidden>
    <fieldset data-kind="attack">
      <legend>Attack families</legend>
{checks([(k, v[0]) for k, v in FAMILIES.items()], attacks)}
    </fieldset>
{technique_fieldset}    <fieldset data-kind="vendor">
      <legend>Vendor types</legend>
{checks(list(VENDOR_TYPES.items()), vendors)}
    </fieldset>
    <fieldset>
      <legend>Source</legend>
      <label class="check"><input type="radio" name="source" value="all" checked><span>All</span><span class="n">{len(entries)}</span></label>
      <label class="check"><input type="radio" name="source" value="official"><span>Official</span><span class="n">{official}</span></label>
      <label class="check"><input type="radio" name="source" value="community"><span>Community</span><span class="n">{len(entries) - official}</span></label>
      <p class="hint">Official plugins are the maintainer's and come with wafmap. Community plugins load only with <code>--community</code>.</p>
    </fieldset>
  </aside>
  <div class="results">
    <label class="search" id="search-box" hidden><span class="visually-hidden">Search plugins</span>
      <input id="search" type="search" placeholder="Search plugins, CWEs, vendors" autocomplete="off" maxlength="100">
    </label>
    <div class="toolbar">
      <nav class="tabs" id="tabs" aria-label="Plugin kind" hidden>
{tab_links}
      </nav>
      <div class="tools">
      <button type="button" class="btn-ghost filter-toggle" id="filter-toggle" aria-controls="filters" aria-expanded="false" hidden>Filters</button>
      <label class="sort" id="sort-box" hidden>Sort
        <select id="sort">
          <option value="group">By family and type</option>
          <option value="new">Newest first</option>
          <option value="name">Name A&#8211;Z</option>
          <option value="payloads">Most payloads</option>
        </select>
      </label>
      </div>
    </div>
    <div class="active" id="active" hidden>
      <span class="result-count" id="result-count" aria-live="polite"></span>
      <span class="chips" id="chips"></span>
      <button type="button" class="link-button" id="clear" hidden>Clear all</button>
    </div>
    <section class="kind" data-kind="attack" aria-labelledby="kind-attack"{" hidden" if vendor_only else ""}>
      <h2 id="kind-attack">Attack categories</h2>
      <p class="kind-blurb">What <code>wafmap signatures</code> sends, grouped by the weakness each category tests.</p>
{attack_groups}
    </section>
{technique_section}
    <section class="kind" data-kind="vendor" aria-labelledby="kind-vendor">
      <h2 id="kind-vendor">Vendors</h2>
      <p class="kind-blurb">What <code>wafmap discover</code> recognises, grouped by what the vendor does. They send nothing to the site.</p>
{vendor_groups}
    </section>
    <section class="flat" id="flat" aria-label="Sorted plugins" hidden><ul class="cards" id="flat-list"></ul></section>
    <div class="empty" id="empty" hidden>
      <p>No plugin matches these filters.</p>
      <button type="button" class="btn" id="clear-empty">Clear filters</button>
    </div>
  </div>
</div>
<section class="howto" aria-labelledby="use-heading">
  <h2 id="use-heading">Use a plugin</h2>
  <ol>
    <li>Install wafmap 1.2.0 or later: <code>pipx install wafmap</code>. It comes with the official plugins.</li>
    <li>Get the latest: <code>wafmap plugins update</code> (official), or <code>wafmap plugins update --community</code> to add community plugins. Every download is checked against an index signed by the maintainer.</li>
    <li>Run a category: <code>wafmap signatures https://your-test-site.example --only NAME</code></li>
  </ol>
  <p>Or read a plugin, download it into a folder of your own and pass <code>--plugins FOLDER</code>. To add or fix one, see <a href="{REPO}/blob/main/CONTRIBUTING.md">how to contribute a plugin</a>.</p>
</section>"""
    if vendor_only:
        return page("wafmap Hub: vendor plugins for wafmap",
                    "Vendor detection plugins for wafmap: how it identifies the CDN, WAF and bot protection in front of a site.",
                    f"{SITE_URL}/vendors", body, 0)
    return page("wafmap Hub: plugins for wafmap",
                "Plugins for wafmap: attack categories that show which requests a site's WAF blocks, and vendor plugins that identify the CDN, WAF and bot protection in front of it.",
                f"{SITE_URL}/", body, 0)


def vendor_page(plugin: dict, entry: dict) -> str:
    data = plugin["data"]
    author, plugin_id = entry["author"], entry["id"]
    rows = []
    for pattern in data.get("patterns") or []:
        if isinstance(pattern, dict):
            how = (f"contains <code>{e(pattern['contains'])}</code>" if "contains" in pattern else
                   f"matches <code>{e(pattern['regex'])}</code>" if "regex" in pattern else "is present")
            weak = " (weak signal)" if str(pattern.get("weight", "")).lower() == "weak" else ""
            rows.append(f"<tr><td>Header</td><td><code>{e(pattern.get('header'))}</code> {how}{weak}</td></tr>")
    for cookie in text_list(data.get("cookies")):
        rows.append(f"<tr><td>Cookie</td><td><code>{e(cookie)}</code></td></tr>")
    for name in text_list(data.get("cname")):
        rows.append(f"<tr><td>DNS name</td><td>CNAME ends with <code>{e(name)}</code></td></tr>")
    ranges = text_list(data.get("ip_ranges"))
    if ranges:
        shown = ", ".join(f"<code>{e(r)}</code>" for r in ranges[:5])
        more = f" and {len(ranges) - 5} more" if len(ranges) > 5 else ""
        rows.append(f"<tr><td>IP ranges</td><td>{shown}{more}</td></tr>")
    block = data.get("block_page") if isinstance(data.get("block_page"), dict) else {}
    if block:
        parts = []
        if block.get("status"):
            parts.append("status " + ", ".join(e(s) for s in text_list(block["status"])))
        parts += [f"text <code>{e(t)}</code>" for t in text_list(block.get("body"))]
        rows.append(f"<tr><td>Block page</td><td>{'; '.join(parts) or 'see the plugin'}</td></tr>")
    references = "".join(
        f'<li><a href="{e(ref)}" rel="nofollow ugc noopener noreferrer">{e(ref)}</a></li>' for ref in entry["references"])
    facts = [("Type", VENDOR_TYPES.get(entry["vendor_type"], "Other infrastructure")), ("Version", entry["version"]),
             ("Author", f'<a href="https://github.com/{e(author)}">{e(author)}</a>'),
             ("Channel", CHANNEL_LABELS[entry["channel"]] + (" (maintained by wafmap)" if entry["channel"] == "official"
                                                            else " (reviewed, not maintained by wafmap)")), ("License", entry["license"]),
             ("Needs wafmap", f"{entry['min_wafmap_version']} or later" if entry["min_wafmap_version"] else ""),
             ("SHA-256", f'<code class="hash">{e(entry["sha256"])}</code>')]
    raw_facts = {"Author", "SHA-256"}
    fact_rows = "".join(f"<dt>{name}</dt><dd>{value if name in raw_facts else e(value)}</dd>"
                        for name, value in facts if value not in ("", None))
    body = f"""<nav class="crumbs" aria-label="Breadcrumb"><a href="/vendors">Vendors</a> / {e(author)} / {e(plugin_id)}</nav>
<article class="plugin">
  <header>
    <h1 class="vendor-name">{e(entry['name'])}</h1>
    <p class="lead">{e(entry['description'])}</p>
  </header>
  <div class="columns">
    <div class="main-col">
      <section aria-labelledby="signals-heading">
        <h2 id="signals-heading">Signals</h2>
        <p>What <code>wafmap discover</code> looks for. One strong signal confirms the vendor; weak ones need a second.</p>
        <div class="table-wrap"><table>
          <thead><tr><th scope="col">Where</th><th scope="col">What</th></tr></thead>
          <tbody>
{chr(10).join(rows)}
          </tbody>
        </table></div>
        <p class="links"><a href="/plugins/{e(author)}/{e(plugin_id)}.yaml">Download the YAML</a> · <a href="{e(entry['source'])}">View the source and history on GitHub</a></p>
      </section>
    </div>
    <aside class="side-col" aria-label="About this plugin">
      <dl class="facts">{fact_rows}</dl>
      {f'<h2 class="small">Sources</h2><ul class="refs">{references}</ul>' if references else ''}
    </aside>
  </div>
</article>"""
    description = entry["description"] or f"How wafmap detects {entry['name']}."
    return page(f"{entry['name']} · wafmap Hub", description, f"{SITE_URL}/plugins/{author}/{plugin_id}", body, 2)


def card(entry: dict, extra: dict) -> str:
    tags = "".join(f'<li>{e(tag)}</li>' for tag in entry["tags"])
    attack = entry["kind"] == "attack"
    technique = entry["kind"] == "technique"
    group = extra["group"]
    badge = (FAMILIES[group][0] if attack else TECHNIQUE_FAMILIES[group][0] if technique
             else VENDOR_TYPES.get(group, "Other infrastructure"))
    cwe = re.search(r"CWE-[0-9]{1,6}", entry["cwe"])
    search = " ".join([entry["name"], entry["id"], entry["author"], entry["description"], entry["cwe"], badge,
                       *entry["tags"], *entry["cve"]]).lower()
    meta = [] if entry["version"] == "1.0.0" else [f"v{e(entry['version'])}"]
    if attack:
        meta.append(f"{e(entry['payloads'])} payload{'s' if entry['payloads'] != 1 else ''}")
    if technique:
        meta.append(f"{e(entry['variants'])} variant{'s' if entry['variants'] != 1 else ''}")
    if cwe:
        meta.append(e(cwe.group(0)))
    if entry["channel"] != "official":
        meta.append(f"{CHANNEL_LABELS[entry['channel']]}, by {e(entry['author'])}")
    added = (f'<span class="added" hidden>Added {e(day(extra["added"]))}</span>' if extra["added"] else "")
    return f"""        <li class="card" data-kind="{'attack' if attack else 'technique' if technique else 'vendor'}" data-group="{e(group)}" data-source="{e(entry['channel'])}" data-added="{extra['added']}" data-payloads="{e(entry['variants'] if technique else entry['payloads'])}" data-name="{e(entry['name'].lower())}" data-search="{e(search)}">
          <a href="/plugins/{e(entry['author'])}/{e(entry['id'])}">
            <span class="card-name{' vendor' if entry['kind'] == 'detection' else ''}">{e(entry['name']) if entry['kind'] == 'detection' else breakable(entry['name'])}</span>
            <span class="badge">{e(badge)}</span>
            <span class="card-desc">{e(entry['description'])}</span>
            <span class="card-meta">{"".join(f"<span>{m}</span>" for m in meta)}{added}</span>
          </a>
          {f'<ul class="tags" aria-label="Tags">{tags}</ul>' if tags else ''}
        </li>"""


def plugin_page(plugin: dict, entry: dict) -> str:
    data = plugin["data"]
    author, plugin_id = entry["author"], entry["id"]
    folder = "hub-plugins"
    download = f"curl -fsSLo {shlex.quote(f'{folder}/{plugin_id}.yaml')} {shlex.quote(entry['download'])}"
    run = f"wafmap signatures https://your-test-site.example --plugins {folder} --only {shlex.quote(entry['name'])}"
    rows = []
    for payload in data["payloads"]:
        if not isinstance(payload, dict):
            continue
        own = payload.get("request") if isinstance(payload.get("request"), dict) else None
        base = data.get("request") if isinstance(data.get("request"), dict) else {}
        note = f'<span class="note">Sent as: {e(sent_as({**base, **own}))}</span>' if own else ""
        cve = ", ".join(text_list(payload.get("cve")))
        rows.append(f"""      <tr>
        <td><code>{e(payload.get('id'))}</code></td>
        <td><pre><code>{e(payload.get('payload'))}</code></pre>{note}</td>
        <td>{e(payload.get('description'))}{f'<span class="note">{e(cve)}</span>' if cve else ''}</td>
      </tr>""")
    references = "".join(
        f'<li><a href="{e(ref)}" rel="nofollow ugc noopener noreferrer">{e(ref)}</a></li>' for ref in entry["references"])
    signatures = text_list((data.get("match_criteria") or {}).get("error_signatures")
                           if isinstance(data.get("match_criteria"), dict) else None)
    facts = [("Version", entry["version"]), ("Author", f'<a href="https://github.com/{e(author)}">{e(author)}</a>'),
             ("Channel", CHANNEL_LABELS[entry["channel"]] + (" (maintained by wafmap)" if entry["channel"] == "official"
                                                            else " (reviewed, not maintained by wafmap)")),
             ("License", entry["license"]), ("Payloads", entry["payloads"]), ("Sent as", entry["sent_as"]),
             ("Weakness", entry["cwe"]), ("CVE", ", ".join(entry["cve"])),
             ("Needs wafmap", f"{entry['min_wafmap_version']} or later" if entry["min_wafmap_version"] else ""),
             ("Tags", ", ".join(entry["tags"])),
             ("SHA-256", f'<code class="hash">{e(entry["sha256"])}</code>')]
    raw_facts = {"Author", "SHA-256"}
    fact_rows = "".join(
        f"<dt>{name}</dt><dd>{value if name in raw_facts else e(value)}</dd>"
        for name, value in facts if value not in ("", None))
    body = f"""<nav class="crumbs" aria-label="Breadcrumb"><a href="/">Plugins</a> / {e(author)} / {e(plugin_id)}</nav>
<article class="plugin">
  <header>
    <h1>{breakable(entry['name'])}</h1>
    <p class="lead">{e(entry['description'])}</p>
  </header>
  <div class="columns">
    <div class="main-col">
      <section aria-labelledby="use-heading">
        <h2 id="use-heading">Use it</h2>
        <p>Read the plugin first. Then download it into a folder of your own and run it against a site you are authorised to test:</p>
        <div class="command" data-copy><pre><code>mkdir -p {folder}
{e(download)}
{e(run)}</code></pre></div>
        <p class="links"><a href="/plugins/{e(author)}/{e(plugin_id)}.yaml">Download the YAML</a> · <a href="{e(entry['source'])}">View the source and history on GitHub</a></p>
      </section>
      <section aria-labelledby="payloads-heading">
        <h2 id="payloads-heading">Payloads</h2>
        <div class="table-wrap"><table>
          <thead><tr><th scope="col">ID</th><th scope="col">Test string</th><th scope="col">What it checks</th></tr></thead>
          <tbody>
{chr(10).join(rows)}
          </tbody>
        </table></div>
        {f'<p class="note-block">If the response contains any of these, the payload reached the application: {", ".join(f"<code>{e(s)}</code>" for s in signatures)}</p>' if signatures else ''}
      </section>
    </div>
    <aside class="side-col" aria-label="About this plugin">
      <dl class="facts">{fact_rows}</dl>
      {f'<h2 class="small">Sources</h2><ul class="refs">{references}</ul>' if references else ''}
    </aside>
  </div>
</article>"""
    description = entry["description"] or f"{entry['name']}: a wafmap attack plugin."
    return page(f"{entry['name']} · wafmap Hub", description,
                f"{SITE_URL}/plugins/{author}/{plugin_id}", body, 2)


def transform_text(step) -> str:
    """One transform as YAML would write it: case: alternate, replace {" ": "/**/"}."""
    if not isinstance(step, dict) or len(step) != 1:
        return str(step)
    name, params = next(iter(step.items()))
    if params is None or params == {}:
        return str(name)
    return f"{name}: {json.dumps(params, ensure_ascii=False) if isinstance(params, (dict, list)) else params}"


def technique_page(plugin: dict, entry: dict) -> str:
    data = plugin["data"]
    author, plugin_id = entry["author"], entry["id"]
    folder = "hub-techniques"
    download = f"curl -fsSLo {shlex.quote(f'{folder}/{plugin_id}.yaml')} {shlex.quote(entry['download'])}"
    run = (f"wafmap signatures https://your-test-site.example --plugins {folder} --evasion "
           f"--techniques {shlex.quote(plugin_id)}")
    rows = []
    for variant in data.get("variants") or []:
        if not isinstance(variant, dict):
            continue
        steps = variant.get("transforms") if isinstance(variant.get("transforms"), list) else []
        shown = "\n".join(transform_text(step) for step in steps)
        rows.append(f"""      <tr>
        <td><code>{e(variant.get('id'))}</code></td>
        <td><pre><code>{e(shown)}</code></pre></td>
        <td>{e(variant.get('description'))}</td>
      </tr>""")
    references = "".join(
        f'<li><a href="{e(ref)}" rel="nofollow ugc noopener noreferrer">{e(ref)}</a></li>' for ref in entry["references"])
    family = TECHNIQUE_FAMILIES.get(entry.get("family"), ("", ""))[0]
    facts = [("Family", family), ("Applies to", entry["applies_to"]), ("Version", entry["version"]),
             ("Author", f'<a href="https://github.com/{e(author)}">{e(author)}</a>'),
             ("Channel", CHANNEL_LABELS[entry["channel"]] + (" (maintained by wafmap)" if entry["channel"] == "official"
                                                            else " (reviewed, not maintained by wafmap)")),
             ("License", entry["license"]), ("Variants", entry["variants"]),
             ("Needs wafmap", f"{entry['min_wafmap_version']} or later" if entry["min_wafmap_version"] else ""),
             ("Tags", ", ".join(entry["tags"])),
             ("SHA-256", f'<code class="hash">{e(entry["sha256"])}</code>')]
    raw_facts = {"Author", "SHA-256"}
    fact_rows = "".join(f"<dt>{name}</dt><dd>{value if name in raw_facts else e(value)}</dd>"
                        for name, value in facts if value not in ("", None))
    body = f"""<nav class="crumbs" aria-label="Breadcrumb"><a href="/?kind=technique">Techniques</a> / {e(author)} / {e(plugin_id)}</nav>
<article class="plugin">
  <header>
    <h1>{breakable(entry['name'])}</h1>
    <p class="lead">{e(entry['description'])}</p>
  </header>
  <div class="columns">
    <div class="main-col">
      <section aria-labelledby="use-heading">
        <h2 id="use-heading">Use it</h2>
        <p>A technique reshapes payloads the WAF already blocked, then reports whether it still holds them. Official techniques arrive with <code>wafmap plugins update</code>; to use this one from a folder of your own, against a site you are authorised to test:</p>
        <div class="command" data-copy><pre><code>mkdir -p {folder}
{e(download)}
{e(run)}</code></pre></div>
        <p class="links"><a href="/{e(entry['path'])}">Download the YAML</a> · <a href="{e(entry['source'])}">View the source and history on GitHub</a></p>
      </section>
      <section aria-labelledby="variants-heading">
        <h2 id="variants-heading">Variants</h2>
        <div class="table-wrap"><table>
          <thead><tr><th scope="col">ID</th><th scope="col">Transforms</th><th scope="col">What it does</th></tr></thead>
          <tbody>
{chr(10).join(rows)}
          </tbody>
        </table></div>
      </section>
    </div>
    <aside class="side-col" aria-label="About this plugin">
      <dl class="facts">{fact_rows}</dl>
      {f'<h2 class="small">Sources</h2><ul class="refs">{references}</ul>' if references else ''}
    </aside>
  </div>
</article>"""
    description = entry["description"] or f"{entry['name']}: a wafmap evasion technique."
    return page(f"{entry['name']} · wafmap Hub", description, f"{SITE_URL}/plugins/{author}/{plugin_id}", body, 2)


def not_found_page() -> str:
    body = """<section class="intro">
  <h1>Page not found</h1>
  <p class="lead">That plugin or page isn't in the Hub. It may have been renamed or removed.</p>
  <p><a href="/">See every plugin</a></p>
</section>"""
    return page("Not found · wafmap Hub", "Page not found.", f"{SITE_URL}/404", body, 0)


def sitemap(entries: List[dict]) -> str:
    urls = [f"{SITE_URL}/", f"{SITE_URL}/vendors"] + [entry["page"] for entry in entries]
    items = "".join(f"<url><loc>{e(url)}</loc></url>" for url in urls)
    return f'<?xml version="1.0" encoding="UTF-8"?>\n<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">{items}</urlset>\n'


def write(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8", newline="\n")


def build(root: Path, out: Path) -> List[dict]:
    plugins = read_plugins(root)
    entries = [summary(plugin) for plugin in plugins]
    times = added_times(root)
    # Catalogue-only facts, kept out of index.json so the signed index doesn't change with the page.
    extras = {entry["path"]: {"group": family_of(plugin), "added": times.get(plugin["path"], 0)}
              for plugin, entry in zip(plugins, entries)}
    if out.exists():
        shutil.rmtree(out)
    out.mkdir(parents=True)
    for name in sorted((root / SITE_SRC).iterdir()) if (root / SITE_SRC).is_dir() else []:
        if name.is_file():
            shutil.copyfile(name, out / name.name)
    brand = resources.files("wafmap") / "static" / "brand"
    for name in BRAND_FILES:
        (out / name).write_bytes((brand / name).read_bytes())
    for plugin, entry in zip(plugins, entries):
        folder = out / "plugins" / entry["author"]
        folder.mkdir(parents=True, exist_ok=True)
        download = out / entry["path"]
        download.parent.mkdir(parents=True, exist_ok=True)
        download.write_bytes(plugin["raw"])
        pages = {"attack": plugin_page, "detection": vendor_page, "technique": technique_page}
        write(folder / f"{entry['id']}.html", pages[entry["kind"]](plugin, entry))
    write(out / "index.html", catalogue_page(entries, extras))
    write(out / "vendors.html", catalogue_page(entries, extras, kind="vendor"))
    write(out / "404.html", not_found_page())
    write(out / "sitemap.xml", sitemap(entries))
    listed = [entry for entry in entries if entry["kind"] != "technique"]
    # Technique plugins get their own list: wafmap 1.2 and 1.3 refuse the whole index if `plugins` holds a
    # kind they don't know, and ignore keys they don't read. One signature and sequence cover both lists.
    index = {"schema": INDEX_SCHEMA, "hub": SITE_URL, "repository": REPO, "count": len(listed), "plugins": listed,
             "techniques": [entry for entry in entries if entry["kind"] == "technique"]}
    body = json.dumps(index, indent=2, ensure_ascii=False) + "\n"
    if len(entries) > MAX_INDEX_PLUGINS or len(body.encode("utf-8")) > MAX_INDEX_BYTES:
        raise SystemExit(f"index.json would hold {len(entries)} plugins in {len(body.encode('utf-8'))} bytes; the "
                         f"limit is {MAX_INDEX_PLUGINS} plugins and {MAX_INDEX_BYTES} bytes")
    write(out / "index.json", body)
    return entries


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.strip().splitlines()[0])
    parser.add_argument("--root", default=str(ROOT), help="repository root (default: this repository)")
    parser.add_argument("--out", default=str(ROOT / "site"), help="output folder (default: site/)")
    args = parser.parse_args(argv)
    root = Path(args.root).resolve()
    entries = build(root, Path(args.out).resolve())
    print(f"Built {len(entries)} plugin page{'s' if len(entries) != 1 else ''} into {args.out}.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
