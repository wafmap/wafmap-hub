"""
Build hub.wafmap.com: a static catalogue of the Hub's plugins.

    python scripts/build.py                 # writes site/
    python scripts/build.py --root DIR --out DIR

Writes, for every plugin in plugins/<author>/<id>.yaml (attack categories and vendor detection):
  site/plugins/<author>/<id>.html   its page
  site/plugins/<author>/<id>.yaml   the file itself, to download
plus site/index.html (attack plugins, searchable), site/vendors.html (vendor plugins),
site/index.json (the machine-readable index),
the 404 page, sitemap, security headers, styles, script and brand icons.

Everything taken from a plugin is HTML-escaped; only https:// references become links.
The output depends only on the plugin files, so two builds of the same commit are identical.
Uses only the standard library, PyYAML and the installed wafmap (for its brand icons).
"""

import argparse
import hashlib
import html
import json
import re
import shlex
import shutil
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
        kind = "attack" if isinstance(data.get("payloads"), list) else "detection"
        if kind == "detection" and "payloads" in data:
            print(f"skipped {path.relative_to(root)}: payloads isn't a list", file=sys.stderr)
            continue
        name_rule = NAME_RE if kind == "attack" else VENDOR_NAME_RE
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


def summary(plugin: dict) -> dict:
    """The plugin's entry in index.json."""
    data, author, plugin_id = plugin["data"], plugin["author"], plugin["id"]
    payloads = [p for p in data.get("payloads") or [] if isinstance(p, dict)]
    request = data.get("request") if isinstance(data.get("request"), dict) else {}
    kind = plugin["kind"]
    vendor_type = str(data.get("type", "other")).lower() if kind == "detection" else ""
    return {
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
        "path": plugin["path"],
        "page": f"{SITE_URL}/plugins/{author}/{plugin_id}",
        "download": f"{SITE_URL}/plugins/{author}/{plugin_id}.yaml",
        "source": f"{REPO}/blob/main/{plugin['path']}",
        "sha256": hashlib.sha256(plugin["raw"]).hexdigest(),
        # Trust label read by `wafmap plugins update`: the maintainer's own folder is official,
        # every other folder community. sequence and generated are added by scripts/sign.py.
        "channel": "official" if author == "wafmap" else "community",
    }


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
    <a href="/">Attack plugins</a>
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
</body>
</html>
"""


def index_page(entries: List[dict]) -> str:
    entries = [entry for entry in entries if entry["kind"] == "attack"]
    cards = "\n".join(card(entry) for entry in entries)
    count = len(entries)
    body = f"""<section class="intro">
  <h1>Attack plugins for wafmap</h1>
  <p class="lead">Each plugin is a category of test strings that <code>wafmap signatures</code> sends to a site you're authorised to test, to show which ones its WAF blocks and which get through. Plugins hold data only, never code.</p>
</section>
<section aria-labelledby="list-heading">
  <div class="list-head">
    <h2 id="list-heading">Plugins <span class="muted">(<span id="count">{count}</span>)</span></h2>
    <label class="search"><span class="visually-hidden">Search plugins</span>
      <input id="search" type="search" placeholder="Search by name, tag, weakness or author" autocomplete="off" hidden>
    </label>
  </div>
  <ul class="cards" id="plugins">
{cards}
  </ul>
  <p class="empty" id="empty" hidden>No plugin matches that search.</p>
</section>
<section class="howto" aria-labelledby="use-heading">
  <h2 id="use-heading">Use a plugin</h2>
  <ol>
    <li>Install wafmap 1.2.0 or later: <code>pipx install wafmap</code>. It comes with the official plugins.</li>
    <li>Get the latest: <code>wafmap plugins update</code> (official), or <code>wafmap plugins update --community</code> to add community plugins. Every download is checked against an index signed by the maintainer.</li>
    <li>Run a category: <code>wafmap signatures https://your-test-site.example --only NAME</code></li>
  </ol>
  <p>Or read a plugin, download it into a folder of your own and pass <code>--plugins FOLDER</code>.</p>
  <p>To add your own, see <a href="{REPO}/blob/main/CONTRIBUTING.md">how to contribute a plugin</a>.</p>
</section>
<script src="/app.js" defer></script>"""
    return page("wafmap Hub: attack plugins for wafmap",
                "Community attack plugins for wafmap: categories of test strings that show which attacks a site's WAF blocks.",
                f"{SITE_URL}/", body, 0)


def vendors_page(entries: List[dict]) -> str:
    entries = [entry for entry in entries if entry["kind"] == "detection"]
    groups = []
    for vendor_type, label in VENDOR_TYPES.items():
        items = [entry for entry in entries if entry["vendor_type"] == vendor_type]
        if items:
            groups.append(f'<h2 class="group">{e(label)} <span class="muted">({len(items)})</span></h2>\n'
                          f'<ul class="cards">\n' + "\n".join(card(entry) for entry in items) + "\n</ul>")
    body = f"""<section class="intro">
  <h1>Vendor plugins for wafmap</h1>
  <p class="lead"><code>wafmap discover</code> uses these plugins to identify the CDN, WAF, bot protection and other infrastructure in front of a site, from its response headers, cookies, DNS names, IP ranges and block pages. Each one cites its sources. They send nothing to the site.</p>
</section>
<section aria-label="Vendors">
{chr(10).join(groups)}
</section>
<section class="howto" aria-labelledby="add-heading">
  <h2 id="add-heading">Missing a vendor?</h2>
  <p>wafmap 1.2.0 and later come with these plugins, and <code>wafmap plugins update</code> brings newer versions. To add or fix one, see <a href="{REPO}/blob/main/CONTRIBUTING.md">how to contribute a plugin</a>.</p>
</section>"""
    return page("wafmap Hub: vendor plugins for wafmap",
                "Vendor detection plugins for wafmap: how it identifies the CDN, WAF and bot protection in front of a site.",
                f"{SITE_URL}/vendors", body, 0)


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
    <h1>{e(entry['name'])}</h1>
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


def card(entry: dict) -> str:
    tags = "".join(f'<li>{e(tag)}</li>' for tag in entry["tags"])
    search = " ".join([entry["name"], entry["id"], entry["author"], entry["description"],
                       entry["cwe"], *entry["tags"], *entry["cve"]]).lower()
    return f"""    <li class="card" data-search="{e(search)}">
      <a href="/plugins/{e(entry['author'])}/{e(entry['id'])}">
        <span class="card-name">{e(entry['name'])}</span>
        <span class="card-desc">{e(entry['description'])}</span>
        <span class="card-meta">{card_meta(entry)} · v{e(entry['version'])} · {CHANNEL_LABELS[entry['channel']]}, by {e(entry['author'])}</span>
      </a>
      {f'<ul class="tags" aria-label="Tags">{tags}</ul>' if tags else ''}
    </li>"""


def card_meta(entry: dict) -> str:
    if entry["kind"] == "detection":
        return e(VENDOR_TYPES.get(entry["vendor_type"], "Other infrastructure"))
    return f"{e(entry['payloads'])} payload{'s' if entry['payloads'] != 1 else ''}"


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
    <h1>{e(entry['name'])}</h1>
    <p class="lead">{e(entry['description'])}</p>
  </header>
  <div class="columns">
    <div class="main-col">
      <section aria-labelledby="use-heading">
        <h2 id="use-heading">Use it</h2>
        <p>Read the plugin first. Then download it into a folder of your own and run it against a site you are authorised to test:</p>
        <pre class="command"><code>mkdir -p {folder}
{e(download)}
{e(run)}</code></pre>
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
        (folder / f"{entry['id']}.yaml").write_bytes(plugin["raw"])
        write(folder / f"{entry['id']}.html",
              plugin_page(plugin, entry) if entry["kind"] == "attack" else vendor_page(plugin, entry))
    write(out / "index.html", index_page(entries))
    write(out / "vendors.html", vendors_page(entries))
    write(out / "404.html", not_found_page())
    write(out / "sitemap.xml", sitemap(entries))
    index = {"schema": INDEX_SCHEMA, "hub": SITE_URL, "repository": REPO, "count": len(entries), "plugins": entries}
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
