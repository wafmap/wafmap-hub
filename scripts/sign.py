"""
Sign the catalogue's plugin index, so `wafmap plugins update` will install from it.

Run by the maintainer on their own computer, never in CI: the private key must never be on
GitHub or Cloudflare. Publishing the catalogue is two commands, from a clean checkout of main:

    python scripts/sign.py --key ~/secure/wafmap-hub-signing.pem      # check, build and sign site/
    npx wrangler deploy                                               # publish exactly that site/

    python scripts/sign.py --new-key ~/secure/wafmap-hub-signing.pem  # once: make a key pair

With --key, sign.py refuses a checkout with uncommitted changes, runs scripts/check.py, rebuilds
site/ from the commit, checks every plugin file against the index, and adds `sequence`,
`generated` (UTC) and `hub_commit` to site/index.json. The sequence is the current time in
seconds, or one more than the live index's if that is higher (so a computer clock that was
once ahead can't lock clients out). It then writes site/index.json.sig, the Ed25519 signature of
the file's exact bytes, and reads the result back with wafmap's own index reader. wafmap refuses
an index older than the last one it installed, or older than 90 days, so sign again at least
every 90 days even when nothing changed. Building site/ any other way leaves it unsigned, and
`wafmap plugins update` then refuses it: deploy only right after signing.

Review what was merged before signing: the signature is what makes a plugin reach users.
"""

import argparse
import base64
import datetime as dt
import getpass
import hashlib
import json
import os
import subprocess
import sys
import urllib.error
import urllib.request
from pathlib import Path
from typing import List, Optional

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

ROOT = Path(__file__).resolve().parent.parent
LIVE_INDEX = "https://hub.wafmap.com/index.json"


def key_id(public_raw: bytes) -> str:
    return hashlib.sha256(public_raw).hexdigest()[:16]


def public_raw(private: Ed25519PrivateKey) -> bytes:
    return private.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)


def new_key(path: Path, passphrase: bytes) -> str:
    """Write an encrypted private key to path; return the public key to add to wafmap (base64)."""
    if path.exists():
        raise SystemExit(f"{path} already exists; refusing to overwrite a key")
    private = Ed25519PrivateKey.generate()
    pem = private.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                serialization.BestAvailableEncryption(passphrase))
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(pem)
    return base64.b64encode(public_raw(private)).decode()


def load_key(path: Path, passphrase: Optional[bytes]) -> Ed25519PrivateKey:
    key = serialization.load_pem_private_key(path.read_bytes(), password=passphrase)
    if not isinstance(key, Ed25519PrivateKey):
        raise SystemExit(f"{path} is not an Ed25519 private key")
    return key


def sign(site: Path, private: Ed25519PrivateKey, now: Optional[dt.datetime] = None,
         previous_sequence: int = 0, commit: Optional[str] = None) -> dict:
    """Add sequence, generated (and hub_commit) to site/index.json and write site/index.json.sig.
    Refuses an index whose files don't match it, or that wafmap itself wouldn't read."""
    now = (now or dt.datetime.now(dt.timezone.utc)).replace(microsecond=0)
    path = site / "index.json"
    index = json.loads(path.read_text(encoding="utf-8"))
    if index.get("schema") != 1 or not isinstance(index.get("plugins"), list):
        raise SystemExit(f"{path} is not a plugin index built by scripts/build.py")
    techniques = index.get("techniques", [])
    if not isinstance(techniques, list):
        raise SystemExit(f"{path}: techniques isn't a list; rebuild with scripts/build.py")
    # Technique plugins (wafmap 1.4.0) are listed apart and served from techniques/: checked the same way.
    for folder, entry in [("plugins", e) for e in index["plugins"]] + [("techniques", e) for e in techniques]:
        if entry.get("channel") not in ("official", "community") or not entry.get("sha256"):
            raise SystemExit(f"{path}: {entry.get('path')} has no channel or sha256; rebuild with scripts/build.py")
        if folder == "techniques" and entry.get("kind") != "technique":
            raise SystemExit(f"{path}: {entry.get('path')} is in the techniques list but isn't a technique plugin")
        file = site / folder / str(entry.get("author")) / f"{entry.get('id')}.yaml"
        if not file.is_file() or file.is_symlink() or hashlib.sha256(file.read_bytes()).hexdigest() != entry["sha256"]:
            raise SystemExit(f"{file} doesn't match the index; rebuild site/ instead of editing it")
    index["sequence"] = max(int(now.timestamp()), previous_sequence + 1)
    index["generated"] = now.strftime("%Y-%m-%dT%H:%M:%SZ")
    if commit:
        index["hub_commit"] = commit
    body = (json.dumps(index, indent=2, ensure_ascii=False) + "\n").encode("utf-8")
    try:
        from wafmap import updates
    except ImportError:
        raise SystemExit("install wafmap 1.2.0 or later (pip install -r requirements.txt) to check the index") from None
    try:
        updates.parse_index(body, now)
    except updates.UpdateError as exc:
        raise SystemExit(f"wafmap would refuse this index ({exc}); nothing was signed") from None
    path.write_bytes(body)
    signature = {"key_id": key_id(public_raw(private)), "signature": base64.b64encode(private.sign(body)).decode()}
    (site / "index.json.sig").write_text(json.dumps(signature) + "\n", encoding="utf-8")
    return index


def git(*args: str) -> str:
    return subprocess.run(["git", *args], cwd=ROOT, capture_output=True, text=True, check=True).stdout.strip()


def live_sequence() -> int:
    """The sequence of the index hub.wafmap.com serves now (0 if it has none yet)."""
    request = urllib.request.Request(LIVE_INDEX, headers={"User-Agent": "wafmap-hub-sign"})
    try:
        with urllib.request.urlopen(request, timeout=15) as response:  # noqa: S310 - a fixed https URL
            data = json.loads(response.read(2 * 1024 * 1024).decode("utf-8"))
    except urllib.error.HTTPError as exc:
        if exc.code == 404:
            return 0
        raise SystemExit(f"couldn't read {LIVE_INDEX} ({exc}); use --offline to sign without it") from None
    except (OSError, ValueError) as exc:
        raise SystemExit(f"couldn't read {LIVE_INDEX} ({exc}); use --offline to sign without it") from None
    sequence = data.get("sequence") if isinstance(data, dict) else None
    return sequence if isinstance(sequence, int) and not isinstance(sequence, bool) else 0


def prepare_site(site: Path) -> str:
    """Check the plugins and rebuild site/ from the committed tree; return the commit."""
    if git("status", "--porcelain", "--untracked-files=normal"):
        raise SystemExit("the checkout has uncommitted changes; commit or stash them, so the signed index "
                         "matches a commit")
    commit = git("rev-parse", "HEAD")
    check = subprocess.run([sys.executable, "-I", str(ROOT / "scripts" / "check.py"), "--root", str(ROOT)], cwd=ROOT)
    if check.returncode != 0:
        raise SystemExit("scripts/check.py found problems; nothing was signed")
    sys.path.insert(0, str(ROOT / "scripts"))
    import build  # noqa: E402 - scripts/build.py, next to this file

    build.build(ROOT, site)
    return commit


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.strip().splitlines()[0])
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--key", type=Path, help="the encrypted private key (PEM) to sign with")
    group.add_argument("--new-key", type=Path, help="create a new key pair and save the private key here")
    parser.add_argument("--site", type=Path, default=None,
                        help="sign an already built folder as it is (tests only); default: check, build and sign site/")
    parser.add_argument("--offline", action="store_true",
                        help="don't read the live index's sequence from hub.wafmap.com")
    args = parser.parse_args(argv)
    if os.environ.get("CI") or os.environ.get("GITHUB_ACTIONS"):
        raise SystemExit("sign.py runs only on the maintainer's computer, never in CI")
    passphrase = os.environ.get("WAFMAP_SIGNING_PASSPHRASE")
    if args.new_key:
        if args.new_key.exists():
            raise SystemExit(f"{args.new_key} already exists; refusing to overwrite a key")
        secret = (passphrase or getpass.getpass("Passphrase for the new key: ")).encode()
        if not passphrase and secret != getpass.getpass("Again: ").encode():
            raise SystemExit("the passphrases don't match")
        if len(secret) < 12:
            raise SystemExit("use a passphrase of at least 12 characters")
        public = new_key(args.new_key, secret)
        print(f"Private key saved to {args.new_key} (keep it offline, with a backup).")
        print(f"Public key for wafmap's UPDATE_KEYS: {public}")
        print(f"Key id: {key_id(base64.b64decode(public))}")
        return 0
    secret = (passphrase or getpass.getpass(f"Passphrase for {args.key}: ")).encode()
    private = load_key(args.key, secret)  # before building, so a wrong passphrase fails fast
    site, commit = args.site, None
    if site is None:
        site = ROOT / "site"
        commit = prepare_site(site)
    previous = 0 if args.offline else live_sequence()
    index = sign(site, private, previous_sequence=previous, commit=commit)
    print(f"Signed {site / 'index.json'}: {len(index['plugins'])} plugins, {len(index.get('techniques', []))} "
          f"techniques, sequence {index['sequence']}, "
          f"generated {index['generated']}" + (f", commit {commit[:12]}" if commit else "") + ".")
    if commit:
        print("Now publish exactly this folder: npx wrangler deploy")
    return 0


if __name__ == "__main__":
    sys.exit(main())
