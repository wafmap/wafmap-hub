"""
Sign the catalogue's plugin index, so `wafmap plugins update` will install from it.

Run by the maintainer on their own computer, never in CI: the private key must never be on
GitHub or Cloudflare. After `scripts/build.py`:

    python scripts/sign.py --key ~/secure/wafmap-hub-signing.pem          # signs site/index.json
    python scripts/sign.py --new-key ~/secure/wafmap-hub-signing.pem      # once: make a key pair

Signing adds `sequence` (the current time in seconds, so it only goes up) and `generated` (the
time, UTC) to site/index.json, then writes site/index.json.sig: the Ed25519 signature of the
file's exact bytes, with the key's id. wafmap refuses an index older than the last one it
installed, or older than 90 days, so sign again at least every 90 days even when nothing changed.

Review what was merged before signing: the signature is what makes a plugin reach users.
"""

import argparse
import base64
import datetime as dt
import getpass
import hashlib
import json
import os
import sys
from pathlib import Path
from typing import List, Optional

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

ROOT = Path(__file__).resolve().parent.parent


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


def sign(site: Path, private: Ed25519PrivateKey, now: Optional[dt.datetime] = None) -> dict:
    """Add sequence and generated to site/index.json and write site/index.json.sig."""
    now = (now or dt.datetime.now(dt.timezone.utc)).replace(microsecond=0)
    path = site / "index.json"
    index = json.loads(path.read_text(encoding="utf-8"))
    if index.get("schema") != 1 or not isinstance(index.get("plugins"), list):
        raise SystemExit(f"{path} is not a plugin index built by scripts/build.py")
    for entry in index["plugins"]:
        if entry.get("channel") not in ("official", "community") or not entry.get("sha256"):
            raise SystemExit(f"{path}: {entry.get('path')} has no channel or sha256; rebuild with scripts/build.py")
    index["sequence"] = int(now.timestamp())
    index["generated"] = now.strftime("%Y-%m-%dT%H:%M:%SZ")
    body = (json.dumps(index, indent=2, ensure_ascii=False) + "\n").encode("utf-8")
    path.write_bytes(body)
    signature = {"key_id": key_id(public_raw(private)), "signature": base64.b64encode(private.sign(body)).decode()}
    (site / "index.json.sig").write_text(json.dumps(signature) + "\n", encoding="utf-8")
    return index


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.strip().splitlines()[0])
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--key", type=Path, help="the encrypted private key (PEM) to sign with")
    group.add_argument("--new-key", type=Path, help="create a new key pair and save the private key here")
    parser.add_argument("--site", type=Path, default=ROOT / "site", help="the built site (default: site/)")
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
    index = sign(args.site, load_key(args.key, secret))
    print(f"Signed {args.site / 'index.json'}: {len(index['plugins'])} plugins, sequence {index['sequence']}, "
          f"generated {index['generated']}.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
