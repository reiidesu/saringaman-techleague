"""Off-server owner Ed25519 signing CLI utility.

Run this ONLY on the owner's offline / local device. Never copy the generated
private key onto the SaringAman web server.

Usage:
  python -m saringaman.owner_signer keygen --out-dir ./owner_keys
  python -m saringaman.owner_signer sign --key ./owner_keys/owner_ed25519.pem --digest <sha256_hex>
"""

from __future__ import annotations

import argparse
import base64
import os
import stat
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey


def generate_owner_keypair(out_dir: str, passphrase: bytes | None = None) -> tuple[Path, Path, str]:
    target = Path(out_dir)
    target.mkdir(parents=True, exist_ok=True)
    priv = Ed25519PrivateKey.generate()
    pub = priv.public_key()

    encryption = (
        serialization.BestAvailableEncryption(passphrase)
        if passphrase
        else serialization.NoEncryption()
    )
    priv_pem = priv.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=encryption,
    )
    pub_raw = pub.public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    pub_b64 = base64.b64encode(pub_raw).decode("ascii")

    priv_path = target / "owner_ed25519.pem"
    pub_path = target / "owner_ed25519.pub.b64"
    priv_path.write_bytes(priv_pem)
    os.chmod(priv_path, stat.S_IRUSR | stat.S_IWUSR)
    pub_path.write_text(pub_b64 + "\n", encoding="utf-8")
    return priv_path, pub_path, pub_b64


def sign_digest_offline(private_key_pem: bytes, sha256_digest_hex: str, passphrase: bytes | None = None) -> str:
    priv = serialization.load_pem_private_key(private_key_pem, password=passphrase)
    if not isinstance(priv, Ed25519PrivateKey):
        raise ValueError("Provided key is not an Ed25519 private key")
    digest_bytes = bytes.fromhex(sha256_digest_hex.strip())
    if len(digest_bytes) != 32:
        raise ValueError("SHA-256 digest must be exactly 32 bytes (64 hex chars)")
    sig = priv.sign(digest_bytes)
    return base64.b64encode(sig).decode("ascii")


def main() -> None:
    parser = argparse.ArgumentParser(description="SaringAman off-server Ed25519 owner signer")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_gen = sub.add_parser("keygen", help="Generate an off-server Ed25519 keypair")
    p_gen.add_argument("--out-dir", default="./owner_keys")
    p_gen.add_argument("--passphrase", default=None)

    p_sign = sub.add_parser("sign", help="Sign a SHA-256 hex digest locally")
    p_sign.add_argument("--key", required=True, help="Path to owner_ed25519.pem")
    p_sign.add_argument("--digest", required=True, help="64-character SHA-256 hex digest")
    p_sign.add_argument("--passphrase", default=None)

    args = parser.parse_args()
    if args.cmd == "keygen":
        pw = args.passphrase.encode("utf-8") if args.passphrase else None
        priv_path, pub_path, pub_b64 = generate_owner_keypair(args.out_dir, pw)
        print(f"Private key (KEEP OFF-SERVER!): {priv_path}")
        print(f"Public key file: {pub_path}")
        print(f"Public key (base64 for SARINGAMAN_TRUSTED_OWNER_PUBKEYS): {pub_b64}")
    elif args.cmd == "sign":
        pw = args.passphrase.encode("utf-8") if args.passphrase else None
        pem = Path(args.key).read_bytes()
        sig_b64 = sign_digest_offline(pem, args.digest, pw)
        print(sig_b64)


if __name__ == "__main__":
    main()
