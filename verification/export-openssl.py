"""Export only the public demo fixture to files understood by OpenSSL."""
import argparse
import base64
import json
from pathlib import Path
import textwrap

HERE = Path(__file__).resolve().parent
# DER SubjectPublicKeyInfo prefix for an uncompressed P-256 public point
# (ecPublicKey, prime256v1, and a BIT STRING containing 04 || X || Y).
P256_SPKI_PREFIX = bytes.fromhex("3059301306072a8648ce3d020106082a8648ce3d03010703420004")


def coordinate(value):
    padded = value + "=" * (-len(value) % 4)
    raw = base64.b64decode(padded, altchars=b"-_", validate=True)
    if len(raw) != 32:
        raise ValueError("P-256 coordinates must be 32 bytes")
    return raw


def der_integer(raw):
    unsigned = raw.lstrip(b"\x00") or b"\x00"
    if unsigned[0] & 128:
        unsigned = b"\x00" + unsigned
    return bytes((0x02, len(unsigned))) + unsigned


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("destination", type=Path, metavar="NEW_DIRECTORY")
    out = parser.parse_args().destination
    fixture = json.loads((HERE / "sample.json").read_text(encoding="utf-8"))
    key = fixture["publicKey"]
    if key["kty"] != "EC" or key["crv"] != "P-256":
        raise ValueError("expected the P-256 demo public key")
    point = coordinate(key["x"]) + coordinate(key["y"])
    base64_key = base64.b64encode(P256_SPKI_PREFIX + point).decode("ascii")
    pem = "-----BEGIN PUBLIC KEY-----\n" + "\n".join(textwrap.wrap(base64_key, 64)) + "\n-----END PUBLIC KEY-----\n"
    raw_sig = base64.b64decode(fixture["signature"], validate=True)
    if len(raw_sig) != 64:
        raise ValueError("expected a fixed-width 64-byte P-256 signature")
    pair = der_integer(raw_sig[:32]) + der_integer(raw_sig[32:])
    signature = bytes((0x30, len(pair))) + pair
    payload = fixture["payload"]
    original = payload.encode("utf-8")
    if payload.count("display=Remained dark") != 1:
        raise ValueError("expected exactly one display finding in the sample")
    edited = payload.replace("display=Remained dark", "display=Passed display test").encode("utf-8")
    out.mkdir(exist_ok=False)
    (out / "demo-public.pem").write_bytes(pem.encode("ascii"))
    (out / "sample-signature.der").write_bytes(signature)
    (out / "original.txt").write_bytes(original)
    (out / "altered.txt").write_bytes(edited)
    (out / "extra-newline.txt").write_bytes(original + b"\n")


if __name__ == "__main__":
    main()
