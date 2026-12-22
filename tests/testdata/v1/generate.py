#!/usr/bin/env python3
"""Generate the format version 1 test vectors.

This is an independent implementation of the protocol: it shares no code with
the Go program, so matching results confirm both. All values that must be random
in real use are derived from fixed labels here. Never use this for real secrets.

Requires the "cryptography" package. Run: python3 generate.py
"""

import base64
import hashlib
import json
import pathlib
import struct
import uuid

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

HERE = pathlib.Path(__file__).parent


def fixed(label, size):
    return hashlib.shake_256(label.encode()).digest(size)


def gf_mul(a, b):
    result = 0
    while b:
        if b & 1:
            result ^= a
        a <<= 1
        if a & 0x100:
            a ^= 0x11B
        b >>= 1
    return result


def split(key, xs, threshold, label):
    coefficients = [fixed(f"{label}/coefficient/{d}", len(key)) for d in range(1, threshold)]
    parts = []
    for x in xs:
        ys = bytearray()
        for i, secret_byte in enumerate(key):
            y, power = secret_byte, 1
            for c in coefficients:
                power = gf_mul(power, x)
                y ^= gf_mul(c[i], power)
            ys.append(y)
        parts.append(bytes(ys) + bytes([x]))
    return parts


def u32(n):
    return struct.pack(">I", n)


def u64(n):
    return struct.pack(">Q", n)


def string(value):
    data = value.encode() if isinstance(value, str) else value
    return u32(len(data)) + data


def b64(data):
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def make(name, *, kind, secret, xs, threshold, generation, created_at, unix, filename=None):
    total = len(xs)
    key = fixed(f"{name}/key", 32)
    nonce = fixed(f"{name}/nonce", 12)
    bundle_id = uuid.UUID(bytes=fixed(f"{name}/bundle-id", 16), version=4)
    identity = u32(1) + string("vs-pq-1") + bundle_id.bytes + u32(generation) + u64(unix)

    parts = split(key, xs, threshold, name)
    digests = [
        hashlib.sha384(
            string("vaultshare/v1/share-digest") + identity + u32(index) + u32(total)
            + u32(threshold) + string("Shamir-GF256") + string(part)
        ).digest()
        for index, part in enumerate(parts, 1)
    ]
    aad = (
        string("vaultshare/v1/payload-aad") + identity + u32(total) + u32(threshold)
        + string("AES-256-GCM") + string("Shamir-GF256") + string("SHA-384")
        + b"".join(digests)
    )
    if filename is None:
        frame = bytes([kind]) + u64(len(secret)) + secret
    else:  # A file with a name is stored as kind 3.
        content = struct.pack(">H", len(filename.encode())) + filename.encode() + secret
        frame = bytes([3]) + u64(len(content)) + content
    frame += bytes(-len(frame) % 1024)
    ciphertext = AESGCM(key).encrypt(nonce, frame, aad)

    common = {
        "version": 1,
        "crypto_profile": "vs-pq-1",
        "bundle_id": str(bundle_id),
        "generation": generation,
        "created_at": created_at,
    }
    scheme = {"total_shares": total, "threshold": threshold}
    payload = {
        "format": "vaultshare-payload", **common, **scheme,
        "payload_cipher": "AES-256-GCM",
        "secret_sharing": "Shamir-GF256",
        "hash": "SHA-384",
        "share_digests": [b64(d) for d in digests],
        "nonce": b64(nonce),
        "ciphertext": b64(ciphertext),
    }
    shares = [
        {
            "format": "vaultshare-share", **common, "share_index": index, **scheme,
            "secret_sharing": "Shamir-GF256", "share_data": b64(part),
        }
        for index, part in enumerate(parts, 1)
    ]
    expected = {
        "kind": kind,
        "secret_hex": secret.hex(),
        "key_hex": key.hex(),
        "aad_hex": aad.hex(),
        "frame_sha384": hashlib.sha384(frame).hexdigest(),
    }

    if filename is not None:
        expected["name"] = filename

    out = HERE / name
    out.mkdir(exist_ok=True)
    files = {"payload.vsb": payload, "expected.json": expected}
    files |= {f"share-{i}.vss": s for i, s in enumerate(shares, 1)}
    for path, content in files.items():
        (out / path).write_text(json.dumps(content, indent=2) + "\n", newline="\n")


make(
    "text-2-of-3", kind=1, secret="correct horse \u2713 battery".encode(), xs=[7, 1, 255],
    threshold=2, generation=1, created_at="2026-12-22T12:00:00Z", unix=1797940800,
)
make(
    "file-3-of-5", kind=2, secret=fixed("file-3-of-5/secret", 1016), xs=[200, 3, 128, 64, 90],
    threshold=3, generation=4294967295, created_at="9999-12-31T23:59:59Z", unix=253402300799,
)
make(
    "named-file-2-of-2", kind=2, filename="keys \u2713.kdbx", secret=fixed("named-file-2-of-2/secret", 1000),
    xs=[17, 42], threshold=2, generation=2, created_at="2026-12-23T12:00:00Z", unix=1798027200,
)
