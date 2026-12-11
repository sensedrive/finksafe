#!/usr/bin/env python3
"""Software iPhone for the app API (/api/*) where Node is not available (scripts/linux-smoke.sh runs in the Swift image).

Two P-256 keys like the Secure Enclave of the real phone (device key, approval key), standard library only. Public keys
go out as raw x||y base64, signatures as DER base64url over "finksafe-device-v1\\n" + the exact body (DeviceAuth).
The private keys live in the state file (0600, test only); nothing secret is printed.

  soft-iphone.py pair STATE BASE PAIR_URL [NAME]    pair with the token of finksafe://pair?…&t=…
  soft-iphone.py call STATE BASE ACTION [PARAMS] [--key device|approval]
      prints the JSON reply plus "http": <status>
BASE is the approval page as reachable from here, e.g. http://127.0.0.1:47125.
"""
import base64
import hashlib
import json
import os
import secrets
import sys
import urllib.error
import urllib.parse
import urllib.request

# NIST P-256
P = 0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF
A = P - 3
N = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
G = (0x6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296,
     0x4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5)


def add(p, q):
    if p is None:
        return q
    if q is None:
        return p
    if p[0] == q[0] and (p[1] + q[1]) % P == 0:
        return None
    if p == q:
        slope = (3 * p[0] * p[0] + A) * pow(2 * p[1], -1, P) % P
    else:
        slope = (q[1] - p[1]) * pow(q[0] - p[0], -1, P) % P
    x = (slope * slope - p[0] - q[0]) % P
    return x, (slope * (p[0] - x) - p[1]) % P


def multiply(k, point=G):
    result = None
    while k:
        if k & 1:
            result = add(result, point)
        point = add(point, point)
        k >>= 1
    return result


def b64url(data):
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def raw_public(private):
    x, y = multiply(private)
    return base64.b64encode(x.to_bytes(32, "big") + y.to_bytes(32, "big")).decode()


def der_int(value):
    data = value.to_bytes((value.bit_length() + 7) // 8 or 1, "big")
    if data[0] & 0x80:
        data = b"\x00" + data
    return b"\x02" + bytes([len(data)]) + data


def sign(private, message):
    z = int.from_bytes(hashlib.sha256(message).digest(), "big")
    while True:
        k = secrets.randbelow(N - 1) + 1
        r = multiply(k)[0] % N
        s = pow(k, -1, N) * (z + r * private) % N
        if r and s:
            body = der_int(r) + der_int(s)
            return b64url(b"\x30" + bytes([len(body)]) + body)


def post(base, path, body, headers=None):
    request = urllib.request.Request(base + path, data=body, method="POST",
                                     headers={"Content-Type": "application/json", **(headers or {})})
    try:
        with urllib.request.urlopen(request, timeout=15) as response:
            status, data = response.status, response.read()
    except urllib.error.HTTPError as error:
        status, data = error.code, error.read()
    try:
        reply = json.loads(data)
    except ValueError:
        reply = {}
    reply["http"] = status
    return reply


def load(path):
    with open(path) as handle:
        return json.load(handle)


def save(path, state):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as handle:
        json.dump(state, handle)


def pair(path, base, pair_url, name="Smoke-iPhone"):
    token = urllib.parse.parse_qs(urllib.parse.urlparse(pair_url).query)["t"][0]
    keys = {"device": secrets.randbelow(N - 1) + 1, "approval": secrets.randbelow(N - 1) + 1}
    public = {kind: raw_public(value) for kind, value in keys.items()}
    message = ("finksafe-pair-v1\n" + token + "\n" + public["device"] + "\n" + public["approval"]).encode()
    reply = post(base, "/api/pair", json.dumps({
        "token": token, "name": name, "device_key": public["device"], "approval_key": public["approval"],
        "device_signature": sign(keys["device"], message), "approval_signature": sign(keys["approval"], message),
    }).encode())
    if reply.get("status") == "paired":
        save(path, {"id": reply["device"], "keys": {kind: hex(value) for kind, value in keys.items()}})
    return reply


def call(path, base, action, params=None, key="device"):
    state = load(path)
    challenge = post(base, "/api/challenge", json.dumps({"device": state["id"]}).encode())
    if "challenge" not in challenge:
        return challenge
    body = json.dumps({"device": state["id"], "challenge": challenge["challenge"], "action": action,
                       "params": params or {}}).encode()
    private = int(state["keys"][key], 16)
    return post(base, "/api/call", body, {"X-Finksafe-Signature": sign(private, b"finksafe-device-v1\n" + body)})


def main(argv):
    key = "device"
    if "--key" in argv:
        index = argv.index("--key")
        key = argv[index + 1]
        del argv[index:index + 2]
    if len(argv) >= 4 and argv[0] == "pair":
        reply = pair(*argv[1:5])
    elif len(argv) >= 4 and argv[0] == "call":
        reply = call(argv[1], argv[2], argv[3], json.loads(argv[4]) if len(argv) > 4 else None, key)
    else:
        sys.stderr.write(__doc__)
        return 64
    print(json.dumps(reply))
    return 0 if reply.get("http") == 200 else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
