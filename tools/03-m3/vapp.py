"""Velox format 1. Never extract an untrusted archive or run its contents."""

import argparse
import hashlib
import io
import json
import os
import re
import shutil
import stat
import struct
import subprocess
import sys
import tempfile
import zipfile
import zlib
from pathlib import Path
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from PIL import Image, ImageDraw

ROOT = Path(__file__).resolve().parents[2]
M = 1 << 20
MAN = "manifest.json"
SIG = "signature.ed25519"
BAD = "BAD_CONTAINER"
INVALID = "BAD_MANIFEST"
LIMIT = "LIMIT_EXCEEDED"
MISS = "RESOURCE_MISMATCH"
UNTRUSTED = "UNTRUSTED_SIGNER"
MEDIA = dict(
    html="text/html",
    css="text/css",
    js="text/javascript",
    mjs="text/javascript",
    json="application/json",
    wasm="application/wasm",
    wav="audio/wav",
    png="image/png",
    jpg="image/jpeg",
    jpeg="image/jpeg",
    webp="image/webp",
    woff2="font/woff2",
)
FIELDS = set(
    "formatVersion appId name versionCode versionName minApi targetApi signerId entry icon permissions origins resources".split()
)


class Reject(Exception):
    pass


def require(condition, code=BAD):
    if not condition:
        raise Reject(code)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def canonical(value):
    return (
        json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
        + "\n"
    ).encode()


def read(path, limit):
    with path.open("rb") as f:
        require(stat.S_ISREG(os.fstat(f.fileno()).st_mode))
        data = f.read(limit + 1)
    require(len(data) <= limit, LIMIT)
    return data


def parse(data):
    def pairs(items):
        obj = dict(items)
        require(len(items) == len(obj), INVALID)
        return obj

    def number(token):
        require(token.isascii() and token.isdigit() and len(token) <= 10, INVALID)
        return int(token)

    try:
        # The schema allows only four levels. json rejects invalid UTF-8 and
        # the round trip to UTF-8 rejects unpaired surrogate escapes.
        value = json.loads(
            data.decode("utf8"),
            object_pairs_hook=pairs,
            parse_int=number,
            parse_float=number,
            parse_constant=number,
        )
        canonical(value)
        return value
    except (ValueError, RecursionError):
        raise Reject(INVALID) from None


def path_ok(path):
    return (
        isinstance(path, str)
        and path.startswith("app/")
        and len(path) <= 240
        and len(path.split("/")) <= 16
        and all(
            p not in (".", "..") and re.fullmatch("[a-zA-Z0-9._-]{1,64}", p)
            for p in path.split("/")
        )
    )


def unique(paths):
    files = set()
    dirs = set()
    for path in paths:
        p = path.lower()
        require(p not in files and p not in dirs)
        parts = p.split("/")
        for n in range(1, len(parts)):
            parent = "/".join(parts[:n])
            require(parent not in files)
            dirs.add(parent)
        files.add(p)


def media(path):
    return MEDIA.get(path.rpartition(".")[2])


def valid_hash(value):
    return isinstance(value, str) and re.fullmatch("[0-9a-f]{64}", value)


def manifest(data):
    require(len(data) <= M, LIMIT)
    v = parse(data)
    require(type(v) is dict and v.keys() == FIELDS, INVALID)
    for k in ["formatVersion", "minApi", "targetApi", "versionCode"]:
        require(type(v[k]) is int and 1 <= v[k] <= 2147483647, INVALID)
    require(v["formatVersion"] == 1, INVALID)
    require(v["minApi"] == v["targetApi"] in (1,2), "UNSUPPORTED_API")
    app = v["appId"]
    require(
        isinstance(app, str)
        and 3 <= len(app) <= 128
        and re.fullmatch(r"[a-z][a-z0-9]*(?:\.[a-z][a-z0-9]*)+", app),
        INVALID,
    )
    for key, limit in [("name", 48), ("versionName", 32)]:
        s = v[key]
        require(
            isinstance(s, str)
            and 1 <= len(s) <= limit
            and s.strip() == s
            and not re.search(r"[\x00-\x1f\x7f-\x9f\u202a-\u202e\u2066-\u2069]", s),
            INVALID,
        )
    p = v["permissions"]
    extra = ["audio.playback","network.observe","network.request"] if v["targetApi"] == 2 else []
    targets = v["origins"]
    require(type(targets) is list and len(targets)<=1 and all(
        type(o) is str and len(o)<=52 and re.fullmatch(r"https://[a-z0-9]+(?:[.][a-z0-9]+)+(?:[:][8]443)?",o)
        and (":" not in o[8:] or o=="https://velox.test:8443") for o in targets), INVALID)
    require(
        type(p) is list
        and all(x in extra + ["camera.capture", "files.pick", "battery.read", "sensors.accelerometer"] for x in p)
        and len(set(p)) == len(p)
        and bool(targets) == ("network.request" in p),
        INVALID,
    )
    require(valid_hash(v["signerId"]), INVALID)
    for k, ext in [("entry", ".html"), ("icon", ".png")]:
        require(path_ok(v[k]) and v[k].endswith(ext), INVALID)
    rows = v["resources"]
    require(type(rows) is list and len(rows) >= 2, INVALID)
    require(len(rows) <= 4094, LIMIT)
    last = ""
    total = 0
    for r in rows:
        require(
            type(r) is dict and set(r) == {"path", "size", "sha256", "mediaType"},
            INVALID,
        )
        path = r["path"]
        require(
            path_ok(path)
            and last < path
            and media(path)
            and (media(path)!="audio/wav" or ("audio.playback" in p and type(r["size"]) is int and 46<=r["size"]<=192044))
            and r["mediaType"] == media(path),
            INVALID,
        )
        require(valid_hash(r["sha256"]) and type(r["size"]) is int, INVALID)
        last = path
        total += r["size"]
        require(r["size"] <= 32 * M and total <= 256 * M, LIMIT)
    paths = [r["path"] for r in rows]
    unique(paths)
    require(v["entry"] in paths and v["icon"] in paths, MISS)
    return v


def content(path, data, icon):
    if media(path) in ("text/html", "text/javascript", "text/css", "application/json"):
        try:
            text = data.decode()
        except UnicodeError:
            raise Reject(MISS) from None
        if path.endswith((".html", ".css", ".js", ".mjs")):
            require(
                not re.search(
                    r"""(?i)(?:\b(?:src|href)\s*=\s*["']?\s*|@import\s+["']?|url\(\s*["']?|\b(?:import|from)\s*\(?\s*["'])(?:https?:)?//""",
                    text,
                ),
                MISS,
            )
    if path == icon:
        try:
            with Image.open(io.BytesIO(data), formats=["PNG"]) as img:
                require(
                    img.size == (512, 512)
                    and not img.is_animated
                    and b"acTL" not in png_chunks(data),
                    MISS,
                )
                img.load()
        except (ValueError, OSError, SyntaxError, Image.DecompressionBombError):
            raise Reject(MISS) from None


def png_chunks(data):
    pos = 8
    while pos + 12 <= len(data):
        n = int.from_bytes(data[pos : pos + 4], "big")
        end = pos + 12 + n
        require(
            end <= len(data)
            and zlib.crc32(data[pos + 4 : end - 4])
            == int.from_bytes(data[end - 4 : end], "big"),
            MISS,
        )
        kind = data[pos + 4 : pos + 8]
        yield kind
        pos = end
        if kind == b"IEND":
            require(end == len(data), MISS)
            return
    raise Reject(MISS)


def directory(data):
    require(len(data) <= 128 * M, LIMIT)
    require(len(data) >= 22)
    magic, disk, cd_disk, count, n, size, off, comment = struct.unpack_from(
        "<4s4H2IH", data, len(data) - 22
    )
    require(
        magic == b"PK\x05\x06"
        and disk == cd_disk == comment == 0
        and count == n
        and off + size == len(data) - 22
    )
    require(n <= 4096, LIMIT)
    files = {}
    spans = []
    cursor = off
    total = 0
    for _ in range(n):
        (
            magic,
            made,
            need,
            flags,
            method,
            tm,
            day,
            crc,
            packed,
            length,
            nl,
            extra,
            note,
            vol,
            internal,
            attr,
            local,
        ) = struct.unpack_from("<4s6H3I5H2I", data, cursor)
        require(
            magic == b"PK\x01\x02"
            and need <= 20
            and flags in (0, 2048)
            and method in (0, 8)
        )
        require(
            extra == note == vol == 0
            and 0 < nl <= 240
            and not attr & 0x18
            and stat.S_IFMT(attr >> 16) in (0, stat.S_IFREG)
        )
        cursor += 46
        name = data[cursor : cursor + nl].decode("ascii")
        cursor += nl
        require(name not in files and cursor <= len(data) - 22)
        require(name in (MAN, SIG) or path_ok(name))
        require(local + 30 + nl <= off)
        header = struct.unpack_from("<4s5H3I2H", data, local)
        require(
            header
            == (b"PK\x03\x04", need, flags, method, tm, day, crc, packed, length, nl, 0)
        )
        start = local + 30 + nl
        require(data[local + 30 : start] == name.encode() and start + packed <= off)
        require(method or length == packed)
        if name in (MAN, SIG):
            require(method == 0)
            require(length <= M, LIMIT)
        else:
            total += length
            require(length <= 32 * M and total <= 256 * M, LIMIT)
        spans.append((local, start + packed))
        files[name] = (start, packed, method, length, crc)
    require(cursor == len(data) - 22 and MAN in files and SIG in files)
    unique(files)
    end = 0
    for a, b in sorted(spans):
        require(a == end)
        end = b
    require(end == off)
    return files


def unpack(data, record, remain):
    start, n, method, size, crc = record
    raw = data[start : start + n]
    if method:
        z = zlib.decompressobj(-15)
        raw = z.decompress(raw, remain + 1)
        require(len(raw) <= remain, LIMIT)
        require(z.eof and not z.unused_data and not z.unconsumed_tail)
    require(len(raw) == size and zlib.crc32(raw) == crc)
    return raw


def signature(raw, sig, public):
    try:
        Ed25519PublicKey.from_public_bytes(public).verify(sig, raw)
    except (InvalidSignature, ValueError):
        raise Reject("BAD_SIGNATURE") from None


def check_policy(policy):
    require(
        isinstance(policy, dict) and set(policy) == {"keys", "installed"}, UNTRUSTED
    )
    require(
        type(policy["keys"]) is list and type(policy["installed"]) is dict, UNTRUSTED
    )
    for k in policy["keys"]:
        require(
            type(k) is dict
            and set(k) == {"public", "purpose", "apps", "revoked"}
            and valid_hash(k["public"])
            and type(k["purpose"]) is str
            and type(k["apps"]) is list
            and all(type(x) is str for x in k["apps"])
            and type(k["revoked"]) is bool,
            UNTRUSTED,
        )
    for b in policy["installed"].values():
        require(
            type(b) is dict
            and set(b) == {"signerId", "versionCode"}
            and valid_hash(b["signerId"])
            and type(b["versionCode"]) is int
            and 1 <= b["versionCode"] <= 2147483647,
            UNTRUSTED,
        )


def verify(data, policy):
    check_policy(policy)
    try:
        files = directory(data)
    except (UnicodeError, struct.error):
        raise Reject(BAD) from None
    try:
        raw = unpack(data, files.pop(MAN), M)
        sig = unpack(data, files.pop(SIG), M)
        doc = manifest(raw)
        sid = doc["signerId"]
        keys = [k for k in policy["keys"] if digest(bytes.fromhex(k["public"])) == sid]
        require(len(keys) == 1, UNTRUSTED)
        k = keys[0]
        require(
            k["purpose"] == "vapp"
            and k["revoked"] is False
            and doc["appId"] in k["apps"],
            UNTRUSTED,
        )
        signature(raw, sig, bytes.fromhex(k["public"]))
        prior = policy["installed"].get(doc["appId"])
        if prior is not None:
            require(prior["signerId"] == sid, "SIGNER_MISMATCH")
            require(prior["versionCode"] < doc["versionCode"], "VERSION_CONFLICT")
        require(len(files) == len(doc["resources"]), MISS)
        total = 0
        for item in doc["resources"]:
            path = item["path"]
            require(path in files, MISS)
            payload = unpack(data, files[path], min(32 * M, 256 * M - total))
            total += len(payload)
            require(
                len(payload) == item["size"] and digest(payload) == item["sha256"], MISS
            )
            content(path, payload, doc["icon"])
        return doc
    except zlib.error:
        raise Reject(BAD) from None


def archive(items, compressed=False):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", allowZip64=False) as z:
        for name, data in items:
            info = zipfile.ZipInfo(name, (1980, 1, 1, 0, 0, 0))
            info.create_system = 3
            info.external_attr = 0o100644 << 16
            z.writestr(
                info,
                data,
                compress_type=8 if compressed and name.startswith("app/") else 0,
                compresslevel=6,
            )
    return buf.getvalue()


def trust(public, app):
    return {
        "keys": [dict(public=public.hex(), apps=[app], purpose="vapp", revoked=False)],
        "installed": {},
    }


def init(project, app, framework):
    require(
        re.fullmatch(r"[a-z][a-z0-9]*(?:\.[a-z][a-z0-9]*)+", app)
        and 3 <= len(app) <= 128,
        INVALID,
    )
    project.mkdir()
    sdk = ROOT / "sdk"
    for f in (
        "core.ts",
        "contracts.ts",
        "style.css",
        "package.json",
        "pnpm-lock.yaml",
        "tsconfig.json",
    ):
        shutil.copyfile(sdk / f, project / f)
    if framework == "react":
        shutil.copyfile(sdk / "react.tsx", project / "react.tsx")
    shutil.copytree(sdk / framework, project / framework)
    meta = dict(
        formatVersion=1,
        appId=app,
        name="Velox",
        versionCode=1,
        versionName="1.0",
        minApi=1,
        targetApi=1,
        entry="app/index.html",
        icon="app/icon.png",
        permissions=[],
        origins=[],
    )
    (project / "vapp.json").write_bytes(canonical(meta))
    icon = Image.new("RGB", (512, 512), "#005bb8")
    ImageDraw.Draw(icon).line(
        [(127, 150), (256, 376), (385, 150)], fill="white", width=55, joint="curve"
    )
    icon.save(project / "icon.png")


def build(project):
    (framework,) = [name for name in ("react", "vue") if (project / name).is_dir()]
    require(
        read(project / "pnpm-lock.yaml", M) == read(ROOT / "sdk/pnpm-lock.yaml", M),
        INVALID,
    )
    require(
        read(project / "package.json", M) == read(ROOT / "sdk/package.json", M), INVALID
    )
    base = ROOT / "out/03m0"

    def execute(cmd):
        subprocess.run(
            cmd,
            cwd=project,
            check=True,
            env={**os.environ, "npm_config_offline": "true"},
        )

    execute(
        [
            base / "web/node_modules/.bin/pnpm",
            "install",
            "--offline",
            "--frozen-lockfile",
            "--ignore-scripts",
            "--store-dir",
            base / "store",
        ]
    )
    execute(["node_modules/.bin/tsc", "--noEmit"])
    execute(["node_modules/.bin/vite", "build", framework, "--base=./"])
    shutil.copyfile(project / "icon.png", project / framework / "dist/icon.png")
    return project / framework / "dist"


def resources(folder):
    require(not folder.is_symlink() and folder.is_dir())
    rows = {}
    total = 0
    for f in folder.rglob("*"):
        require(not f.is_symlink())
        path = "app/" + f.relative_to(folder).as_posix()
        require(path_ok(path))
        if f.is_dir():
            continue
        require(f.is_file() and media(path), INVALID)
        data = read(f, 32 * M)
        total += len(data)
        require(total <= 256 * M and len(rows) < 4094, LIMIT)
        rows[path] = data
    unique(rows)
    return dict(sorted(rows.items()))


def index(meta, folder, public):
    require(
        type(meta) is dict
        and set(meta) == FIELDS - {"resources", "signerId"}
        and len(public) == 32,
        INVALID,
    )
    rows = []
    for path, data in resources(folder).items():
        content(path, data, meta["icon"])
        rows.append(
            dict(path=path, size=len(data), mediaType=media(path), sha256=digest(data))
        )
    raw = canonical(dict(meta, resources=rows, signerId=digest(public)))
    manifest(raw)
    return raw


def sign(raw, key):
    doc = manifest(raw)
    require(
        isinstance(key, Ed25519PrivateKey)
        and digest(key.public_key().public_bytes_raw()) == doc["signerId"],
        UNTRUSTED,
    )
    return key.sign(raw)


def pack(raw, sig, public, folder):
    doc = manifest(raw)
    data = archive([(MAN, raw), (SIG, sig), *resources(folder).items()], True)
    verify(data, trust(public, doc["appId"]))
    return data


def save(dest, data):
    # Publish only complete files and never replace an existing destination.
    with tempfile.NamedTemporaryFile(dir=dest.parent) as f:
        f.write(data)
        f.flush()
        os.fsync(f.fileno())
        os.link(f.name, dest)


def main():
    ap = argparse.ArgumentParser(description="Velox VAPP 1 · offline developer tools")
    ap.add_argument(
        "--report", type=Path, help="Write a redacted JSON summary to a new file"
    )
    commands = ap.add_subparsers(required=True, dest="command")
    for name, args, helptext in [
        ("init", "project app_id", "Create a React or Vue project"),
        ("build", "project", "Build a trusted project with the offline pnpm store"),
        ("public", "output", "Export raw public key from Ed25519 PEM on stdin"),
        ("trust", "public app_id output", "Create an explicit local test trust policy"),
        (
            "index",
            "metadata dist public output",
            "Create the exact manifest to review and sign",
        ),
        ("check", "manifest", "Validate an unsigned manifest and report its digest"),
        ("sign", "manifest output", "Sign reviewed bytes with Ed25519 PEM on stdin"),
        (
            "pack",
            "manifest signature public dist output",
            "Assemble and verify a signed .vapp",
        ),
        (
            "verify",
            "package policy",
            "Verify without extraction against an external trust policy",
        ),
    ]:
        c = commands.add_parser(name, help=helptext)
        for arg in args.split():
            c.add_argument(arg, type=str if arg == "app_id" else Path)
        if name == "init":
            c.add_argument("--framework", choices=["react", "vue"], default="react")
    a = ap.parse_args()
    cmd = a.command
    result = {"stage": cmd, "code": "OK"}
    try:
        if cmd == "init":
            init(a.project, a.app_id, a.framework)
        elif cmd == "build":
            build(a.project)
        elif cmd in ("public", "sign"):
            require(not sys.stdin.isatty(), "KEY_INPUT")
            key = serialization.load_pem_private_key(
                sys.stdin.buffer.read(16384), password=None
            )
            require(isinstance(key, Ed25519PrivateKey), "KEY_INPUT")
            save(
                a.output,
                key.public_key().public_bytes_raw()
                if cmd == "public"
                else sign(read(a.manifest, M), key),
            )
        elif cmd == "trust":
            public = read(a.public, 32)
            require(len(public) == 32, UNTRUSTED)
            save(a.output, canonical(trust(public, a.app_id)))
        elif cmd == "index":
            save(
                a.output, index(parse(read(a.metadata, M)), a.dist, read(a.public, 32))
            )
        elif cmd == "check":
            raw = read(a.manifest, M)
            manifest(raw)
            result["manifestSha256"] = digest(raw)
        elif cmd == "pack":
            save(
                a.output,
                pack(
                    read(a.manifest, M),
                    read(a.signature, 64),
                    read(a.public, 32),
                    a.dist,
                ),
            )
        elif cmd == "verify":
            data = read(a.package, 128 * M)
            verify(data, parse(read(a.policy, M)))
            result["sha256"] = digest(data)
    except Reject as e:
        result["code"] = str(e)
    except (OSError, KeyError, TypeError, ValueError, subprocess.CalledProcessError):
        result["code"] = "INPUT_ERROR"
    if a.report:
        try:
            save(a.report, canonical(result))
        except OSError:
            result["code"] = "REPORT_ERROR"
    print(canonical(result).decode(), end="")
    return int(result["code"] != "OK")


if __name__ == "__main__":
    sys.exit(main())
