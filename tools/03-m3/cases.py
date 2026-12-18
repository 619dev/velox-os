"""Generate independent inputs. Ephemeral private keys only travel over stdin."""

from pathlib import Path
from copy import deepcopy
import io
import struct
import subprocess
import sys
import zipfile
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from PIL import Image
import vapp as v

home = Path(__file__).resolve().parent
fixed = home / "vectors"
app = "org.example.notes"
M = v.M


def cli(*args, key=None):
    stdin = (
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
        if key
        else b""
    )
    subprocess.run([home / "vapp", *args], input=stdin, check=True)


def icon(size=512):
    b = io.BytesIO()
    Image.new("RGB", (size, size), "#005bb8").save(b, "PNG")
    return b.getvalue()


assets = {
    "app/icon.png": icon(),
    "app/index.html": b'<!doctype html><meta charset="utf-8"><title>Velox</title><script src="./main.js"></script>',
    "app/main.js": b'document.title="Notes";\n',
}


def document(public, files):
    rows = [
        dict(path=p, sha256=v.digest(data), size=len(data), mediaType=v.media(p))
        for p, data in sorted(files.items())
    ]
    return dict(
        formatVersion=1,
        appId=app,
        name="本地笔记",
        versionName="1.0",
        versionCode=1,
        permissions=["camera.capture"],
        origins=[],
        minApi=1,
        targetApi=1,
        entry="app/index.html",
        icon="app/icon.png",
        signerId=v.digest(public),
        resources=rows,
    )


def make_fixed():
    fixed.mkdir()
    k = Ed25519PrivateKey.generate()
    pub = k.public_key().public_bytes_raw()
    raw = v.canonical(document(pub, assets))
    sig = v.sign(raw, k)
    items = [(v.MAN, raw), (v.SIG, sig), *assets.items()]
    for name, data in [
        (v.MAN, raw),
        (v.SIG, sig),
        ("public.bin", pub),
        ("policy.json", v.canonical(v.trust(pub, app))),
        ("notes.vapp", v.archive(items)),
        ("newline.vapp", v.archive([(v.MAN, raw[:-1]), *items[1:]])),
        ("script.vapp", v.archive([*items[:-1], ("app/main.js", b"void 0;")])),
    ]:
        v.save(fixed / name, data)
    v.save(
        fixed / "SHA256SUMS",
        "".join(
            f"{v.digest(p.read_bytes())}  {p.name}\n" for p in sorted(fixed.iterdir())
        ).encode(),
    )


def project(base, k):
    cli("public", base / "pub", key=k)
    cli("trust", base / "pub", app, base / "policy")
    for framework in ("react", "vue"):
        project = base / framework
        cli("init", project, app, "--framework", framework)
        dist = project / framework / "dist"
        for n in ("1", "2"):
            cli("build", project)
            manifest = project / ("manifest" + n)
            sig = project / ("sig" + n)
            package = project / (n + ".vapp")
            cli("index", project / "vapp.json", dist, base / "pub", manifest)
            cli("check", manifest)
            cli("sign", manifest, sig, key=k)
            cli("pack", manifest, sig, base / "pub", dist, package)
            cli("verify", package, base / "policy")
        one = (project / "1.vapp").read_bytes()
        assert one == (project / "2.vapp").read_bytes()
        print("REPRO", framework, v.digest(one), flush=True)


def change_size(package, path, size):
    z = zipfile.ZipFile(io.BytesIO(package))
    pos = z.getinfo(path).header_offset
    ptr = z.start_dir
    while struct.unpack_from("<I", package, ptr + 42)[0] != pos:
        ptr += 46 + struct.unpack_from("<H", package, ptr + 28)[0]
    data = bytearray(package)
    for off in [pos + 22, ptr + 24]:
        struct.pack_into("<I", data, off, size)
    return bytes(data)


def generate(folder):
    folder.mkdir()
    key = Ed25519PrivateKey.generate()
    pub = key.public_key().public_bytes_raw()
    rules = v.trust(pub, app)
    project(folder, key)
    cases = folder / "cases"
    cases.mkdir()
    lines = []

    def add(name, data, expected="OK", policy=rules):
        try:
            v.verify(data, policy)
            code = "OK"
        except v.Reject as e:
            code = str(e)
        if code != expected:
            raise RuntimeError((name, code, expected))
        v.save(cases / (name + ".vapp"), data)
        v.save(cases / (name + ".json"), v.canonical(policy))
        lines.append(f"{name} {expected} {v.digest(data)}")
        print("HOST", name, expected, len(data), flush=True)

    fixed_policy = v.parse((fixed / "policy.json").read_bytes())
    for name, code in [
        ("notes", "OK"),
        ("newline", "BAD_SIGNATURE"),
        ("script", v.MISS),
    ]:
        add(name, (fixed / (name + ".vapp")).read_bytes(), code, fixed_policy)
    for framework in ("react", "vue"):
        add(framework, (folder / framework / "1.vapp").read_bytes())

    def build(files=assets, raw=None, compressed=False, **kwargs):
        if raw is None:
            raw = v.canonical(dict(document(pub, files), **kwargs))
        return v.archive(
            [(v.MAN, raw), (v.SIG, key.sign(raw)), *files.items()], compressed
        )

    base = build()

    def mutate(name, idx, value):
        data = bytearray(base)
        data[idx : idx + len(value)] = value
        add(name, bytes(data), v.BAD)

    cd = zipfile.ZipFile(io.BytesIO(base)).start_dir
    mutate("flags", 6, b"\x01")
    mutate("method", 8, b"\x08")
    mutate("localname", 30, b"x")
    mutate("crc", 14, b"\x00\x00\x00\x00")
    mutate("link", cd + 38, struct.pack("<I", 0o120777 << 16))
    mutate("overlap", cd + 46 + len(v.MAN) + 42, b"\0" * 4)
    mutate("extra", cd + 30, b"\x01")
    mutate("zip64", cd + 6, b"\x2d")
    for tag, flag in [("encrypted", 1), ("descriptor", 8)]:
        data = bytearray(base)
        struct.pack_into("<H", data, 6, flag)
        struct.pack_into("<H", data, cd + 8, flag)
        add(tag, bytes(data), v.BAD)
    add("comment", base[:-2] + b"\x01\x00!", v.BAD)
    extra = build(dict(assets, **{"app/copy.js": b""}))
    add("duplicate_path", extra.replace(b"app/copy.js", b"app/main.js"), v.BAD)
    add("trailer", base + b"!", v.BAD)
    add("prefix", b"!" + base, v.BAD)
    for tag, path in [
        ("traversal", "app/../bad.js"),
        ("collision", "app/MAIN.js"),
        ("absolute", "/bad"),
        ("native", "app/x.so"),
        ("directory", "app/main.js/x"),
        ("backslash", "app/a\\b.js"),
        ("percent", "app/%2f.js"),
    ]:
        add(
            tag,
            build(dict(assets, **{path: b""})),
            v.INVALID if tag == "native" else v.BAD,
        )
    raw = v.canonical(document(pub, assets))
    for tag, value in [
        ("duplicate", b'{"appId":"x.y",' + raw[1:]),
        ("nested", raw.replace(b'"size":', b'"\\u0073ize":1,"size":', 1)),
        ("bom", b"\xef\xbb\xbf" + raw),
        ("encoding", raw.replace(b"Notes", b"X")[:-2] + b"\xff}"),
        ("number", raw.replace(b'"minApi":1', b'"minApi":1e0')),
    ]:
        add(tag, build(raw=value), v.INVALID)
    for tag, fields in [
        ("origin", dict(origins=["https://example.invalid"])),
        ("null", dict(name=None)),
        ("permission", dict(permissions=["root"])),
        ("unknown", dict(install="run")),
        ("bidi", dict(name="a\u202eb")),
        ("order", dict(resources=document(pub, assets)["resources"][::-1])),
        (
            "type",
            dict(
                resources=[
                    dict(r, mediaType="image/jpeg")
                    for r in document(pub, assets)["resources"]
                ]
            ),
        ),
    ]:
        add(tag, build(**fields), v.INVALID)
    badrows = document(pub, assets)["resources"]
    badrows[0] = list(badrows[0].values())
    add("positional_resource", build(resources=badrows), v.INVALID)
    add(
        "negative_zero",
        build(raw=raw.replace(b'"minApi":1', b'"minApi":-0')),
        v.INVALID,
    )
    add("missing_entry", build(entry="app/lost.html"), v.MISS)
    sized = document(pub, assets)["resources"]
    sized[-1]["size"] += 1
    add("wrong_size", build(resources=sized), v.MISS)
    add("invalid_text", build(dict(assets, **{"app/main.js": b"\xff"})), v.MISS)
    add("wrong_icon", build(dict(assets, **{"app/icon.png": icon(511)})), v.MISS)
    add(
        "remote",
        build(
            dict(
                assets,
                **{
                    "app/index.html": b'<script src="https://example.invalid/x"></script>'
                },
            )
        ),
        v.MISS,
    )
    add(
        "index_missing",
        build(raw=v.canonical(document(pub, dict(list(assets.items())[:2])))),
        v.MISS,
    )
    add("api", build(targetApi=2), "UNSUPPORTED_API")
    add("unknown_key", base, v.UNTRUSTED, dict(keys=[], installed={}))
    for name, fields in [
        ("revoked", dict(revoked=True)),
        ("scope", dict(apps=["x.y"])),
        ("purpose", dict(purpose="system")),
    ]:
        policy = deepcopy(rules)
        policy["keys"][0].update(fields)
        add(name, base, v.UNTRUSTED, policy)
    prior = deepcopy(rules)
    prior["installed"][app] = dict(signerId=v.digest(pub), versionCode=1)
    add("same", base, "VERSION_CONFLICT", prior)
    add(
        "upgrade",
        build(versionCode=2, permissions=["camera.capture", "files.pick"]),
        policy=prior,
    )
    prior["installed"][app]["versionCode"] = 2
    add("downgrade", base, "VERSION_CONFLICT", prior)
    prior["keys"] += fixed_policy["keys"]
    prior["installed"][app]["signerId"] = v.digest((fixed / "public.bin").read_bytes())
    add("swap", base, "SIGNER_MISMATCH", prior)
    for n in (0, 1):
        suffix = "plus" if n else "max"
        code = v.LIMIT if n else "OK"
        add("manifest_" + suffix, build(raw=raw.ljust(M + n)), code)
        entries = dict(assets)
        entries.update({f"app/{i}.js": b"" for i in range(4091 + n)})
        add("entries_" + suffix, build(entries), code)
        single = build(
            dict(assets, **{"app/data.wasm": bytes(32 * M + n)}), compressed=True
        )
        add("single_" + suffix, single, code)
        if n:
            add("single_lie", change_size(single, "app/data.wasm", 32 * M), v.LIMIT)

        def payload(total):
            block = bytes(32 * M)
            files = dict(assets)
            left = total - sum(map(len, assets.values()))
            while left:
                k = min(left, len(block))
                files[f"app/{len(files)}.wasm"] = block[:k]
                left -= k
            return files

        total = build(payload(256 * M + n), compressed=True)
        add("total_" + suffix, total, code)
        if n:
            # Sort the final overrun after all other resources.
            p = payload(256 * M + 1)
            p["app/z.wasm"] = p.pop("app/10.wasm")
            add(
                "total_lie",
                change_size(
                    build(p, compressed=True), "app/z.wasm", len(p["app/z.wasm"]) - 1
                ),
                v.LIMIT,
            )
        # Sign padding as part of the manifest, without growing the payload.
        files = payload(128 * M - 16384)
        pad = 128 * M + n - len(build(files))
        b = build(files, raw=v.canonical(document(pub, files)) + b" " * pad)
        assert len(b) == 128 * M + n
        add("archive_" + suffix, b, code)
    for f in cases.iterdir():
        f.chmod(0o644)
    (cases / "expect").write_text("\n".join(lines) + "\n")


if __name__ == "__main__":
    if sys.argv[1] == "create-fixed":
        make_fixed()
    else:
        generate(Path(sys.argv[1]).resolve())
