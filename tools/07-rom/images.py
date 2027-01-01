# SPDX-License-Identifier: AGPL-3.0-only
"""Local engineering images only. No device transport."""
import hashlib
import json
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools/07-m1"))
from controller.ramdisk_scope import entries
from device import require
from init_envelope import extent, TOOL
from rehearse import record
from slot_metadata import CHAIN, matches, metadata
from target.route_replay import check, word

OUT = ROOT / "out/07rom"
SYSTEM = ("system", "product", "system_ext")


def digest(path):
    with path.open("rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()


def keys():
    folder = OUT / "keys"
    folder.mkdir(mode=0o700, exist_ok=True)
    require(not folder.is_symlink() and not folder.stat().st_mode & 0o077, "private keys directory")
    avb, ota, cert = (folder / n for n in ("avb.pem", "ota.pem", "ota.crt"))
    if not avb.exists():
        subprocess.run(["openssl", "genrsa", "-out", avb, "4096"], check=True)
    if not ota.exists() and not cert.exists():
        subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
                        "-keyout", ota, "-out", cert, "-days", "365", "-sha256",
                        "-subj", "/CN=Velox Engineering Not For Installation"], check=True)
    return avb, ota, cert


def build(work, route, tool, key, original, *, dedicated=False):
    require(digest(tool) == TOOL, "wrong avbtool")

    def avb(*args):
        subprocess.run([sys.executable, "-I", tool, *args], cwd=work, check=True)

    def img(name):
        return work / (name + ".img")

    for name in ("init_boot", "vendor_boot", "vbmeta", "system_dlkm", "vbmeta_system"):
        require(digest(img(name)) == original[name]["sha256"], "wrong source " + name)
    stock = img("init_boot").read_bytes()
    lab = (route / "init_boot.route.lab.img").read_bytes()
    session = json.loads((route / "session.json").read_text())
    raw = check(lab, session, word(stock, 16), stock, record)
    program = dict(entries(raw))[b"init"]
    require(b'androidboot.slot_suffix = "_a"\n' in program and
            b'androidboot.slot_suffix = "_b"\n' not in program, "expected A route")
    extra = ()
    if dedicated:
        from recovery_image import paired_image
        require(digest(img("recovery")) == original["recovery"]["sha256"], "recovery source")
        source = img("recovery").rename(work / "stock-recovery.img")
        paired_image(source, img("recovery"), program, json.loads((route / "report.json").read_text()))
        extra = ("recovery",)
    else:
        require(b"/system/etc/security/otacerts.zip\0" not in program, "dedicated Recovery required")
    signed = ["--algorithm", "SHA256_RSA4096", "--key", key]
    init = lab[:extent(lab)]
    img("init_boot").write_bytes(init)
    avb("add_hash_footer", "--partition_name", "init_boot", "--image", img("init_boot"),
        "--partition_size", str(len(lab)), "--hash_algorithm", "sha256", *signed)
    require(img("init_boot").read_bytes()[:len(init)] == init, "changed entry")
    system_args = []
    for name in (*SYSTEM, "system_dlkm"):
        if name in SYSTEM:
            source = OUT / "build" / img(name).name
            shutil.copyfile(source, img(name))
            avb("add_hashtree_footer", "--partition_name", name, "--image", img(name),
                "--partition_size", str(source.stat().st_size + 4 * 1024**2),
                "--do_not_generate_fec", "--hash_algorithm", "sha256", *signed)
            require(img(name).stat().st_size <= original[name]["size"], "oversized " + name)
        system_args.extend(["--include_descriptors_from_image", img(name)])
    rollback = metadata_index(img("vbmeta_system"))
    avb("make_vbmeta_image", "--output", img("vbmeta_system"), "--padding_size", "4096",
        "--rollback_index", str(rollback), *system_args, *signed)
    _, top, _, chains, _ = metadata(img("vbmeta").read_bytes())
    chain_args = []
    for name, location in CHAIN.items():
        pub = work / (name + ".pub")
        if name == "vbmeta_system" or name in extra:
            avb("extract_public_key", "--key", key, "--output", pub)
            chains[name] = pub.read_bytes()
        else:
            pub.write_bytes(chains[name])
        chain_args.extend(["--chain_partition", f"{name}:{location}:{pub}"])
    avb("make_vbmeta_image", "--output", img("vbmeta"), "--padding_size", str(original["vbmeta"]["size"]),
        "--rollback_index", str(top), *chain_args, *signed,
        "--include_descriptors_from_image", img("init_boot"),
        "--include_descriptors_from_image", img("vendor_boot"))
    _, index, flags, links, hashes = metadata(img("vbmeta").read_bytes())
    require(index == top and flags == 0 and links == chains and
            set(hashes) == {"init_boot", "vendor_boot"} and
            all(matches(img(n), h) for n, h in hashes.items()), "invalid chain")
    for name in ("vbmeta", "vbmeta_system", "init_boot"):
        require(img(name).stat().st_size == original[name]["size"], "size changed " + name)
    for name in ("vbmeta_system", "init_boot", *SYSTEM, *extra):
        avb("verify_image", "--image", img(name), "--key", key)
    avb("verify_image", "--image", img("vbmeta"), "--key", key,
        *["--expected_chain_partition" if v == "--chain_partition" else v for v in chain_args])
    return {n: img(n) for n in (*SYSTEM, "init_boot", "vbmeta", "vbmeta_system", *extra)}


def metadata_index(path):
    header = path.read_bytes()
    require(header[:4] == b"AVB0", "missing original index")
    return int.from_bytes(header[112:120], "big")
