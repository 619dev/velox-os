"""Prepare and compare Kconfig inputs without producing a flashable image."""
import gzip
import hashlib
import json
from pathlib import Path
import subprocess


def settings(text):
    result = {}
    for line in text.splitlines():
        if line.startswith("CONFIG_"):
            key, value = line.split("=", 1)
            if key in result:
                raise ValueError("duplicate " + key)
            result[key] = value
    return result


def requested(stock):
    config = settings(stock)
    if (config.get("CONFIG_INITRAMFS_SOURCE") != '""' or
            config.get("CONFIG_CMDLINE_EXTEND") != "y" or
            config.get("CONFIG_INITRAMFS_FORCE") or
            "rdinit=" in config.get("CONFIG_CMDLINE", "") or
            "bootconfig" not in config.get("CONFIG_CMDLINE", "")):
        raise ValueError("unexpected original initrd or command line")
    cmdline = config["CONFIG_CMDLINE"][:-1] + ' rdinit=/velox-init"'
    return stock.replace('CONFIG_INITRAMFS_SOURCE=""', 'CONFIG_INITRAMFS_SOURCE="/work/velox.list"').replace(
        'CONFIG_CMDLINE=' + config["CONFIG_CMDLINE"], 'CONFIG_CMDLINE=' + cmdline)


def main():
    record = Path("/record")
    source = Path("/boot.img").read_bytes()
    if hashlib.sha256(source).hexdigest() != json.loads((record / "receipt.json").read_text())["partitions"]["boot"]["sha256"]:
        raise ValueError("wrong OTA kernel")
    raw = gzip.decompress(source.split(b"IKCFG_ST", 1)[1].split(b"IKCFG_ED", 1)[0])
    if hashlib.sha256(raw).hexdigest() != json.loads((record / "usb.json").read_text())["config_sha256"]:
        raise ValueError("wrong kernel configuration")
    original = raw.decode()
    target = requested(original)
    folder = Path("/work/compare")
    folder.mkdir(exist_ok=True)
    (folder / ".config").write_text(target)
    subprocess.run(["make", "-s", "-C", "/work/linux", "O=" + str(folder), "olddefconfig"], check=True)
    actual = (folder / ".config").read_text()
    Path("/proof/derived.config").write_text(actual)
    a, b = settings(target), settings(actual)
    for key in ("INITRAMFS_SOURCE", "CMDLINE", "CMDLINE_EXTEND", "RD_LZ4", "BOOT_CONFIG",
                "SCSI_UFS_QCOM", "USB_DWC3_MSM", "PSTORE_RAM"):
        if b.get("CONFIG_" + key) != a["CONFIG_" + key]:
            raise ValueError("changed target setting " + key)
    delta = {k: [a.get(k, "n"), b.get(k, "n")] for k in sorted(a.keys() | b.keys()) if a.get(k) != b.get(k)}
    Path("/proof/config-delta.json").write_text(json.dumps(delta, indent=2) + "\n")
    print(f"Compared OTA configuration after olddefconfig: {len(delta)} additional changes")


if __name__ == "__main__":
    main()
