"""Read-only L0 inventory. Emit only selected interface names and versions."""
import os
import re
import subprocess
import xml.etree.ElementTree as ET

adb = os.environ.get("ADB", "adb")


def read(*args):
    result = subprocess.run([adb, "-d", "shell", *args], capture_output=True, text=True)
    return result.stdout.strip() if result.returncode == 0 else ""


if read("getprop", "ro.product.model") != "PJD110":
    raise SystemExit("Expected one authorized PJD110")
print("model PJD110")
for prop in ("ro.build.version.release", "ro.build.version.sdk", "ro.vendor.api_level",
             "ro.product.cpu.abi", "ro.soc.model"):
    print(prop, read("getprop", prop) or "unavailable")
print("kernel", read("uname", "-r").split("-")[0], read("getenforce"), "uid", read("id", "-u"))
family = r"android\.hardware\.(?:audio|camera|wifi|net)\b"
for partition in ("vendor", "odm", "system", "system_ext", "product"):
    base = f"/{partition}/etc/vintf/manifest"
    paths = read(f"ls {base}.xml {base}/*.xml 2>/dev/null || true").splitlines()
    count = 0
    rows = set()
    for path in paths:
        if not re.fullmatch(base + r"(?:/[\w.@+-]+)?\.xml", path):
            continue
        try:
            root = ET.fromstring(read("cat", path))
        except ET.ParseError:
            continue
        count += 1
        for hal in root.findall("hal"):
            name = hal.findtext("name", "")
            if not re.match(family, name):
                continue
            interfaces = [i.text or "" for i in hal.findall("fqname")]
            for i in hal.findall("interface"):
                interfaces.extend(i.findtext("name", "") + "/" + j.text for j in i.findall("instance"))
            version = ",".join(i.text for i in hal.findall("version")) or "implicit"
            rows.add(" ".join([name, hal.get("format", "implicit"), version, *sorted(interfaces)]))
    print(partition, "parsed", count, "listed", len(paths))
    for row in sorted(rows):
        print("xml", row)
for tool in ("service list", "lshal -i"):
    data = read(tool)
    print(tool, "output" if data else "unavailable")
    for item in sorted(set(re.findall(family + r"[\w.@:]*/[\w./-]+", data))):
        print("visible", item)
for name in ("audio","media.camera","connectivity","netd","wifi","dnsresolver"):
    print(read("service","check",name) or name+" unavailable")
features = set(read("pm","list","features").splitlines())
for name in ("audio.output","audio.low_latency","camera.any","camera.front","camera.level.full","wifi","ethernet"):
    print("feature",name,"listed" if "feature:android.hardware."+name in features else "not observed")
