# SPDX-License-Identifier: AGPL-3.0-only
"""Offline module dependency order for the pinned 12.11 boot ramdisk. Never insert modules."""
from pathlib import Path
import json

from images import OUT, entries, record, require, word
from modified_init import decode
from recovery_check import read_partition
from rom import NAME

PREFIX = "lib/modules/"
PHY = "phy-qcom-ufs-qmp-v4-pineapple"
HOST = "ufs_qcom"


def order(dependencies, available, roots):
    result, active = [], set()

    def visit(name):
        require(name in available and name in dependencies, "missing UFS prerequisite: "+name)
        require(name not in active, "cyclic UFS prerequisite")
        if name in result:
            return
        active.add(name)
        for child in dependencies[name]:
            visit(child)
        active.remove(name)
        result.append(name)

    for name in roots:
        visit(name)
    return result


def inspect(vendor):
    from hashlib import sha256
    require(sha256(vendor).hexdigest() == record("receipt")["partitions"]["vendor_boot"]["sha256"],
            "not the pinned 12.11 vendor boot")
    raw = decode(vendor[4096:4096+word(vendor,24)],limit=64 << 20)[1]
    files = dict(entries(raw))

    def lines(name):
        return files[(PREFIX+"modules."+name).encode()].decode().splitlines()

    def norm(name):
        return name.replace("-", "_")

    def module(path):
        require(path == "/"+PREFIX+Path(path).stem+".ko", "unexpected module path")
        return norm(Path(path).stem)

    deps = {}
    for line in lines("dep"):
        path, names = line.split(":")
        name = module(path)
        require(name not in deps, "ambiguous module")
        deps[name] = list(map(module, names.split()))
    available = {norm(x):x for x in lines("load")}
    require(len(available)==len(lines("load")), "ambiguous module load list")
    for line in lines("softdep"):
        fields = line.split()
        if fields and fields[0] == "softdep" and norm(fields[1]) in available:
            require(fields[2]=="pre:" and "post:" not in fields, "unsupported soft dependency")
            deps[norm(fields[1])].extend(map(norm,fields[3:]))
    for compatible, target in (("ufs-phy-qmp-v4-pineapple", PHY), ("ufshc", HOST)):
        require("alias of:N*T*Cqcom,"+compatible+" "+norm(target) in lines("alias"), "no driver alias")
    plan = order(deps, available, [norm(PHY), HOST])
    blocked = {norm(x.split()[1]) for x in lines("blocklist") if x.startswith("blocklist ")}
    require(not blocked.intersection(plan), "blocked module")
    names = [available[k] for k in plan]
    for name in names:
        require(files[(PREFIX+name+".ko").encode()].startswith(b"\x7fELF"), "missing module file")
    return dict(source="12.11 vendor_boot", module_count=len(plan), dependency_order=names,
                device_suppliers_verified=False, modules_loaded=False, physical_super_verified=False)


if __name__ == "__main__":
    size = record("receipt")["partitions"]["vendor_boot"]["size"]
    print(json.dumps(inspect(read_partition(OUT/NAME, "vendor_boot", size)), indent=2))
