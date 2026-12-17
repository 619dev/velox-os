#!/bin/bash
set -euo pipefail
for id in A B; do
    mkdir "$id"
    (
        cd "$id"
        tar -xzf "/$id.tar.gz"
        cd bundle
        sha256sum -c SHA256SUMS >/dev/null
        cat toolchain.txt
        disk=velox-0.1-arm64.raw
        tune2fs -l "$disk" | grep -E 'Filesystem UUID|Filesystem created|Directory Hash Seed'
        for path in /var/log/dpkg.log /var/cache/ldconfig/aux-cache; do
            debugfs -R "dump $path ../${path##*/}" "$disk"
        done
        sed -E 's/^[0-9-]+ [0-9:]+ //' ../dpkg.log >../dpkg.normal
        unmkinitramfs initrd.img ../unpacked
        cd ../unpacked
        find . -type f -print0 | LC_ALL=C sort -z | xargs -0 sha256sum >../initrd.files
        find . -printf '%y %m %p %l\n' | LC_ALL=C sort >../initrd.paths
    )
done
diff -u A/dpkg.normal B/dpkg.normal
diff -u A/initrd.paths B/initrd.paths
diff -u A/initrd.files B/initrd.files
python3 - <<'PY'
from pathlib import Path
a,b=[Path(i+"/aux-cache").read_bytes() for i in "AB"]
print("aux-cache",a[:24],len(a),len(b),"changed bytes",sum(x!=y for x,y in zip(a,b)))
print("initrd regular files",len(Path("A/initrd.files").read_text().splitlines()))
PY
echo 'PASS initrd contents, modes, links and normalized package logs'
