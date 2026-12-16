#!/bin/sh
set -eu
cd /cache
apt-get -o Acquire::Retries=3 update
apt-get -y --print-uris --no-install-recommends install $(cat /config/packages) > /cache/uris.txt
apt-get -y --no-install-recommends --download-only -o Dir::Cache::archives=/cache/debs install $(cat /config/packages)
cd debs
sha256sum *.deb > ../debs.lock
for f in /var/lib/apt/lists/*InRelease; do
  basename "$f"
  grep '^Date:' "$f"
  sha256sum "$f" | cut -d' ' -f1
done > ../repositories.lock
awk '/^.http:/{print $2,substr($1,2,length($1)-2)}' ../uris.txt | sed 's@http://deb.debian.org/@@' | LC_ALL=C sort > ../paths.lock
