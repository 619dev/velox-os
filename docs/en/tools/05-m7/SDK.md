# Velox OS 0.5 offline developer kit

[中文](../../../../tools/05-m7/SDK.md) · [Documentation](../../README.md)

Extract into an empty directory, enter developer and run `shasum -a 256 -c SHA256SUMS`. Prepare Node 26.15.0, Python 3.13.13, uv and a matching platform cache. The kit includes pnpm and frontend dependencies. Missing Python dependencies will prevent offline sync.

    export npm_config_offline=true
    UV_PROJECT_ENVIRONMENT="$PWD/out/03m3/venv" uv sync --project tools/03-m3 --python 3.13.13 --frozen --offline
    (cd sdk && ../out/03m0/web/node_modules/.bin/pnpm install --offline --frozen-lockfile --ignore-scripts --store-dir ../out/03m0/store)
    bash motion
    bash media
    for f in out/05m5/media/*.vapp; do tools/03-m3/vapp verify "$f" out/05m5/developer.json; done

Each media run creates fresh temporary identities and replaces the samples here. Package 1 is legacy React without declarations, 2 is its same-key upgrade and 3 is independent Vue. Import the matching public keys only in isolated diagnostics. Standard systems do not trust these identities by default. Controlled requests require the test service and temporary certificate. Obtain authorization before camera use or playback.
