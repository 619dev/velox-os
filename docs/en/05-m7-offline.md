# Velox OS 0.5 M7 offline delivery and rollback

[中文](../05-m7-offline.md) · [Documentation](README.md)

This local engineering build is unfrozen and unpublished. Run it in QEMU ARM64. Phones keep stock Android. Work in fresh copies to avoid stale disks, directories and completion records.

## Verify and boot

Place all six archives, the original Chinese 05-m7-offline.md and SHA256SUMS together in an empty directory. Verify the manifest through a trusted channel first. Digests alone cannot authenticate a publisher.

    sha256sum -c SHA256SUMS
    mkdir system
    tar -xzf system.tar.gz -C system
    cd system
    sha256sum -c components.bundle
    sha256sum -c SHA256SUMS
    ./start

Use Linux ARM64, Bash, Python 3, coreutils, util-linux, e2fsprogs and QEMU 10.0.13 with GTK. Allow 12 GiB per extraction and 3072 MiB guest RAM. GTK adjusts the window automatically. Press Enter to unlock and Tab four times then Enter for Settings. Request shutdown via QEMU's power button. Wait for `reboot: Power down` on serial and process exit before running `e2fsck -fn data.raw`.

For automation use `./start --headless`. Explicitly set VELOX_TEST_QMP=1 for test control and restrict the control socket to trusted local users. Standard boots have no NIC, phone relay or experimental trust roots. The host camera and microphone stay idle.

## Migration and rollback

1. After shutdown check that data.lock is free, verify the VELOX_DATA label and check the filesystem. Run `cp --sparse=always data.raw ../data.before.raw` and compare both digests. Keep the complete old system.
2. Extract and verify in a fresh directory. Install a working copy of the backup as data.raw. Check app identities, existing notes, attachments and consent prompts on first boot. Never overwrite user policy with diagnostic trust files. Tests covered synthetic data and selected signed legacy samples only.
3. Stop on checksum failure, missing data, repeated restarts or unauthorized access. Shut down, retain the failed disk separately and restore the pre-migration backup in the old directory. Recheck hashes and filesystem, then boot and compare text and attachments. Later writes do not merge automatically.

## Other artifacts

- **developer.tar.gz** — Follow developer/README.md. Tests used macOS ARM64, Node 26.15.0, pnpm 10.28.2, uv and Python 3.13.13. The pnpm store is bundled. Warm the uv cache on the same platform. Sign in a temporary directory with a fresh identity each time.
- **contracts.tar.gz** — Includes generated battery and motion bindings, Linux HAL, media resource interfaces and TypeScript vectors. Extract separately. From its root run `(cd tools/04-m1 && python3 generate.py)` and `rustc --edition 2021 --cfg 'feature="diagnostic"' tools/04-m3/contract.rs && ./contract`. This checks the older HAL. System builds and end-to-end tests cover media.
- **review.tar.gz** — Extract into a new directory. Extract diagnostic.tar.gz into out/05m7 there to obtain lab. Run `(cd out/05m7/lab && shasum -a 256 -c SHA256SUMS)`. Preload the ARM64 Docker image identified by out/05m6/builder.id. Use OpenSSL 3, Python 3.11+, Bash and macOS sed. Run `bash tools/05-m7/phone m7check regression` for signed samples and `bash tools/05-m7/phone m7long soak` for sustained load. Neither connects to a phone. Use a fresh lowercase alphanumeric batch ID starting with m7 each time. Inspect boot.log and 1/host.log in the batch directory under out/05m6. For boot cycles place system.tar.gz and system.sha256 in out/05m7, preload the gui.id image and run `bash tools/05-m7/cycles`. Generate the internal list from a verified archive with `shasum -a 256 system.tar.gz >system.sha256`.
- **diagnostic.tar.gz** — Contains test identities, controlled sites, virtual audio and vivid image input. Never use for daily work or with personal disks. Obtain separate owner consent for each phone test. Follow docs/plan-0.5.md and tools/05-m6/README.md in the evidence kit. Never upload original images, image hashes, private keys, device IDs, ports or raw logs.
- **evidence.tar.gz** — Contains documentation, sources and redacted results. From the extracted root run `python3 tools/04-m7/check-links.py` and `python3 tools/05-m7/verify.py DELIVERY_DIRECTORY` with the actual delivery path. After interruption close leftover instances, retain failure logs and start a fresh batch. Verification recomputes every digest even with stale or corrupt verified.json. Replace missing or corrupt files from trusted copies and retry. Never skip verification or combine partial stress runs.

## Licensing

Velox uses AGPL-3.0. See LICENSE, packages.txt in each system kit, copyright files under /usr/share/doc in the guest and /usr/lib/velox/wqy-copyright for fonts. Chromium, Linux, Rust, npm and Python components retain upstream licenses. See tools/03-m0/web-licenses.txt for the frontend. Review source availability, licenses and notices before external distribution. Public distribution is unapproved.
