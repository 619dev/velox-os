# 0.5 M7 test entry points

[中文](../../../../tools/05-m7/README.md) · [Documentation](../../README.md)

Work from the repository root with fresh output directories and isolated test disks. Read the [offline guide](../../05-m7-offline.md) first. A full rebuild requires M0–M6 offline caches and original signing assets beyond a repository clone. Packaged regressions use the listed artifacts directly.

1. Prepare the M6 builder recorded in out/05m6/builder.id and Debian packages in out/05m7/gui. Run `bash tools/05-m7/restore-gui` followed by `bash tools/05-m7/build a lab b`. Each workspace starts with an empty container and read-only sources. Compare standard images by component and export regular files via debugfs rdump for SHA-256 comparisons sorted by relative path.
2. Run `M7_OUT=05m7 bash tools/03-m7/frontend`. Use Bash to run compare, sdk, package, cycles and keys in tools/05-m7 in order. Run compat with seed, notes and motion in sequence. The review kit includes a synthetic seed so start with notes there.
3. Use phone with regression and soak. Only an empty second argument enables the phone experiment port. For separately authorized phone tests use the M6 APK, relay.py, control.py and M7 faults.py. Prompt once per action after readiness. Remove temporary forwarding and the temporary app afterward. Keep raw logs local and out of version control.
4. Run kits, contract-check and extract to package tools and diagnostics, check contracts and repeat on a fresh extraction. The evidence script maps this run to m7c, m7e, m7reg, m7load5 and specific pairing numbers. Remap other runs to their actual logs. Never combine failed batches into a pass. Use delivery with the reviewed Git tree for the snapshot and external SHA256SUMS. Internal artifacts.sha256 excludes the evidence archive to avoid circularity.

The soak, soak.py and extra fragments are inserted during assembly. Do not run them separately. On failure record the redacted failure stage, stop the VM and use a new batch ID. See the [independent checklist](../../05-m7/review.md).

## Additional permission checks

Run `bash tools/05-m7/permission-check` from the checkout with SDK dependencies, out/03m3/vendor, out/04m1/vendor and the M6 builder installed. For camera checks, extract a separate review workspace and prepare the diagnostic bundle as described in the offline guide. Copy phone and privacy.py from the current tools/05-m7 into the same location in the extracted workspace. Run `bash tools/05-m7/phone m7privacy privacy` there with a fresh batch ID on each rerun. The launcher appends privacy.py to the M5 driver and uses only the virtual guest. Verify M57 privacy PASS in host.log, PASS 1 in boot.log and power down in the serial log. Keep the original delivery archives intact.
