# 0.6 engineering closeout · QEMU ARM64

[中文](../06-final.md) · [0.6 records](plan-0.6.md) · [0.7 hardware plan](plan-0.7.md)

**The QEMU phase closes at M22 commit `2133386ee96490b98fd54c3507f8cc7e8ef12b610fb55afb54cdb78257c1b21f`.** The local kit is unsigned and unpublished. Only blocking fixes return to 0.6. Hardware development moves to 0.7.

| Area | Evidence | Outstanding |
| --- | --- | --- |
| Power, offline updates, A/B rollback and data recovery | [M1](06-m1.md), [M5](06-m5.md) and [M8](06-m8.md) guest experiments | Physical power, power cuts and independent rescue |
| Standard system | [M16 root](../06-m16/root.sha256) and ten regression boots | Board boot, physical storage and reset |
| Two-hour fault tests | [M15 batch](06-m15.md) used the M13 root | No rerun on M16 or a phone |
| TPM and disk checks | [M22](06-m22.md) tested four disposable guests and read-only second disks | Software TPM only. The standard root excludes the experimental check. Board storage capabilities remain unknown. |

The [receipt](../06-final/RC-CHECKS.json) and [checksums](../06-final/baseline.sha256) come from the pushed M22 revision. Source tests, packaging and independent readback passed. The receipt covers the source kit. The outer standard.tar also contains the kernel, initrd and standard root. These checksums identify this batch.

To verify the retained kit, run the following at repository root. KIT is the delivery directory and BASELINE is the absolute path of the checksum list. To rebuild, check out the baseline, run `bash tools/06-m4/delivery HEAD` and follow [M16](06-m16.md) to assemble the standard kit.

```sh
python3 -B tools/06-m12/bundle.py "$KIT/standard.tar" --revision 2133386ee96490b98fd54c3507f8cc7e8ef12b610fb55afb54cdb78257c1b21f
(cd "$KIT" && shasum -a 256 -c "$BASELINE")
```

[0.5 independent checks, permission and key reviews](05-review/README.md) remain separate. Physical validation and independent approval for 0.6 remain open. No release tag was created.
