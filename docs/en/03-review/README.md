# 0.3 · Independent test procedure

[中文](../../03-review/README.md) · [Documentation](../README.md)

**Status: Pending execution.** The object for this round is v0.3.0-rc.2. Please refer to the [Offline delivery guide](../releases/rc2-offline.md) first. Both external conclusions are empty. The additional materials do not affect the system, SDK, or any freezing status. For online execution, please refer to the [Candidate Evidence](../03-m7-delivery.md) and [Acceptance plan](../plan-0.3.md). For network-disconnected execution, only this directory, the [Operator guide](../03-m7-review.md), and the following inputs are required.

## Handoff and responsibilities

| Order | Responsible Person | Input, Operations, and Delivery |
| --- | --- | --- |
| 1. Preparation | Candidate maintainers | Specify the batch, release read-only materials, and two original packages. Submit the submission and digest through independent and trusted channels. Register the recipient's code, time, and any missing items |
| 2. Registration | Developers D who did not participate in the implementation, Identity Verifier A | D generates a temporary identity locally, A verifies fingerprints, purpose, and scope of use. Only the public key is exchanged; please fill in the [Identity Registration Form](identity.csv). |
| 3 Blind test | D | Complete 03-F in a fresh account using only written instructions. Record elapsed time, original failures and retests. The maintainer must neither operate the system nor provide private hints. |
| 4 Security Review | Reviewers independent of implementation and key custody | Verify candidates and identity boundaries, participate in [Lifecycle Exercises](keys.md). Reviewers do not receive private keys, and do not sign on behalf of authors themselves |
| 5 Closeout | D and S sign separately. The maintainer consolidates the results. | Submit the [case list](cases.csv), [decision form](decision.md) and evidence digests. The maintainer reviews the evidence and decides separately whether to freeze. Two passing records do not authorize publication. |

## Materials inventory

| Input | SHA-256 |
| --- | --- |
| system.tar.gz | `0eda6a91310658262be8e387f552f4318c7dc070aa3a80dc6eab0df3b27e22d7` |
| developer.tar.gz | `7a78b91a431f5f0fa5e1983d8029c43e786f0201f39a38cf34621b50c02c33be` |

- Download all five assets for the same version from the [rc.2 prerelease](https://github.com/619dev/velox-os/releases/tag/v0.3.0-rc.2). Verify the external SHA256SUMS and run `shasum -a 256 -c SHA256SUMS` in docs under the extracted review directory. Verify the original packages individually against the table above. Quarantine mismatches immediately and never recompute the reference values yourself.
- The development includes SDKs, CLI tools, PNPM caches, public vectors, and sample packages. Additionally, [manual instructions](../03-m7-review.md) provide details for macOS ARM64, Linux GTK QEMU environments, and offline dependencies. The original package also includes uv.lock, which is used to preheat the Python cache on the target platform. Corresponding CPython, uv, Node libraries, as well as OpenSSL that supports Ed25519, are also provided. Offline virtual environment creation tools are also included. Sources and versions are clearly documented. It is prohibited to reproduce the creator's projects, venvs, signature identities, or data disks. Missing caches may cause blocking issues. After a network failure, the process starts from an empty workspace. The total time includes decompression and dependency installation; preparation time is listed separately.
- The manual within the developer package is a candidate snapshot and should be handled according to this supplementary package. Everyone should copy empty tables, record the batch number, and the time of UTC. Identity disks, build directories, public exchange directories, and evidence directories should be separated. Special offline signing accounts are used only for installing verified CLI and runtime dependencies; executing application projects is prohibited. Transfer files will be compared step by step using SHA-256.

## 03-F procedure

1. Follow the instructions in the manual under "Before Starting" to verify the SDK, create the environment, and validate all public sample packages. Generate K1 using the [Key management](keys.md). Use the sequences init, build, public, index, check, sign, pack, trust, verify as described in the documentation located at docs/03-m3.md. **Do not use the example application ID**; replace it with the values from the table below. The build machine only receives public.bin and the signature. The signing machine uses the same version of the CLI. Create separate output directories for each version, and compare the digests of manifest.json before and after signing.
2. First run `tools/03-m3/vapp init react-v1 org.example.review --framework react`, edit the visible text in react/main.tsx and run `tools/03-m3/vapp build react-v1`. For the second build recreate the same ID from a clean template and change both version fields in vapp.json. For the third run `tools/03-m3/vapp init vue-v1 org.example.reviewvue --framework vue` and edit vue/main.ts. Use react/dist or vue/dist inside the project as build output. Each verify run needs a single-app policy matching the package name. Save the --report output.

| Import File | Identifier | versionCode / versionName | Visible Text | Acceptance Status |
| --- | --- | --- | --- | --- |
| 1.vapp | org.example.review | 1 / 1.0 | REVIEW-R1 | Open and operate on the desktop after reinstallation; switch to background mode and resume operation |
| 2.vapp | org.example.review | 2 / 2.0 | REVIEW-R2 | Update on the same data disk. Still shows R2 after restart. Attempts to import versions 1 and 2 fail. Old versions cannot overwrite R2. |
| 3.vapp | org.example.reviewvue | 1 / 1.0 | REVIEW-V1 | Standalone installation, works in conjunction with R2 (both foreground and background modes). No content duplication required. |

3. Name the output of K1's trust for React as review.json. Create a copy on Linux according to the instructions at the end of the manual. A should verify that the extended local.json file contains only the two applications listed in the table, the unique K1, and an empty installed field. The read-only import disk should contain only these three files. The step "Verify the original package" mentioned in the manual must be completed before updating. Record the status of the development mode, confirmation panel, desktop icons, first frame, operational feedback, version rejection prompts, and restart results. The sample notes are stored in another copy, which comes with its own testing strategy and new data disk. These notes cannot be included in K1. Shut down the system properly at the end, and verify that the backup was successfully restored.
4. Each step of the process includes records of relative time consumption, resulting code, visible hints, evidence paths, and hashes. If a failure occurs, the original round is retained, and the first deviation and environment are noted. If further clarification is needed orally, the round is considered unsuccessful. After revisions to the public documentation, the process can be rerun from a clean environment. When there are changes to the candidate packages, the digest must be re-bound, and affected projects must be re-run. Failure cases cannot be turned into exemptions without approval.

## What to return

Please return only the anonymized tables, public policies and fingerprints, packet inspection reports, screenshots of the synthesized interfaces, minimal necessary log fragments, and a list of evidence. The list should include relative paths and SHA-256 hashes for each file. Additionally, the list should be confirmed by trusted sources, and the signers should be identified. Keys, passwords, original disks, complete terminal histories, device identifiers, or the actual text documents are not allowed to be returned. Any missing items, identity conflicts, signature bypasses, unauthorized access, or data corruption will prevent the release of the package. Any anomalies will be registered by the maintainer, along with the version and recheck results. The original records shall remain read-only.


## Historical evidence reviewed for rc.1

The maintainer used the Python CLI of the candidate SDK, along with existing React build outputs and OpenSSL 4.1.1 to generate two pairs of Ed25519 keys. The private keys were transmitted only within the process and through standard input channels. Compared to the 9 possible host policy combinations specified in the key manual, 7 combinations led to rejections, and 2 led to successful operations, which was expected. This self-test did not involve independent developer blind tests, guest key exchange, or production key review procedures. Therefore, no external conclusions were provided.
