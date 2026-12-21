# 0.4 · Release approval and operator limits

[中文](../../04-review/release.md) · [Documentation](../README.md)

The current decision is **pending review; freezing or publication is prohibited**. This document only specifies future procedures and does not grant permission to push tags, switch to the latest version, upload stable versions, or notify third parties.

## Approval sequence

1. **A01 Technical Conclusions.** C Aligning items with [Original threshold](../plan-0.4.md); D New findings; [M6](../04-m6.md) Pressure and compatibility records; [M7](../04-m7.md) Two offline reconstructions and mobile evidence. Verify kernel, initrd, components, generate contracts, SDK, resources before signing, and validation after signing. Record differences with rc.2; block if mapping is not possible. D Independent signing scope, obstacles, and retesting conclusions.
2. **A02 Safety Conclusions.** S checks each item on the P and K lists, reviews the correspondence between release files and source code, component licenses, redistribution conditions, and masking practices. Compatibility signatures for older versions only apply to this version 0.4 testing; signatures for version 0.3 cannot be used. Any unresolved security issues prevent the product from being released.
3. **A03 freeze recommendation.** O supplies the proposed commit, tag, asset names, byte counts, digests, change comparisons, release notes, backup and restore rehearsal, and the person responsible for withdrawal. Mark each asset as reused, rebuilt or replaced. List standard and diagnostic kits separately and offer only the standard kit by default. Explain platform limits, unverified L3 support, upgrade risks and signing status. Recompute affected digests even for changes to candidate names, documentation links or evidence.
4. **A04 Official Decision.** A checks the original verifiable records, evidence digests, and final bill of materials for D and S. Determine whether to approve freezing, approval for release, target submission, target labels, modifications to Latest, and authorization expiration dates. Approving freezing does not automatically approve release. O stops when no release authorization is specified. No reuse, movement, or overwriting of any rc labels and attachments is allowed.
5. **A05 Verification after Release (To be implemented in the future).** During the approval process, O will check for conflicts between remote submissions and tags. First, compare the descriptions with all attachments in the draft version. After verification by a second person, the release will be authorized. Additionally, the reviewer will download the file from the public URL and verify each item against the approved list, including tag references, release status, Latest, README link, and general package information. It is necessary to provide additional information such as time, URL, audit receipts, and final approval decisions. This process only involves reviewing the plan before release; no preliminary results are provided.

## Decision rules and change control

| Situation | Action to Be Taken |
| --- | --- |
| Overstepping authority, secret leaks, abnormal trust chains, data loss, conflicting digests, false approvals | Stop immediately, isolate and distribute the files privately to S and A. Preserve as little evidence as possible. |
| Failure at the threshold, missing components, non-independent identities, lack of signatures, or issues with reproducibility dependencies. | Return or postpone. Specify the responsible person, deadline, and reviewer. The new record references the old failed number. |
| Text issues that do not affect execution | Register the impact and revision plan. Only A can accept residual risks that are not safety-related or required to be tested. |
| Change binaries, policies, dependencies, or signatures. | Original approval has become invalid. A new batch will be selected instead. Relevant stages and the entire delivery process will be rerun. Signing will be carried out independently again. |
| Only the published text or link needs to be changed. | Submit the differences, review the links and summary. Update the index, then sign the affected conclusions. Do not modify the signed materials secretly. |

All required items must be approved if there are no unclosed security issues. It cannot be approved by default based on average scores, author signatures, timeouts, or alternative approvals with conditions. If conditions apply, it is necessary to specify the triggering conditions, evidence, and the person responsible for the approval. L3 can be skipped only when no vendor backend has been introduced and the release scope is clear.

## Withdrawal after an incident

The distribution of the discovered errors is immediately suspended. New downloads and subsequent operations are also stopped. Tags, attachments, access audits, and information regarding affected periods are preserved. A decides to withdraw or mark the problematic versions. O, authorized to correct the issues, publishes risk statements and verifies the visible status of the affected areas. Synchronization of credentials is performed according to [K04](security.md). No silent replacement of files with the same name is allowed. Users can only restore using the verified previous available package and its corresponding offline backup copy. The faulty disks are set as read-only, and direct writing to the new data disks by the old system is prohibited. Startup, data retrieval, and normal shutdown processes are reviewed. If there is no valid backup, writing to the disk is stopped, and the system is upgraded. After repairs are completed, the process is re-evaluated under new conditions.
