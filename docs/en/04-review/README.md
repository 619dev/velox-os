# 0.4 · Independent review and release approval

[中文](../../04-review/README.md) · [Documentation](../README.md)

**Status | Pending assignment, pending execution, not approved.** This solution is applicable to [v0.4.0-rc.2](https://github.com/619dev/velox-os/releases/tag/v0.4.0-rc.2). Tag commits are denoted as `13e4a7567f12a9010adde9056869d081e0f3b9e377fd3a41809838c33f9de48b`. The target scope includes QEMU ARM64 standard systems, development SDKs, Linux backend, and Android public API forwarding experiments. Direct reuse of L3 vendor HAL has not been confirmed. There are no L4 phone startup or flashing delivery requests available.

According to the [release rules](../plan-0.4.md), [candidate versions are tested locally](../releases/v0.4.0-rc.2-check/README.md), and [attachments are provided for download](../releases/v0.4.0-rc.2-redownload/README.md). These tests do not involve retesting on mobile devices, nor are they independently completed using the old Notes system. The following tasks, timelines, and signing methods are proposed for this implementation. No one has yet signed off on these arrangements.

[Local simulation report](simulation/README.md) · [32 simulated cases](simulation/cases.csv). Independent verification, formal security sign-off and release approval remain pending.

## Starting a review

1. The coordinator assigns batch numbers (version, UTC date, serial number), and fixes the submission of this work package. This directory, the [candidate list](../../04-review/inputs.sha256), the [Legacy manifest](../../../tools/04-m0/rc2.sha256), and the [Offline guide](../04-m7-offline.md) should be handed over to the participants. The verifier downloads the archive from public sources. Save all referenced historical materials before offline processing. It is forbidden to transfer the author's disk, private key, login credentials, pre-generated experimental results, or authorized environments.
2. Copy the [Worksheet](records.md) and [acceptance checklist](cases.csv) to the controlled directory isolated by batch number. Designate the personnel listed below to handle conflicts of interest, determine access rights, establish confidentiality channels, and set delivery dates. Mark the areas where there are shortages in order to allow continued preparation of materials.
3. External verifiers should first perform the operations independently according to the [Execution Manual](external.md). Reviewers, on the other hand, should check the original packages using the [Permissions and Keys Procedure](security.md), and then cross-verify the outputs of this batch. Finally, a written decision should be made based on the [Approval and Rejection Process](release.md). All conclusions must be based on the same version, inputs, and evidence indexes.
4. It is recommended to schedule the identity verification and warm-up activities for the 1st day. On days 2–3, implementation of the project will take place. On the 4th day, evidence collection and security issues will be reviewed. A decision will be made on the 5th day. If there is a failure, a separate schedule should be arranged for the retest. No default approval will be granted on the deadline.

| Role | Requirements | Deliverables and Constraints |
| --- | --- | --- |
| C Coordinator | Maintainers, can also be authors | Fixed range, resolves discrepancies, assists with positioning. Cannot sign independent conclusions on behalf of others. |
| External Developers | At least one person who was not involved in the development, packaging, or local acceptance of this candidate implementation. This person has independent control over the testing machine. | Responsible for picking up items, generating identities, performing operations, and generating reports. Records every instance of assistance provided by the author. |
| S Permissions and Key Reviewers | Independent of the implementations being reviewed and those responsible for testing key operations, separate from D | Responsible for reviewing policies, examples, lifecycle, and evidence for termination; have the authority to block actions |
| A · Release approver | Project designee with verified authority | Check D and S signatures, scope and rollback conditions. The approver cannot substitute for either independent signer. |
| O Release Operator | Has permission to release items, separate from the final approver | Only executed according to separate authorization. Can be performed by C; the second person is responsible for reviewing the releases after they are made |

## Invitation template

> We invite you to participate as the [Role] in batch Velox OS v0.4.0-rc.2, [Number]. Please confirm the independence, environment, and available time before proceeding with [UTC]. Submit your submission and digest through the [controlled channel]. Record expected results, actual results, failures, and relevant evidence for each task. Uploading private keys, original device logs, and personal data is prohibited. In case of missing items or author intervention required, please preserve the scene and register accordingly. After completion, submit the anonymized list, evidence index, and a conclusion that can be verified by yourself. This invitation does not grant permission to connect to mobile devices, publish versions, or access production credentials.

## Historical evidence index

| Scope | Review Points |
| --- | --- |
| [M0](../04-m0.md), [M1](../04-m1.md), [M2](../04-m2.md) | Toolchain, IPC identity sources, system service isolation, and throttling |
| [M3](../04-m3.md), [M4](../04-m4.md), [M5](../04-m5.md) | HAL level, dual application isolation, public APIs, and vendor boundaries |
| [M6](../04-m6.md), [M7](../04-m7.md) | Compatibility with pressures, two offline reconstructions, component differences, delivery and rollback |

Mapping each item from 04-00 to 04-07. It is necessary to distinguish between measurements taken during this batch, rechecks using old data, and items that were not covered. Historical digests cannot replace the necessary actions required for this batch; additional measurements must be taken if there are any discrepancies with the candidate values.
