# 0.4 · Review worksheets

[中文](../../04-review/records.md) · [Documentation](../README.md)

Copy this worksheet for each batch. Fill in the parentheses and add rows for repeated entries. Missing required fields leave the review pending. See the [plan](README.md) for role codes. Use UTC and full SHA-256 digests. Keep signed copies of the manifest and worksheet in a controlled location. Publish only redacted information.

## 01 · Delegation and scope

- Batch number 【 】 Work package submission 【 】 Candidate tags and dereference submissions 【 】 Enter the list digest 【 】
- Delivery scope and exclusions 【 】 Start/end dates 【 】 Confidential communication channels and incident contacts 【 】
- Role: C/D/S/A/O 【 】 Verifiable Account ID: 【 】 Basis for Authorization: 【 】 Validity Period: 【 】 Conflict of Interest and Avoidance: 【 】
- D Declare [whether participation in implementation, packaging, author testing, environment control, assistance received, and time involved] S Declare [whether participation in the evaluated implementation or operations is required]
- Register assets individually: [file name, URL, length, expected digest, actual digest, source verifier, time, conclusion]

## 02 · Environment and case records

- Empty directory proof 【 】 Architecture, system, resources, tools, and image ID 【 】 Source of preheating cache 【 】 Network and mounting 【 】 Test disk code 【 】
- Enter the batch number for each item in [cases.csv](cases.csv). The status can be set to: to-be-tested, passed, failed, blocked, or not applicable. Multiple lines can be copied for each item, with the round number and any failures being retained. If it is required, fill in "not applicable". The type of evidence includes actual testing, witness testimony, and historical review.
- Single execution [number, round, start/end time, operator, previous state, input digest, manual steps, observed values, exit code, expected difference, evidence number, defect number, conclusion]
- Enabled per-round [sequence number, mode, window, anonymous volume number, screen lock/dashboard/settings/shutdown time, write/read flag, disk check, service start/stop, log digest].
- Permissions for each event: Application code, installation/authorization/device level, triggered actions, foreground/background operations, native decisions, proxy events, service results, last frame and failure order, old stream results. Real tokens should not be used in these fields.

## 03 · Identity and key register

| Purpose and Code Name | appId, Version or Permission Scope | Public Key Fingerprint or Non-Sensitive Code Name | Holder and Approver | Effective and Expiration Date | Digest Before and After Policy Changes | Copies and Revocation Results | Witness of Deletion |
| --- | --- | --- | --- | --- | --- | --- | --- |
| React | org.example.motion 1, 2 | Pending |  |  |  |  |  |
| Vue | org.example.motionvue 1 | Pending |  |  |  |  |  |
| Drills for branches K1 and K2 |  |  |  |  |  |  |  |
| Pairing Session | Only batch and serial number | No key provided |  |  |  |  |  |
| Release Account | No Access Token |  |  |  |  |  |  |

Also note the reasons for rotation, the last trusted moment, the recipient's receipt, missing copies, the status of existing applications, as well as the times of cessation and resumption of distribution. Test versions, backups, pairs, APKs, and temporary permissions should be noted separately; no receipts were created or cleared for these items.

## 04 · Evidence and defects

- Evidence index, item by item: [number, case number, relative path, source, byte count, digest, generation time, anonymizer, reviewer, access scope, retention expiration date, and disposer]. Anonymize the data before generating a public digest; the original documents are kept separate. The index does not include information about the individual who signed the record; references to the index digest are included in the signed records. Before submission, the second person must review the screenshots, logs, paths, and CSV fields. Table formulas should be disabled during processing.
- Defects are listed individually, including [number, severity, first failed batch, reproduction path, impact, isolation measures, responsible person, expiration date, revision submission, retesting evidence, closing person, and date]. Sensitive details are only delivered through controlled channels.
- Final materials, item by item: Original documents, proposed digests, documents to be released, final digests, reasons for differences, applicable tests, permissions and source code locations, reviewers.

## 05 · Separate signatures

Each person must submit a traceable review record or signed document, indicating the account number, role, UTC time, submission number, input details, and an abstract of the evidence index, along with conclusions, restrictions, risks, a permanent record address, and the verifier’s information. Empty templates, checkbox selections, screenshots, or digests provided by coordinators cannot replace a personally signed document.

| Decision | Default Status | Required Details |
| --- | --- | --- |
| Independent Verification | Pending Approval | Passed, Returned, or Blocked? Tested in Real Situations and with External Assistance |
| S Permission Review | Pending approval | Authorizations, Isolation, Data and Privacy Conclusions |
| S Key Review | Pending approval | Generation, storage, rotation, revocation, destruction, and handling of remaining risks |
| A formally frozen | Not approved | Specific submission, material index, basis, and expiration date |
| A · Formal release | Not approved | Repository, tag, Latest decision, operator, release window and rollback owner |
| Operation and second-person review | Not performed | Public address, download verification, anomalies and closure time |
