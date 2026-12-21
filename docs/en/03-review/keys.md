# 0.3 · Test identities and key management

[中文](../../03-review/keys.md) · [Documentation](../README.md)

Applicable to v0.3.0-rc.2; the signature implementation follows 9b1c2f4. The following are the procedures to be followed for this project. For lifecycle design guidelines, refer to [NIST SP 800-57 Part 1 Rev. 5](https://csrc.nist.gov/pubs/sp/800/57/pt1/r5/final); for generating commands, refer to [OpenSSL genpkey](https://docs.openssl.org/3.5/man1/openssl-genpkey/). Packet verification should be carried out using tools/03-m3/vapp.py and verifier/src/main.rs.

## Identity boundaries

- The test identity consists of the batch number, developer code name, purpose (vapp), two unique identifiers (appId), original public key fingerprint, and valid window information. K1 is used for installing new versions of React, updating existing versions, and using with Vue. K2, on the other hand, is only used for key exchange experiments. It is not recommended to share private keys, use wildcards, or borrow identities from others. The mapping between identities and real names is kept confidential by the transfer parties.
- D has submitted the application. A has verified the complete fingerprints through the second channel and approved the start and end UTC dates. The registration strategy digest has been recorded. This rule applies only to this batch of offline copies. The decision on whether to continue or terminate shall be made by the person in charge. There is no automatic expiration mechanism for the current policy. No registration shall take place without approval.
- The original system has two policies: /etc/release.json and /etc/developer.json. Both should have keys as empty arrays, and the installed section should be an empty object. S checks the copies using debugfs in read-only mode and compares them with the development copy. Only the development policy is changed. When the development mode is turned off, testing packages cannot be installed in a release configuration. Application permissions are revoked, and signatures are also revoked for verification purposes.
- The production release identities were not generated, imported, or enabled during this batch. Future production scenarios should utilize independent release trust domains, controlled hardware signatures, dual-approval processes, auditing mechanisms, and recovery procedures based on drills. The existing CLI cannot read PEM files without a password; therefore, it cannot claim to have access to hardware signatures or production key management capabilities.

## Generation, use and destruction

D enters the verified developer directory in a dedicated offline-signature account. First, mount a temporary volume that is protected, encrypted, exempt from synchronization, and automatically backed up. In the following example, PRIVATE_DIR points to an empty directory created within this volume, while EXCHANGE points to a separate, publicly accessible EXCHANGE directory. Both paths are set as absolute paths by the operator in advance. Confirm that no screen recording or shell tracking is performed. Verify the OpenSSL version and CLI digest before generating the file.

```bash
set -eu
umask 077
: "${PRIVATE_DIR:?}" "${EXCHANGE:?}"
test -d "$PRIVATE_DIR" && test -d "$EXCHANGE"
mkdir "$PRIVATE_DIR/K1" "$EXCHANGE/K1"
chmod 700 "$PRIVATE_DIR/K1"
v=tools/03-m3/vapp
key="$PRIVATE_DIR/K1/signing.pem"
pub="$EXCHANGE/K1/public.bin"
openssl genpkey -algorithm ED25519 -out "$key"
chmod 600 "$key"
openssl pkey -in "$key" -check -noout
"$v" public "$pub" < "$key"
test "$(wc -c < "$pub")" -eq 32
shasum -a 256 "$pub"
"$v" trust "$pub" org.example.review "$EXCHANGE/K1/review.json"
"$v" trust "$pub" org.example.reviewvue "$EXCHANGE/K1/vue.json"
```

signerId is the SHA-256 hash value of a 32-byte original public key, represented in lowercase hexadecimal format. The policy public represents the hexadecimal encoding of the original public key. It is forbidden to use the digest of the PEM text as signerId. A will compare the public keys, policies, bindings, and registrations listed in the inventory before and after the transfer. The key can only be read by D; it is forbidden to pass the private key content through chat messages, environment variables, command-line arguments, build caches, or container mounts.

During signing, only the pending list and independent build records are received. D checks appId, version, entry points, permissions, resource details, signerId, and approval documents against A. The check only performs structural verification. Each time a new signature output path is used, the UTC date, approval code, input/output digest, and verify result are recorded.

```bash
: "${MANIFEST:?}" "${SIGNATURE:?}"
"$v" check "$MANIFEST"
shasum -a 256 "$MANIFEST"
# Run the following commands separately after manual comparison.
"$v" sign "$MANIFEST" "$SIGNATURE" < "$key"
shasum -a 256 "$SIGNATURE"
```

Uninstall the encrypted volume after use. Temporary identities do not have private keys backed up; if lost, the access rights will be revoked and the test environment will be recreated. At the end of the batch process, all copies are revoked, and the decryption materials are destroyed according to the temporary volume scheme. Access rights are also canceled. D and A register the timing, scope, exceptions, and evidence. Deleting files does not prove that the copies on the SSD have been cleared. It cannot be confirmed that the objects were disposed of properly during destruction. Only the public keys, policy changes, approvals, and audit digests are archived.

## Rotation and revocation drills

1. **Establishing the baseline.** The test disk equipped with K1 React v1 has been backed up and verified. Each branch starts from the same baseline copy, with the original disk remaining read-only. Additionally, a legitimate v2 of K1 is available for use. The comparison update should be successful. The trust output of the verifier defaults to “installed”, but during testing, the actual previous state must be populated in the host policy copy. The guest establishes its state through actual installation.
2. **Plan for rotation.** Signing process is paused when there are expiration dates, personnel changes, or adjustments to the scope of applications. Repeat the process: replace the K1 directory with K2, perform independent approvals, and ensure that the fingerprints of the old and new versions differ. Use K2 to re-index, sign, and package the v2 with the same ID. First verify the rejection by relying only on the K1 copy. Additionally, keep a backup copy that trusts both public keys, ensuring that verifying K2 does not override the applications installed with K1. Reopen K1 v1 to confirm the original state.
3. **Switching.** Currently, there is no signature inheritance protocol in place. The new K2 package is only applicable in scenarios where there are new test copies, new data disks, and exclusive policies specified by K2. It is not allowed to overwrite the old disk signerId, clear the version records of the old disk, or bypass update checks during uninstallation. The original disk remains offline; any actual data migration will be handled separately. A successful installation cannot be considered as a "no-cost upgrade".
4. **Revocation.** Set the `revoked` flag to `true` for the K1 policy copy, and record the before-and-after digests along with the reasons. After shutdown, update each registered copy using the steps outlined in the manual: writing to debugfs, reading back, performing e2fsck, and verifying the copy integrity. After restarting, verify whether the installation of new drives or updates to existing drives is successful. Isolate offline copies that have not confirmed policy updates. Do not assume that applications installed via installation rejection will be immediately disabled, online broadcasts will be revoked, or policy rollbacks will occur. Record separately whether existing applications can continue to run. Keep copies offline during times when risks are uncontrolled.
5. **Suspected loss or exposure.** Immediately stop signing, isolate the signing host and notify A and S. Record the last trusted time, fingerprint, affected packages and copies. Suspend distribution and preserve redacted audit evidence. Revoke on every disk, review signatures and installations during the suspect period, and rebuild from trusted sources. Never reactivate the old key or restore a backup that trusts it. S can close the incident only after checking every recipient’s acknowledgement, rejection of the old key and successful use of the new key. List unlocated copies as unresolved risks.

### Negative cases and expected results

Modifications to independent policy copies generated from trust should retain the original copy. Placeholders in the example states must be replaced with the actual 64-bit hexadecimal fingerprints. Only the specified factors are changed in each case; use independent report files to execute `"$v" --report "$REPORT" verify "$PACKAGE" "$POLICY"`. A rejection should result in a non-zero exit code, and error codes must be checked. Files that are missing or fail to parse cannot be considered successful. The guest record uses the actual UI for service results; no need to display internal error codes on the interface.

```json
{"installed":{"org.example.review":{"signerId":"<K1指纹>","versionCode":1}}}
```

The above example only shows the installed field, while retaining all of the original keys of the policy.

| Conditions | Input | Expected |
| --- | --- | --- |
| Null trust, scope does not include the target or K1 has been revoked | Legal package of K1 | Specifically UNTRUSTED_SIGNER |
| Only K1 | Same ID as K2 v2 | UNTRUSTED_SIGNER |
| Both keys have been accepted; K1 v1 has been installed. | K2 and ID v2 | SIGNER_MISMATCH |
| Installed K1 v2 | K1 v1 and v2 | Both are VERSION_CONFLICT |
| K1 not revoked and installed as K1 v1 | K1 v2 | Successful |
| New Disk Only, K2 | K2 v2 | Successful |

S also checks the original kit for signing private keys, injected test trust roots, simulated cameras, diagnostic control services and debug listeners. Distinguish public SDK negative fixtures and test public keys from system trust roots. Check boot arguments, service units, live listeners and installed policies. File names alone are insufficient. Provide an evidence index, limitations, blockers and an explicit signed decision.
