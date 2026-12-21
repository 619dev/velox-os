# VAPP package specification

[中文](../vapp.md) · [Documentation](README.md)

[Home](../../README.en.md) · [System architecture](architecture.md) · [SDK](sdk.md) · [UI guidelines](ui.md)

Draft 0.1 · formatVersion 1 · For use in API level 1. The following is the initial set of interoperability candidates. Before official deployment, it is necessary to complete independent interoperability tests, key management reviews, and repeatable signature testing vectors. [M3](03-m3.md) provides controlled test vectors and results of independent package verification. [M4](03-m4.md) offers implementations for development domain installation, upgrades, trial runs, uninstallation, and persistent disk recovery. Formal key management still requires review.

## 1. Container and resources

The file extension is .vapp. Neither the extension, source of download, ZIP annotation, nor the icon before installation can serve as identifiers. The installer fixes the input file in read-only mode, and both verification and installation use the same content.

| Item | Requirements for Format 1 |
| --- | --- |
| Container | Single ZIP file. Only Store or Deflate methods are allowed. ZIP64, encryption, data descriptors, additional fields, comments, leading and trailing data are not supported. |
| Metadata | One copy of the root manifest.json file and one copy of the signature.ed25519 file, both stored in the "Store" directory. All other files are located in the "app/" directory. |
| Path | Relative path, using positive and negative slashes. Each segment can contain 1 to 64 characters: ASCII letters, numbers, dots, underscores, or hyphens. Total length limit: 240 bytes. Maximum number of segments: 16 |
| File Type | Only ordinary files are supported; directory entries are not allowed. Links, special files, absolute paths, empty segments, single and double dots, backslashes, drive letters, and NUL characters are prohibited. |
| Consistency | The paths, flags, methods, sizes of local directories and central directories must be consistent with the CRC value. Duplicates are rejected; conflicts due to ASCII case sensitivity are ignored. Files and directories with the same name, overlapping intervals, and unindexed entries are also ignored. |
| Count and size | Container up to 128 MiB with at most 4096 entries including metadata. Manifest up to 1 MiB, individual payload up to 32 MiB and total uncompressed payload up to 256 MiB. |
| Unzip | Count items individually and in total based on the actual output. Stop immediately if the limit is exceeded. The actual length, CRC code, and digest must all match. Do not recursively expand the payload. |

The path is matched exactly as it is, without any URL decoding or automatic renaming. When the host resolves a URL, it first rejects any encoded path separators and out-of-bounds segments, and then retrieves resources based on the index list. It is forbidden to apply the permissions, ownership, or timestamp attributes from the ZIP file directly to the installation directory.

## 2. Manifest

The list is a UTF-8 JSON object that adheres to [RFC 8259](https://www.rfc-editor.org/rfc/rfc8259.html). It contains no Byte Order Mark (BOM). Duplicate keys, invalid Unicode characters, and nesting deeper than 16 levels are strictly prohibited. All fields in the following table are required. Format 1 disallows unknown fields and null values. Integers must be decimal non-negative numbers; decimals and exponents are not allowed. String representations are based on Unicode scalars. Control characters and bidirectional escape sequences are also prohibited.

| Field | Type and Range | Semantic Meaning |
| --- | --- | --- |
| formatVersion | Integer 1 | Unsupported formats are rejected before installation |
| appId | 3 to 128 bytes string | Should contain at least two segments of reverse domain names, separated by dots. Each segment should start with a lowercase letter, and subsequent characters should be lowercase letters and numbers only. This value cannot be changed after registration. |
| name | 1 to 48 characters | Application display name. No blanks allowed at the beginning or end; does not serve as an identity credential. |
| versionCode | Integer between 1 and 2147483647 | Unique version number used for upgrade sorting |
| versionName | 1–32 characters | Visible to users; does not affect sorting |
| minApi, targetApi | Positive integers, each by one | The minimum operating level and the target behavior level. Both values must be within the system's supported range, and the first value must not be greater than the second. In the initial version, both values are set to 1. |
| signerId | 64 lowercase hexadecimal characters | 32-byte SHA-256 digest of the published public key |
| entry | Specified Path String | Local HTML File in Index, serves as the unique entry point |
| icon | Standard path string | 512 × 512 pixels large PNG image in index format. Size is verified after decoding, and the image is cropped into square shapes for safe use |
| permissions | Non-repeating string array | Level 1 only accepts camera.capture and files.pick. If not required, an empty array can be passed |
| origins | Array | Level 1 must be empty; external network access is prohibited. Future extensions require version negotiation |
| resources | Array of 2 to 4094 objects | ASCII bytes sorted by path. Exact coverage of all payloads, no lists or signatures included |

Each resource object contains only path, size, sha256 and mediaType. The size field counts uncompressed bytes. The sha256 field holds the SHA-256 digest of the raw uncompressed file as exactly 64 lowercase hexadecimal characters. Use the exact mediaType strings below without parameters. The host disables content sniffing and rejects mismatched extensions and requests outside the manifest.

| Extension | mediaType |
| --- | --- |
| .html, .css | text/html, text/css |
| .js, .mjs | text/javascript |
| .json, .wasm | application/json, application/wasm |
| .png, .jpg, .jpeg, .webp | image/png, image/jpeg, image/jpeg, image/webp |
| .woff2 | font/woff2 |

The text resources use UTF-8 encoding. The initial version does not support scripts that are executed after downloading, native dynamic libraries, installation scripts, or automatic background processes. The signature cannot replace the content security policy at runtime.

## 3. Signatures and trust

- Uses pure Ed25519 as specified in [RFC 8032](https://www.rfc-editor.org/rfc/rfc8032.html). The signature input must be exactly the same as the uncompressed manifest.json file, including all whitespace and line endings. No re-serialization, Unicode normalization, or additional pre-hashing is performed. The signature.ed25519 is a 64-byte original signature, without any text encoding.
- The manifest and signature itself is not included in the resource array. The signature is indirectly covered by the resource summary. The order of ZIP compression is not part of the signature process; the container structure must be verified independently. The overall SHA-256 hash of the distribution file can be used for download verification, but it cannot replace the release signature.
- The platform trust library is updated and maintained by the trusted system. It records the published public key, allowed appId, purpose, and revocation status. The public key can be found using signerId. After reviewing the digest, authorization scope, and revocation status, the signature can be verified. No trust root should be introduced within the package. Offline, the revocation status can only be determined based on the locally installed trust library.
- For the first installation, bind the appId with the signature identity. Upgrades must involve the same identity, and the versionCode should be incremented strictly. Format 1 does not support automatic key replacement. Keys that have been revoked cannot be used to install new applications, upgrade existing ones, or restart related applications. User data will be retained, along with methods for exporting the system state.
- The development mode must be explicitly enabled by the device owner, and the test public key and application identifier must be registered separately. The development package displays a persistent identifier; it cannot be replaced with the official package, nor can its data be accessed. Once the development mode is turned off, the development instance stops running, and it cannot be restarted again. The application key must not be used to sign the system image.

## 4. Installation and update transactions

| Stage | Controls | Failures or Restarts |
| --- | --- | --- |
| Pre-review | Fix the input, check the container, inventory structure, and resource limits. Then perform authentication, verify identity, and proceed with API. | No persistent changes, refuse unauthorized display content. |
| Temporary storage | Verify the space; stream-based decompression to a private temporary directory. Perform checks for each item. After saving to disk, it becomes read-only. | Delete inactive temporary contents; continue running with the old version. |
| Confirm | The system displays information about the application's identity, version, capacity, and permissions. Users are asked to make a choice. | Canceling the operation does not affect the existing package. Confirming the installation will not grant any runtime permissions, such as camera access. |
| Preparation | Serialize the appId, re-check trust and version information, stop the old instances and revoke sessions. Record the original pointers and create a consistent data snapshot. | Terminate the operation if the snapshot or remaining space is insufficient, and restore the old version to make it available again. |
| Trial Operation | The atomic switch to the effective version is performed by the system on isolated data copies. Supported migration and entry loading checks are carried out. User writing and external side effects are prohibited. | Old pointers and snapshots are restored immediately after installation. New bindings and temporary data are cleared in case of initial installation failures. |
| Submission | Persistently valid version, data references, changes in authorization, and submission markers are retained, allowing for further interaction. | Once submitted, cleanup is completed; no duplicate migrations are performed. Restoring old snapshots to overwrite new data is prohibited. |

The installer will occupy the reserved input space, extract the directory, create data copies, and reserve space for transaction logs. All writes will still require processing of the occupied space. The initial installation does not involve any old instances or snapshots. The trial run is only used to verify that local entry loading and bridging procedures are completed correctly; it does not execute any migration scripts, and therefore does not indicate that the business functions are correct. Upgrades involving incompatible application data structures are prohibited until a migration protocol has been defined.

Mutual exclusion occurs during the installation, update, and uninstallation of the same appId. The ability to update or delete is immediately disabled; any new features must be confirmed separately before use. When a user uninstalls the application, it is confirmed that private data and cache will be cleared. The instance is stopped, authorization is revoked, private data and packages are deleted, and then the identity binding is released. Files exported by the user remain retained. Cleaning processes continue after interruption; re-installation with the same name is prohibited until the cleaning is complete.

## 5. Result codes and interoperability examples

The installation result code is independent of SDK invocation errors. The system displays localized instructions. Diagnostic records only retain stages, codes, and associated identifiers.

| Input or Operation | Expected Result |
| --- | --- |
| Received note package, identifier org.example.notes, version number 1, entry point app/index.html, icon app/icon.png. Only declaration camera.capture is required. | Installation successful. No camera license has been obtained yet. Only requests for permission are made during the first photo-taking by the user. |
| Only change the line breaks at the end of the list and keep the original signature | BAD_SIGNATURE |
| The list and signature remain unchanged. Only the script bytes are changed, and the ZIP checksum is recalculated. | RESOURCE_MISMATCH |
| Path conflicts, duplicate JSON keys, missing indexes | They are respectively BAD_CONTAINER, BAD_MANIFEST, and RESOURCE_MISMATCH. |
| Size or count exactly at the limit compared with one unit over | Continue at the limit if all other checks pass. Return LIMIT_EXCEEDED above it. |
| Unregistered or revoked key, or an already bound app switching to another trusted key | UNTRUSTED_SIGNER and SIGNER_MISMATCH respectively |
| Reinstalling the same version, overwriting a lower version, or targeting an API that is no longer supported | The first two are VERSION_CONFLICT, while the latter is UNSUPPORTED_API |
| Updated to version 2, added files.pick. Power off before trial operation. | Rebooted to version 1. The original notes are still available for reading. No new permissions have been granted. |
| Space ran out, user cancelled, trial operation failed | Corresponding values: NO_SPACE, CANCELLED, ACTIVATION_FAILED |

The [fixed test vectors](../../tools/03-m3/vectors) include the original list, resource digests, public keys, signatures, overall package digests, and two negative examples. These are intended solely for protocol testing purposes. Do not use these test public keys as official trusted roots. Key rotation, network source policies, and custom data migration across versions are still under development.
