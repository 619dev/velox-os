# 0.5 independent verification and release approvals

[中文](../../05-m7/review.md) · [Review kit](../05-review/README.md)

All signatures are pending. Each reviewer records their identity, date, host and image versions, trusted digest source, observations, deviations, redacted evidence paths and decision. Use fresh temporary identities. Exclude private keys and logs containing phone information.

- [ ] Independent developer verifies every asset in a clean directory using the [offline guide](../05-m7-offline.md), repeats boot, backup and restore, SDK builds and app installation.
- [ ] Tester separates normal, diagnostic and phone runs. Check contract vectors, fault isolation, zero delivery before consent, legacy data and sustained load.
- [ ] Permission reviewer checks source identity, denial, app isolation, revocation, locking, device exit, cleanup and absence of diagnostic entry points in normal builds.
- [ ] Key reviewer checks generation, custody, rotation, revocation, rejection of old keys and rollback. Check distributed files for test private keys.
- [ ] Maintainer reviews licenses, source availability, failures and residual risks and issues a separate freeze decision.
- [ ] Release owner verifies final commit, signatures, asset digests and rollback before separately approving tagging and publication. Stop and retest any material discrepancy.
