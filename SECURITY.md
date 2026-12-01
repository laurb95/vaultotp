# Security policy

VaultOTP stores second-factor secrets, so we treat security reports as the
highest priority.

## Reporting a vulnerability

- **Do not open a public issue.** Use GitHub's private
  [security advisory](../../security/advisories/new) for this repository, or
  email **contact@bbutech.ro** with the subject `VaultOTP security`.
- Include the affected version or commit, steps to reproduce, and impact.
- We acknowledge reports within 72 hours and aim to ship a fix for critical
  issues within 7 days. We credit reporters who want it.
- Please give us reasonable time to fix before public disclosure, and do not
  access other users' data or degrade the public instance (otp.bbutech.ro)
  while testing; run your own instance instead (see README).

## Scope

In scope: the server (`server/`), the browser client (`client/`, including the
password manager), the cryptographic design, and the deployment files in
`deploy/`. The latest internal review and pentest: `docs/SECURITY_REVIEW.md`.

Known, documented limitations (not vulnerabilities, see README "Threat model"):
a malicious server operator serving modified JavaScript; malware on an
unlocked device; rollback of ciphertexts by whoever controls the database.

## Supported versions

Only the latest release receives security fixes.
