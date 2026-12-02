# How VaultOTP's security is tested

[Română](SECURITY_TESTING.ro.md)

A summary for users: what kind of checks run, and how often. On purpose, it does not
go into technical detail about attacks.

## In short

- Every code change automatically goes through **more than 130 automated tests**
  (unit, API and security) and **4 end-to-end suites** run in a real Chrome browser with
  a simulated passkey.
- Every published version is built, tested and **signed** automatically; a version
  that does not pass every test cannot be published.
- Besides the automated tests, the application went through a **white-box penetration
  test** (with access to the code). Every issue found was fixed and received tests that
  stop it from coming back.

## What the tests cover

| Area | What we check, briefly |
|---|---|
| Encryption | That data is encrypted in the browser with standard algorithms, that the server never receives the master password or plaintext data, and that altered data is rejected |
| Sign-in | That only valid passkeys with user verification open the account, and that sessions expire correctly |
| Account separation | That no account can read, change or delete another account's data |
| Sensitive actions | That important operations require a recent passkey confirmation |
| Browser attacks | That the page cannot be hijacked through user-supplied content, other websites or framing |
| Data integrity | That an old or altered copy of the vault served by the server is detected |
| Code integrity | That any change to the served code is detected by the command-line verifier and the browser extension |
| Limits and abuse | That free-plan limits and rate limits cannot be bypassed |
| Stored data | That no plaintext remains in the database or in the browser |
| Dependencies | That the libraries used have no known vulnerabilities (automatic check on every build) |

## What they do not cover

Tests cannot protect a device that is already compromised (for example by a key
logger), and they do not replace an independent external audit. The remaining risks
are described openly in the user guide and the project documentation.

## Reporting a security issue

Write to [contact@bbutech.ro](mailto:contact@bbutech.ro) (see also
[SECURITY.md](../SECURITY.md)). Please do not publish details before we can fix it.
