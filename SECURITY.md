# Security Policy

## Supported Versions

Security fixes target the latest commit on `main` and the latest tagged release of `PhiLia093` (`philia093` crate).

## Reporting Security Issues

We take security bugs in PhiLia093 seriously (especially Secure Boot enforcement, SBAT/`.vdb` revocation checks, TPM2 PCR measurements, `EFI_RNG_PROTOCOL` seed handling, and memory safety).

Please **do not** disclose security vulnerabilities in public issues or pull requests.

To report a vulnerability privately:

- Use GitHub Security Advisories: [**Report a Vulnerability**](https://github.com/tyler274/PhiLia093/security/advisories/new).

If a vulnerability also affects upstream **Edera Sprout**, please coordinate disclosure with upstream via [edera-dev/sprout Security Advisories](https://github.com/edera-dev/sprout/security/advisories/new) or `security@edera.dev`.

## Response Process

The maintainer (`@tyler274`) will acknowledge reports, assess impact and affected versions, prepare a fix and regression test, and coordinate disclosure once a patched release is available.
