# Governance

PhiLia093 is an independent, Apache-2.0 licensed UEFI bootloader project evolved from Edera Sprout. Original Edera copyright and license notices are preserved in [LICENSE](LICENSE) and [NOTICE](NOTICE).

## Maintainers

- Project lead and repository owner: **@tyler274**

See [.github/CODEOWNERS](.github/CODEOWNERS) for default review ownership.

## Decision-Making

1. Routine bug fixes, documentation updates, and focused features are proposed through pull requests linked to a tracking issue (for example, `Refs #3` and Project V2 #1).
2. Breaking ABI, handoff-contract, or Secure Boot policy changes require a written design summary in the tracking issue, updated formal/unit verification, and explicit maintainer approval before merging.
3. Security posture regressions (weakening `#![forbid(unsafe_code)]`, removing signature verification, or bypassing TPM2 PCR / `.vdb` checks) are fail-closed rejections.

## Releases & Supply Chain

- All changes land on `main` through pull requests with passing CI and DCO 1.1 sign-off (`git commit -s`).
- Releases follow **Semantic Versioning 2.0.0** and are published to crates.io from signed tags via `.github/workflows/release-publish.yml` using GitHub Actions OIDC Trusted Publishing (`environment: crates-io`, Trusted Publisher `#47350`).
- Upstream synchronization from `edera-dev/sprout` is tracked read-only via `.github/workflows/upstream-sync.yml`.

## Code of Conduct

All contributors and maintainers are expected to follow [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md).
