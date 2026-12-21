# Contributing to PhiLia093

Thank you for contributing to PhiLia093 (evolved from Edera Sprout, Apache-2.0; see [NOTICE](NOTICE)). Please follow the guidelines below so reviews, CI, and releases remain smooth and auditable.

## Before Contributing

1. Read our [Code of Conduct](CODE_OF_CONDUCT.md) and [Governance](GOVERNANCE.md).
2. Search existing issues and pull requests to avoid duplicate work.
3. For security vulnerabilities, **do not** open a public issue — follow our [Security Policy](SECURITY.md).
4. See the public roadmap in [Project V2 #1](https://github.com/users/tyler274/projects/1) and tracking issue `#3`.

## Developer Certificate of Origin (DCO 1.1)

Every commit **must** include a DCO 1.1 `Signed-off-by:` trailer certifying that you have the right to submit the work under the project's Apache-2.0 license:

```text
Signed-off-by: Your Name <you@example.com>
```

Enable the repository hooks and commit with `-s`:

```bash
./hack/install-git-hooks.sh
git commit -s -m "feat(boot): short imperative summary"
```

Both `.githooks/commit-msg` (locally) and `.github/workflows/dco.yml` (in CI) fail closed if any commit in a pull request is missing a valid `Signed-off-by:` trailer.

## Optional Commit Signing (Bitwarden SSH Agent)

Signed commits are encouraged for maintainers and contributors:

```bash
git config --global gpg.format ssh
git config --global user.signingkey "ssh-ed25519 <YOUR_PUBLIC_KEY>"
git config --global gpg.ssh.program /usr/bin/ssh-keygen
git config --global commit.gpgsign true
```

When using the Bitwarden SSH Agent, export `SSH_AUTH_SOCK` to your Bitwarden socket and never commit private keys or signing secrets to the repository.

## Commits, Versioning, and Pull Requests

- Follow **Conventional Commits** (`feat(scope): ...`, `fix(scope): ...`, `docs(scope): ...`, `refactor(scope): ...`).
- Crate releases follow **Semantic Versioning 2.0.0**, validated by `scripts/check-semver.py` and `.github/workflows/semver-check.yml`.
- Do not mix unrelated dependency bumps or breaking changes into a feature PR; mark breaking changes with `!` or a `BREAKING CHANGE:` footer.
- All changes enter `main` via pull request with passing CI checks (`rustfmt`, dual-arch UEFI build/clippy, unit tests, OVMF Secure Boot + `swtpm`, Kani, Miri, `zizmor`, `dco`, `semver-check`, and `traceability`).
- Link the relevant public GitHub tracking issue (`Refs #NN`) in your PR body.
- Run [Development Guide](DEVELOPMENT.md) checks locally before pushing:

```bash
cargo fmt --all -- --check
cargo build --target x86_64-unknown-uefi && cargo build --target aarch64-unknown-uefi
cargo clippy --target x86_64-unknown-uefi -- -D warnings
cargo clippy --target aarch64-unknown-uefi -- -D warnings
RUSTDOCFLAGS="-D warnings -D rustdoc::broken_intra_doc_links" cargo doc --no-deps --locked -p philia093 --target x86_64-unknown-uefi
```

## Upstream Attribution

PhiLia093 preserves Edera Sprout's Apache-2.0 copyright and license terms in [LICENSE](LICENSE) and [NOTICE](NOTICE). Please keep existing attribution notices intact when modifying derived code.
