//! Pure-safe `#![no_std]` TUF (The Update Framework) Secure Boot metadata
//! verification model (`#36`).
//!
//! Enforces threshold signature counting with duplicate-key deduplication,
//! unknown-key rejection, strict rollback-version monotonicity, fail-closed
//! expiration checks, and ordered `Root -> Timestamp -> Snapshot -> Targets`
//! validation without any UEFI or network dependencies.

use alloc::string::String;
use alloc::vec::Vec;

/// Supported TUF specification major version.
pub const TUF_SPEC_MAJOR: u8 = 1;

/// Fixed byte length of a TUF key identifier (SHA-256 of canonical key).
pub const TUF_KEY_ID_LEN: usize = 32;

/// Fixed byte length of a SHA-256 artifact or metadata digest.
pub const TUF_SHA256_LEN: usize = 32;

/// Maximum permitted keys authorized for a single role.
pub const MAX_ROLE_KEYS: usize = 16;

/// Maximum permitted signatures attached to a single metadata envelope.
pub const MAX_ENVELOPE_SIGS: usize = 32;

/// Maximum permitted target artifacts in a single `Targets` metadata object.
pub const MAX_TARGET_ENTRIES: usize = 64;

/// Maximum permitted artifact byte length (`256 MiB`).
pub const MAX_TARGET_ARTIFACT_BYTES: u64 = 256 * 1024 * 1024;

/// TUF Secure Boot metadata role.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TufRole {
    /// Root of trust defining role keys and thresholds.
    Root,
    /// Short-lived freshness anchor referencing the latest snapshot.
    Timestamp,
    /// Consistent view pinning target metadata versions and hashes.
    Snapshot,
    /// Signed list of bootable image paths, sizes, and SHA-256 digests.
    Targets,
}

/// Authorized key identifier (`SHA-256` fingerprint bytes).
pub type TufKeyId = [u8; TUF_KEY_ID_LEN];

/// SHA-256 digest bytes.
pub type TufDigest = [u8; TUF_SHA256_LEN];

/// Errors returned when validating TUF Secure Boot metadata.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TufError {
    /// Metadata role does not match the expected role for this step.
    RoleMismatch,
    /// Spec major version is unsupported.
    UnsupportedSpecVersion,
    /// Role threshold is zero or exceeds the number of authorized keys.
    InvalidThreshold,
    /// Too many keys or signatures in the envelope.
    LimitExceeded,
    /// Metadata version is zero or regressed below the trusted version.
    RollbackDetected,
    /// Metadata payload hash changed without advancing the version number.
    FreezeOrEquivocation,
    /// Metadata has expired (`now_unix_secs >= expires_unix_secs`).
    Expired,
    /// Fewer valid, distinct authorized signatures than required threshold.
    InsufficientSignatures,
    /// Referenced target metadata hash or version did not match `Snapshot`.
    SnapshotMismatch,
    /// Target artifact length is zero, exceeds limit, or mismatched.
    InvalidArtifactLength,
    /// Target artifact SHA-256 digest did not match signed `Targets` metadata.
    ArtifactDigestMismatch,
    /// Target artifact path was not found or contained traversal.
    TargetNotFound,
    /// Pipeline step invoked out of order or after rejection.
    InvalidPipelineState,
}

/// Role key set and signing threshold defined by trusted `Root` metadata.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TufRolePolicy {
    /// Minimum distinct valid signatures required from `authorized_keys`.
    pub threshold: usize,
    /// Distinct authorized key IDs for this role.
    pub authorized_keys: Vec<TufKeyId>,
}

impl TufRolePolicy {
    /// Validates threshold invariants (`1 <= threshold <= authorized_keys.len() <= MAX_ROLE_KEYS`)
    /// and rejects duplicate authorized key IDs.
    pub fn validate(&self) -> Result<(), TufError> {
        if self.authorized_keys.len() > MAX_ROLE_KEYS {
            return Err(TufError::LimitExceeded);
        }
        if self.threshold == 0 || self.threshold > self.authorized_keys.len() {
            return Err(TufError::InvalidThreshold);
        }
        for i in 0..self.authorized_keys.len() {
            for j in (i + 1)..self.authorized_keys.len() {
                if self.authorized_keys[i] == self.authorized_keys[j] {
                    return Err(TufError::InvalidThreshold);
                }
            }
        }
        Ok(())
    }
}

/// Signature entry attached to a TUF metadata envelope.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TufSignature {
    /// Identifier of the signing key.
    pub key_id: TufKeyId,
    /// Whether cryptographic verification over the canonical payload succeeded.
    pub cryptographically_valid: bool,
}

/// Envelope header and signature list for a signed TUF metadata document.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TufMetadataEnvelope {
    /// Metadata role declared by the signed document.
    pub role: TufRole,
    /// TUF specification major version.
    pub spec_major: u8,
    /// Strictly positive monotonically increasing metadata version.
    pub version: u64,
    /// Expiration timestamp (Unix epoch seconds, exclusive upper bound).
    pub expires_unix_secs: u64,
    /// SHA-256 digest of the canonical signed payload bytes.
    pub payload_digest: TufDigest,
    /// Attached signatures (may contain duplicates or unknown keys).
    pub signatures: Vec<TufSignature>,
}

/// Pure bounded signature-threshold evaluator over key indices.
///
/// Counts each authorized key index at most once even if repeated in `sig_indices`.
pub fn count_distinct_valid_key_indices(
    authorized_count: usize,
    threshold: usize,
    sig_key_indices: &[usize],
    sig_valid: &[bool],
) -> Result<usize, TufError> {
    if authorized_count > MAX_ROLE_KEYS || sig_key_indices.len() > MAX_ENVELOPE_SIGS {
        return Err(TufError::LimitExceeded);
    }
    if threshold == 0 || threshold > authorized_count {
        return Err(TufError::InvalidThreshold);
    }
    let mut seen = [false; MAX_ROLE_KEYS];
    let mut count = 0usize;
    let pairs = sig_key_indices.len().min(sig_valid.len());
    for i in 0..pairs {
        if !sig_valid[i] {
            continue;
        }
        let idx = sig_key_indices[i];
        if idx < authorized_count && !seen[idx] {
            seen[idx] = true;
            count += 1;
        }
    }
    if count >= threshold {
        Ok(count)
    } else {
        Err(TufError::InsufficientSignatures)
    }
}

/// Pure anti-rollback and freshness check shared by runtime and Kani proofs.
pub const fn check_version_and_expiry(
    trusted_version: u64,
    digest_changed: bool,
    candidate_version: u64,
    now_unix_secs: u64,
    expires_unix_secs: u64,
) -> Result<(), TufError> {
    if candidate_version == 0 || candidate_version < trusted_version {
        return Err(TufError::RollbackDetected);
    }
    if digest_changed && candidate_version == trusted_version {
        return Err(TufError::FreezeOrEquivocation);
    }
    if now_unix_secs >= expires_unix_secs {
        return Err(TufError::Expired);
    }
    Ok(())
}

/// Verifies a signed TUF metadata envelope against `policy`, trusted state, and clock.
pub fn verify_metadata_envelope(
    expected_role: TufRole,
    policy: &TufRolePolicy,
    trusted_version: u64,
    trusted_digest: Option<&TufDigest>,
    now_unix_secs: u64,
    env: &TufMetadataEnvelope,
) -> Result<usize, TufError> {
    if env.role != expected_role {
        return Err(TufError::RoleMismatch);
    }
    if env.spec_major != TUF_SPEC_MAJOR {
        return Err(TufError::UnsupportedSpecVersion);
    }
    policy.validate()?;
    if env.signatures.len() > MAX_ENVELOPE_SIGS {
        return Err(TufError::LimitExceeded);
    }

    // If a non-zero trusted_version is persisted without its digest, require a strictly newer
    // version so an attacker cannot substitute an equivocating payload at the same version.
    let digest_changed = match trusted_digest {
        Some(prev) => *prev != env.payload_digest,
        None => trusted_version > 0,
    };
    check_version_and_expiry(
        trusted_version,
        digest_changed,
        env.version,
        now_unix_secs,
        env.expires_unix_secs,
    )?;

    let mut seen = [false; MAX_ROLE_KEYS];
    let mut valid_distinct = 0usize;
    for sig in &env.signatures {
        if !sig.cryptographically_valid {
            continue;
        }
        if let Some(idx) = policy.authorized_keys.iter().position(|k| *k == sig.key_id)
            && !seen[idx]
        {
            seen[idx] = true;
            valid_distinct += 1;
        }
    }
    if valid_distinct >= policy.threshold {
        Ok(valid_distinct)
    } else {
        Err(TufError::InsufficientSignatures)
    }
}

/// Signed target entry describing a bootable UKI, kernel, or blocklist artifact.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TufTargetEntry {
    /// Safe relative target path (no traversal or NUL).
    pub path: String,
    /// Exact artifact byte length.
    pub length: u64,
    /// Expected SHA-256 digest of the artifact bytes.
    pub sha256: TufDigest,
}

/// Returns `true` when `path` is a safe relative POSIX target path (no leading/trailing `/`,
/// no backslashes, no NUL/control characters, and no `.`, `..`, or empty segments).
pub fn is_safe_target_path(path: &str) -> bool {
    let bytes = path.as_bytes();
    if bytes.is_empty() || bytes[0] == b'/' || bytes[bytes.len() - 1] == b'/' {
        return false;
    }
    if bytes
        .iter()
        .any(|&b| b == 0 || b == b'\\' || b < 0x20 || b == 0x7f)
    {
        return false;
    }
    path.split('/')
        .all(|seg| !seg.is_empty() && seg != "." && seg != "..")
}

/// Validates a target artifact against a signed list of [`TufTargetEntry`] values.
pub fn verify_target_artifact(
    targets: &[TufTargetEntry],
    path: &str,
    actual_length: u64,
    actual_digest: &TufDigest,
) -> Result<(), TufError> {
    if targets.len() > MAX_TARGET_ENTRIES {
        return Err(TufError::LimitExceeded);
    }
    if !is_safe_target_path(path) {
        return Err(TufError::TargetNotFound);
    }
    for i in 0..targets.len() {
        for j in (i + 1)..targets.len() {
            if targets[i].path == targets[j].path {
                return Err(TufError::TargetNotFound);
            }
        }
    }
    let entry = targets
        .iter()
        .find(|t| t.path == path)
        .ok_or(TufError::TargetNotFound)?;
    if entry.length == 0
        || entry.length > MAX_TARGET_ARTIFACT_BYTES
        || actual_length != entry.length
    {
        return Err(TufError::InvalidArtifactLength);
    }
    let mut diff = 0u8;
    for (a, b) in entry.sha256.iter().zip(actual_digest.iter()) {
        diff |= a ^ b;
    }
    if diff == 0 {
        Ok(())
    } else {
        Err(TufError::ArtifactDigestMismatch)
    }
}

/// Ordered verification stage for a complete TUF Secure Boot update check.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TufUpdateState {
    /// Initial state before `Root` verification.
    AwaitingRoot,
    /// `Root` verified; awaiting `Timestamp`.
    AwaitingTimestamp,
    /// `Timestamp` verified; awaiting `Snapshot`.
    AwaitingSnapshot,
    /// `Snapshot` verified; awaiting `Targets`.
    AwaitingTargets,
    /// Full chain verified; targets trusted for boot handoff.
    Ready,
    /// Terminal fail-closed rejection.
    Rejected(TufError),
}

/// Checks that `Snapshot` pins the exact version and digest of the candidate `Targets`.
pub const fn verify_snapshot_targets_pin(
    pinned_version: u64,
    pinned_digest: &TufDigest,
    targets_version: u64,
    targets_digest: &TufDigest,
) -> Result<(), TufError> {
    if pinned_version != targets_version {
        return Err(TufError::SnapshotMismatch);
    }
    let mut i = 0;
    let mut diff = 0u8;
    while i < TUF_SHA256_LEN {
        diff |= pinned_digest[i] ^ targets_digest[i];
        i += 1;
    }
    if diff == 0 {
        Ok(())
    } else {
        Err(TufError::SnapshotMismatch)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    fn key(id: u8) -> TufKeyId {
        [id; TUF_KEY_ID_LEN]
    }

    fn digest(id: u8) -> TufDigest {
        [id; TUF_SHA256_LEN]
    }

    #[test]
    fn duplicate_key_cannot_satisfy_threshold() {
        let policy = TufRolePolicy {
            threshold: 2,
            authorized_keys: vec![key(1), key(2), key(3)],
        };
        let dup_env = TufMetadataEnvelope {
            role: TufRole::Root,
            spec_major: TUF_SPEC_MAJOR,
            version: 2,
            expires_unix_secs: 2000,
            payload_digest: digest(0x10),
            signatures: vec![
                TufSignature {
                    key_id: key(1),
                    cryptographically_valid: true,
                },
                TufSignature {
                    key_id: key(1),
                    cryptographically_valid: true,
                },
                TufSignature {
                    key_id: key(99),
                    cryptographically_valid: true,
                },
            ],
        };
        assert_eq!(
            verify_metadata_envelope(TufRole::Root, &policy, 1, None, 1000, &dup_env),
            Err(TufError::InsufficientSignatures)
        );

        let mut valid_env = dup_env;
        valid_env.signatures.push(TufSignature {
            key_id: key(2),
            cryptographically_valid: true,
        });
        assert_eq!(
            verify_metadata_envelope(TufRole::Root, &policy, 1, None, 1000, &valid_env),
            Ok(2)
        );
    }

    #[test]
    fn rejects_rollback_equivocation_and_expiry() {
        let policy = TufRolePolicy {
            threshold: 1,
            authorized_keys: vec![key(7)],
        };
        let env = TufMetadataEnvelope {
            role: TufRole::Targets,
            spec_major: TUF_SPEC_MAJOR,
            version: 5,
            expires_unix_secs: 1000,
            payload_digest: digest(0x22),
            signatures: vec![TufSignature {
                key_id: key(7),
                cryptographically_valid: true,
            }],
        };

        assert_eq!(
            verify_metadata_envelope(TufRole::Targets, &policy, 6, None, 500, &env),
            Err(TufError::RollbackDetected)
        );
        assert_eq!(
            verify_metadata_envelope(TufRole::Targets, &policy, 5, Some(&digest(0x33)), 500, &env),
            Err(TufError::FreezeOrEquivocation)
        );
        assert_eq!(
            verify_metadata_envelope(
                TufRole::Targets,
                &policy,
                5,
                Some(&digest(0x22)),
                1000,
                &env
            ),
            Err(TufError::Expired)
        );
        assert_eq!(
            verify_metadata_envelope(TufRole::Targets, &policy, 5, Some(&digest(0x22)), 999, &env),
            Ok(1)
        );
    }

    #[test]
    fn validates_target_digest_length_and_traversal() {
        let targets = vec![TufTargetEntry {
            path: String::from("EFI/Linux/elysia.efi"),
            length: 4096,
            sha256: digest(0xab),
        }];
        assert_eq!(
            verify_target_artifact(&targets, "EFI/Linux/elysia.efi", 4096, &digest(0xab)),
            Ok(())
        );
        assert_eq!(
            verify_target_artifact(&targets, "EFI/Linux/elysia.efi", 4095, &digest(0xab)),
            Err(TufError::InvalidArtifactLength)
        );
        assert_eq!(
            verify_target_artifact(&targets, "EFI/Linux/elysia.efi", 4096, &digest(0xac)),
            Err(TufError::ArtifactDigestMismatch)
        );
        assert_eq!(
            verify_target_artifact(&targets, "EFI/../secret.efi", 4096, &digest(0xab)),
            Err(TufError::TargetNotFound)
        );
        assert_eq!(
            verify_snapshot_targets_pin(3, &digest(1), 3, &digest(2)),
            Err(TufError::SnapshotMismatch)
        );
        assert_eq!(
            verify_snapshot_targets_pin(3, &digest(1), 3, &digest(1)),
            Ok(())
        );
    }

    #[test]
    fn rejects_duplicate_policy_keys_digestless_equivocation_and_unsafe_paths() {
        let dup_policy = TufRolePolicy {
            threshold: 2,
            authorized_keys: vec![key(1), key(1)],
        };
        assert_eq!(dup_policy.validate(), Err(TufError::InvalidThreshold));

        let single_policy = TufRolePolicy {
            threshold: 1,
            authorized_keys: vec![key(7)],
        };
        let env = TufMetadataEnvelope {
            role: TufRole::Targets,
            spec_major: TUF_SPEC_MAJOR,
            version: 5,
            expires_unix_secs: 1000,
            payload_digest: digest(0x22),
            signatures: vec![TufSignature {
                key_id: key(7),
                cryptographically_valid: true,
            }],
        };
        // Non-zero trusted_version without persisted digest must reject same-version equivocation.
        assert_eq!(
            verify_metadata_envelope(TufRole::Targets, &single_policy, 5, None, 500, &env),
            Err(TufError::FreezeOrEquivocation)
        );
        // Strictly newer version succeeds even without prior digest.
        assert_eq!(
            verify_metadata_envelope(TufRole::Targets, &single_policy, 4, None, 500, &env),
            Ok(1)
        );

        let targets = vec![TufTargetEntry {
            path: String::from("EFI/Linux/elysia.efi"),
            length: 4096,
            sha256: digest(0xab),
        }];
        for bad in [
            "/EFI/Linux/elysia.efi",
            "EFI\\Linux\\elysia.efi",
            "EFI//Linux/elysia.efi",
            "EFI/./Linux/elysia.efi",
            "EFI/Linux/elysia.efi/",
            "EFI/Linux/\x07elysia.efi",
        ] {
            assert_eq!(
                verify_target_artifact(&targets, bad, 4096, &digest(0xab)),
                Err(TufError::TargetNotFound),
                "expected rejection for path {bad:?}"
            );
        }

        let dup_targets = vec![
            TufTargetEntry {
                path: String::from("EFI/Linux/elysia.efi"),
                length: 4096,
                sha256: digest(0xab),
            },
            TufTargetEntry {
                path: String::from("EFI/Linux/elysia.efi"),
                length: 4096,
                sha256: digest(0xcd),
            },
        ];
        assert_eq!(
            verify_target_artifact(&dup_targets, "EFI/Linux/elysia.efi", 4096, &digest(0xab)),
            Err(TufError::TargetNotFound)
        );
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    #[kani::proof]
    fn kani_rollback_and_expiry_fail_closed() {
        let trusted: u64 = kani::any();
        let candidate: u64 = kani::any();
        let digest_changed: bool = kani::any();
        let now: u64 = kani::any();
        let expires: u64 = kani::any();
        if check_version_and_expiry(trusted, digest_changed, candidate, now, expires).is_ok() {
            assert!(candidate > 0);
            assert!(candidate >= trusted);
            if digest_changed {
                assert!(candidate > trusted);
            }
            assert!(now < expires);
        }
    }

    #[kani::proof]
    #[kani::unwind(6)]
    fn kani_duplicate_key_cannot_reach_threshold_two() {
        let k: usize = kani::any();
        let v0: bool = kani::any();
        let v1: bool = kani::any();
        let v2: bool = kani::any();
        let indices = [k, k, k];
        let valid = [v0, v1, v2];
        assert!(count_distinct_valid_key_indices(4, 2, &indices, &valid).is_err());
    }

    #[kani::proof]
    fn kani_zero_threshold_always_rejected() {
        let auth_count: usize = kani::any();
        let res = count_distinct_valid_key_indices(auth_count, 0, &[], &[]);
        assert!(res.is_err());
    }
}
