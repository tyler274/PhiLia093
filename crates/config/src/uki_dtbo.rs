//! Declarative configuration for network-loaded UKIs (`uki-url`) and DeviceTree
//! overlays (`.dtbo`) parsed from `sprout.toml` / `philia093.toml`.

use alloc::string::String;
use alloc::vec::Vec;
use serde::{Deserialize, Serialize};

/// Default maximum download size for a network-loaded UKI (`128 MiB`).
pub const DEFAULT_MAX_UKI_BYTES: u64 = 128 * 1024 * 1024;

/// Default maximum size for a single `.dtbo` overlay blob (`4 MiB`).
pub const DEFAULT_MAX_DTBO_BYTES: u64 = 4 * 1024 * 1024;

/// Declarative configuration for loading a Unified Kernel Image over HTTP/HTTPS.
///
/// HTTPS is required by default (`allow_insecure_http = false`). An expected
/// SHA-256 digest can be pinned to fail closed before booting any fetched image.
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct UkiUrlConfiguration {
    /// Target URL (`https://...` or opt-in `http://...`).
    pub url: String,
    /// Optional hex-encoded SHA-256 digest required for the fetched UKI payload.
    #[serde(default, rename = "sha256")]
    pub expected_sha256: Option<String>,
    /// Explicitly permit cleartext `http://` fetches (defaults to `false`).
    #[serde(default, rename = "allow-insecure-http")]
    pub allow_insecure_http: bool,
    /// Maximum accepted response body size in bytes (defaults to `128 MiB`).
    #[serde(default = "default_max_uki_bytes", rename = "max-bytes")]
    pub max_bytes: u64,
    /// Maximum number of redirects allowed without protocol downgrade (defaults to `0`).
    #[serde(default, rename = "max-redirects")]
    pub max_redirects: u8,
}

impl UkiUrlConfiguration {
    /// Returns `true` when the declarative configuration passes basic policy checks.
    #[must_use]
    pub fn is_policy_valid(&self) -> bool {
        if self.url.is_empty() || self.max_bytes == 0 || self.max_bytes > DEFAULT_MAX_UKI_BYTES * 4
        {
            return false;
        }
        if let Some(hex) = &self.expected_sha256
            && (hex.len() != 64 || !hex.bytes().all(|b| b.is_ascii_hexdigit()))
        {
            return false;
        }
        if self.url.starts_with("https://") {
            true
        } else if self.url.starts_with("http://") {
            self.allow_insecure_http
        } else {
            false
        }
    }
}

/// Declarative configuration for applying one or more `.dtbo` DeviceTree overlays
/// onto a base Flattened Devicetree prior to kernel handoff.
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct DtboConfiguration {
    /// Ordered list of ESP-relative `.dtbo` overlay paths.
    #[serde(default)]
    pub overlays: Vec<String>,
    /// Fail boot if any overlay cannot be parsed or cleanly applied (defaults to `true`).
    #[serde(default = "default_true", rename = "fail-closed")]
    pub fail_closed: bool,
    /// Maximum accepted size per `.dtbo` file in bytes (defaults to `4 MiB`).
    #[serde(default = "default_max_dtbo_bytes", rename = "max-overlay-bytes")]
    pub max_overlay_bytes: u64,
}

impl Default for DtboConfiguration {
    fn default() -> Self {
        Self {
            overlays: Vec::new(),
            fail_closed: true,
            max_overlay_bytes: DEFAULT_MAX_DTBO_BYTES,
        }
    }
}

impl DtboConfiguration {
    /// Returns `true` when overlay paths reject traversal and stay within bounds.
    #[must_use]
    pub fn is_valid(&self) -> bool {
        if self.max_overlay_bytes == 0 || self.max_overlay_bytes > DEFAULT_MAX_DTBO_BYTES * 8 {
            return false;
        }
        self.overlays.iter().all(|p| {
            !p.is_empty()
                && !p.contains('\0')
                && !p.split(['/', '\\']).any(|seg| seg == "..")
                && p.ends_with(".dtbo")
        })
    }
}

const fn default_max_uki_bytes() -> u64 {
    DEFAULT_MAX_UKI_BYTES
}

const fn default_max_dtbo_bytes() -> u64 {
    DEFAULT_MAX_DTBO_BYTES
}

const fn default_true() -> bool {
    true
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::string::ToString;
    use alloc::vec;

    #[test]
    fn uki_url_policy_enforces_https_by_default() {
        let mut cfg = UkiUrlConfiguration {
            url: "http://boot.example/elysia.efi".to_string(),
            expected_sha256: None,
            allow_insecure_http: false,
            max_bytes: DEFAULT_MAX_UKI_BYTES,
            max_redirects: 0,
        };
        assert!(!cfg.is_policy_valid());
        cfg.allow_insecure_http = true;
        assert!(cfg.is_policy_valid());
        cfg.url = "https://boot.example/elysia.efi".to_string();
        cfg.allow_insecure_http = false;
        assert!(cfg.is_policy_valid());
        cfg.expected_sha256 = Some("bad".to_string());
        assert!(!cfg.is_policy_valid());
        cfg.expected_sha256 = Some("a".repeat(64));
        assert!(cfg.is_policy_valid());
    }

    #[test]
    fn uki_url_rejects_unknown_scheme_and_zero_limit() {
        let cfg = UkiUrlConfiguration {
            url: "ftp://boot.example/elysia.efi".to_string(),
            expected_sha256: None,
            allow_insecure_http: true,
            max_bytes: DEFAULT_MAX_UKI_BYTES,
            max_redirects: 0,
        };
        assert!(!cfg.is_policy_valid());
        let zero = UkiUrlConfiguration {
            url: "https://boot.example/elysia.efi".to_string(),
            expected_sha256: None,
            allow_insecure_http: false,
            max_bytes: 0,
            max_redirects: 0,
        };
        assert!(!zero.is_policy_valid());
    }

    #[test]
    fn dtbo_config_rejects_traversal_and_non_dtbo_suffix() {
        let ok = DtboConfiguration {
            overlays: vec!["\\EFI\\philia093\\dtbo\\panel.dtbo".to_string()],
            fail_closed: true,
            max_overlay_bytes: DEFAULT_MAX_DTBO_BYTES,
        };
        assert!(ok.is_valid());

        let trav = DtboConfiguration {
            overlays: vec!["/EFI/../secret.dtbo".to_string()],
            ..DtboConfiguration::default()
        };
        assert!(!trav.is_valid());

        let wrong_ext = DtboConfiguration {
            overlays: vec!["/EFI/philia093/panel.dtb".to_string()],
            ..DtboConfiguration::default()
        };
        assert!(!wrong_ext.is_valid());
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    #[kani::proof]
    fn kani_zero_max_uki_bytes_rejected() {
        let allow_http: bool = kani::any();
        let cfg = UkiUrlConfiguration {
            url: String::from("https://a.invalid/k.efi"),
            expected_sha256: None,
            allow_insecure_http: allow_http,
            max_bytes: 0,
            max_redirects: 0,
        };
        assert!(!cfg.is_policy_valid());
    }

    #[kani::proof]
    fn kani_http_requires_explicit_opt_in() {
        let max_bytes: u64 = kani::any();
        let cfg = UkiUrlConfiguration {
            url: String::from("http://a.invalid/k.efi"),
            expected_sha256: None,
            allow_insecure_http: false,
            max_bytes,
            max_redirects: 0,
        };
        assert!(!cfg.is_policy_valid());
    }
}
