//! Pure-safe `#![no_std]` HTTP/HTTPS UKI loader URL parser, security policy
//! validator, bounded HTTP/1.1 request/response framing, and fetch verification
//! state machine.
//!
//! Zero `unsafe` code; shared cleanly between `x86_64-unknown-uefi`,
//! `aarch64-unknown-uefi`, host unit tests, Miri, and Kani.

use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use sha2::{Digest, Sha256};

/// Maximum accepted URL byte length.
pub const MAX_UKI_URL_LEN: usize = 2048;

/// Maximum accepted UKI download body size (`128 MiB`).
pub const MAX_UKI_DOWNLOAD_BYTES: usize = 128 * 1024 * 1024;

/// Maximum accepted HTTP response header section size (`16 KiB`).
pub const MAX_HTTP_HEADER_BYTES: usize = 16 * 1024;

/// Default maximum redirect hops (zero prevents unexpected redirects).
pub const DEFAULT_MAX_REDIRECTS: u8 = 0;

/// PE/COFF machine constant for `x86_64`.
pub const PE_MACHINE_X86_64: u16 = 0x8664;

/// PE/COFF machine constant for `aarch64`.
pub const PE_MACHINE_AARCH64: u16 = 0xaa64;

/// PE/COFF machine constant for `riscv64`.
pub const PE_MACHINE_RISCV64: u16 = 0x5064;

/// Supported URL transport scheme for `uki-url`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UkiScheme {
    /// Transport Layer Security (`https://`, default port `443`).
    Https,
    /// Cleartext HTTP (`http://`, default port `80`, requires explicit opt-in).
    Http,
}

impl UkiScheme {
    /// Default TCP port for the scheme.
    #[must_use]
    pub const fn default_port(self) -> u16 {
        match self {
            Self::Https => 443,
            Self::Http => 80,
        }
    }

    /// Lowercase ASCII scheme prefix.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Https => "https",
            Self::Http => "http",
        }
    }
}

/// Security policy governing `uki-url` network fetches.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UkiFetchPolicy {
    /// Permit cleartext `http://` URLs (must be explicitly enabled).
    pub allow_insecure_http: bool,
    /// Maximum accepted payload size in bytes (bounded by [`MAX_UKI_DOWNLOAD_BYTES`]).
    pub max_download_bytes: usize,
    /// Maximum redirect hops allowed.
    pub max_redirects: u8,
    /// Require an expected SHA-256 digest before entering `Ready`.
    pub require_sha256: bool,
}

impl Default for UkiFetchPolicy {
    fn default() -> Self {
        Self {
            allow_insecure_http: false,
            max_download_bytes: MAX_UKI_DOWNLOAD_BYTES,
            max_redirects: DEFAULT_MAX_REDIRECTS,
            require_sha256: true,
        }
    }
}

/// Parsed, validated UKI URL components.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedUkiUrl {
    /// Validated scheme (`Https` or opted-in `Http`).
    pub scheme: UkiScheme,
    /// Hostname or bracketed IPv6 literal.
    pub host: String,
    /// Effective TCP port (explicit or scheme default).
    pub port: u16,
    /// Normalized absolute request target path (always starts with `/`).
    pub path: String,
    /// Optional query string (without leading `?`).
    pub query: Option<String>,
}

impl ParsedUkiUrl {
    /// Formats the `Host` header value, omitting default ports.
    #[must_use]
    pub fn host_header(&self) -> String {
        if self.port == self.scheme.default_port() {
            self.host.clone()
        } else {
            format!("{}:{}", self.host, self.port)
        }
    }

    /// Formats the origin-form request target (`path` plus optional `?query`).
    #[must_use]
    pub fn request_target(&self) -> String {
        match &self.query {
            Some(q) => format!("{}?{}", self.path, q),
            None => self.path.clone(),
        }
    }

    /// Builds a minimal CRLF-safe HTTP/1.1 `GET` request.
    #[must_use]
    pub fn build_http_get_request(&self) -> String {
        format!(
            "GET {} HTTP/1.1\r\nHost: {}\r\nConnection: close\r\nAccept: application/octet-stream\r\n\r\n",
            self.request_target(),
            self.host_header()
        )
    }
}

/// Errors returned by `uki-url` parsing, framing, and verification.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UkiUrlError {
    /// URL is empty or exceeds [`MAX_UKI_URL_LEN`].
    InvalidLength,
    /// URL contains ASCII control bytes, CR/LF, or embedded NUL/whitespace.
    ControlCharacter,
    /// URL scheme is unsupported (only `https://` and opted-in `http://`).
    UnsupportedScheme,
    /// Cleartext `http://` was rejected because `allow_insecure_http` is `false`.
    InsecureHttpRejected,
    /// Userinfo (`user:pass@`) is forbidden in boot URLs.
    UserInfoForbidden,
    /// Host component is missing or contains invalid characters.
    InvalidHost,
    /// Port component is malformed or zero.
    InvalidPort,
    /// Path is empty, does not start with `/`, or contains traversal (`..`).
    InvalidPath,
    /// Fragment (`#...`) is forbidden in HTTP request targets.
    FragmentForbidden,
    /// Redirect attempted to downgrade HTTPS to HTTP.
    HttpsDowngradeRejected,
    /// Redirect limit exceeded.
    TooManyRedirects,
    /// HTTP header section exceeded [`MAX_HTTP_HEADER_BYTES`] or lacked terminator.
    MalformedHttpResponse,
    /// HTTP status code was not `200` (or `301`/`302`/`307`/`308` for redirects).
    UnexpectedStatus(u16),
    /// `Content-Length` was missing, malformed, or mismatched the body length.
    InvalidContentLength,
    /// Payload exceeded the policy `max_download_bytes` limit.
    PayloadTooLarge,
    /// Payload did not contain a valid PE32+ header for `x86_64` or `aarch64`.
    InvalidPeHeader,
    /// SHA-256 digest was required by policy but absent.
    MissingExpectedDigest,
    /// SHA-256 digest did not match the expected digest.
    DigestMismatch,
    /// State machine operation was invoked out of order or after failure.
    InvalidStateTransition,
}

/// Parses and validates a `uki-url` string against `policy`.
pub fn parse_uki_url(raw: &str, policy: UkiFetchPolicy) -> Result<ParsedUkiUrl, UkiUrlError> {
    if raw.is_empty() || raw.len() > MAX_UKI_URL_LEN {
        return Err(UkiUrlError::InvalidLength);
    }
    if policy.max_download_bytes == 0 || policy.max_download_bytes > MAX_UKI_DOWNLOAD_BYTES {
        return Err(UkiUrlError::PayloadTooLarge);
    }
    if raw.bytes().any(|b| b <= 0x20 || b == 0x7f || b == b'\\') {
        return Err(UkiUrlError::ControlCharacter);
    }

    let (scheme, rest) = if let Some(after) = raw.strip_prefix("https://") {
        (UkiScheme::Https, after)
    } else if let Some(after) = raw.strip_prefix("http://") {
        if !policy.allow_insecure_http {
            return Err(UkiUrlError::InsecureHttpRejected);
        }
        (UkiScheme::Http, after)
    } else {
        return Err(UkiUrlError::UnsupportedScheme);
    };

    if rest.contains('#') {
        return Err(UkiUrlError::FragmentForbidden);
    }

    let (authority, path_and_query) = match rest.find('/') {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => return Err(UkiUrlError::InvalidPath),
    };

    if authority.is_empty() {
        return Err(UkiUrlError::InvalidHost);
    }
    if authority.contains('@') {
        return Err(UkiUrlError::UserInfoForbidden);
    }

    let (host, port) = parse_authority(authority, scheme.default_port())?;

    let (path, query) = match path_and_query.find('?') {
        Some(idx) => (&path_and_query[..idx], Some(&path_and_query[idx + 1..])),
        None => (path_and_query, None),
    };

    validate_path(path)?;
    if let Some(q) = query
        && !q.bytes().all(is_valid_query_byte)
    {
        return Err(UkiUrlError::InvalidPath);
    }

    Ok(ParsedUkiUrl {
        scheme,
        host: host.to_string(),
        port,
        path: path.to_string(),
        query: query.map(ToString::to_string),
    })
}

/// Resolves the effective [`UkiFetchPolicy`] and optional pinned SHA-256 digest for a
/// `chainload` `uki-url` entry, failing closed under enforcing Secure Boot.
///
/// Cleartext `http://` is rejected unless `allow_http` is `true` AND `secure_boot_enforcing`
/// is `false`. Enforcing Secure Boot also requires `expected_sha256_hex` to be present and valid.
pub fn resolve_chainload_fetch_policy(
    raw_url: &str,
    expected_sha256_hex: Option<&str>,
    allow_http: bool,
    secure_boot_enforcing: bool,
) -> Result<(UkiFetchPolicy, Option<[u8; 32]>), UkiUrlError> {
    if raw_url.starts_with("http://") && (!allow_http || secure_boot_enforcing) {
        return Err(UkiUrlError::InsecureHttpRejected);
    }
    let expected_digest = match expected_sha256_hex {
        Some(hex) => Some(parse_sha256_hex(hex)?),
        None => {
            if secure_boot_enforcing {
                return Err(UkiUrlError::MissingExpectedDigest);
            }
            None
        }
    };
    let policy = UkiFetchPolicy {
        allow_insecure_http: allow_http && !secure_boot_enforcing,
        max_download_bytes: MAX_UKI_DOWNLOAD_BYTES,
        max_redirects: DEFAULT_MAX_REDIRECTS,
        require_sha256: secure_boot_enforcing || expected_digest.is_some(),
    };
    parse_uki_url(raw_url, policy)?;
    Ok((policy, expected_digest))
}

/// Pure scheme/hop redirect policy check shared by [`validate_redirect`] and Kani proofs.
#[must_use]
pub const fn redirect_policy_allows(
    current: UkiScheme,
    next: UkiScheme,
    redirects_used: u8,
    policy: UkiFetchPolicy,
) -> bool {
    if redirects_used >= policy.max_redirects {
        return false;
    }
    if matches!(next, UkiScheme::Http) && !policy.allow_insecure_http {
        return false;
    }
    !(matches!(current, UkiScheme::Https) && matches!(next, UkiScheme::Http))
}

/// Validates a redirect target URL, forbidding HTTPS -> HTTP downgrades and hop overflows.
pub fn validate_redirect(
    current: &ParsedUkiUrl,
    location: &str,
    redirects_used: u8,
    policy: UkiFetchPolicy,
) -> Result<ParsedUkiUrl, UkiUrlError> {
    if redirects_used >= policy.max_redirects {
        return Err(UkiUrlError::TooManyRedirects);
    }
    let next = parse_uki_url(location, policy)?;
    if !redirect_policy_allows(current.scheme, next.scheme, redirects_used, policy) {
        return Err(UkiUrlError::HttpsDowngradeRejected);
    }
    Ok(next)
}

fn parse_authority(authority: &str, default_port: u16) -> Result<(&str, u16), UkiUrlError> {
    if authority.starts_with('[') {
        let close = authority.find(']').ok_or(UkiUrlError::InvalidHost)?;
        let inner = &authority[1..close];
        if inner.is_empty()
            || !inner
                .bytes()
                .all(|b| b.is_ascii_hexdigit() || b == b':' || b == b'.')
        {
            return Err(UkiUrlError::InvalidHost);
        }
        let host = &authority[..=close];
        let trailing = &authority[close + 1..];
        if trailing.is_empty() {
            Ok((host, default_port))
        } else if let Some(port_str) = trailing.strip_prefix(':') {
            Ok((host, parse_port(port_str)?))
        } else {
            Err(UkiUrlError::InvalidPort)
        }
    } else {
        match authority.rfind(':') {
            Some(idx) => {
                let host = &authority[..idx];
                if host.contains(':') {
                    return Err(UkiUrlError::InvalidHost);
                }
                validate_hostname(host)?;
                let port = parse_port(&authority[idx + 1..])?;
                Ok((host, port))
            }
            None => {
                validate_hostname(authority)?;
                Ok((authority, default_port))
            }
        }
    }
}

fn validate_hostname(host: &str) -> Result<(), UkiUrlError> {
    if host.is_empty() || host.len() > 253 {
        return Err(UkiUrlError::InvalidHost);
    }
    for label in host.split('.') {
        if label.is_empty() || label.len() > 63 {
            return Err(UkiUrlError::InvalidHost);
        }
        let bytes = label.as_bytes();
        if bytes[0] == b'-' || bytes[bytes.len() - 1] == b'-' {
            return Err(UkiUrlError::InvalidHost);
        }
        if !bytes
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || *b == b'-')
        {
            return Err(UkiUrlError::InvalidHost);
        }
    }
    Ok(())
}

fn parse_port(port_str: &str) -> Result<u16, UkiUrlError> {
    if port_str.is_empty() || !port_str.bytes().all(|b| b.is_ascii_digit()) {
        return Err(UkiUrlError::InvalidPort);
    }
    let port: u16 = port_str.parse().map_err(|_| UkiUrlError::InvalidPort)?;
    if port == 0 {
        return Err(UkiUrlError::InvalidPort);
    }
    Ok(port)
}

fn validate_path(path: &str) -> Result<(), UkiUrlError> {
    if !path.starts_with('/') || path.len() > MAX_UKI_URL_LEN {
        return Err(UkiUrlError::InvalidPath);
    }
    if path.contains("//") {
        return Err(UkiUrlError::InvalidPath);
    }
    for seg in path.split('/') {
        if seg == ".." || seg == "." {
            return Err(UkiUrlError::InvalidPath);
        }
    }
    if !path.bytes().all(is_valid_path_byte) {
        return Err(UkiUrlError::InvalidPath);
    }
    Ok(())
}

const fn is_valid_path_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric()
        || matches!(
            b,
            b'/' | b'-' | b'_' | b'.' | b'~' | b'%' | b'@' | b':' | b'+'
        )
}

const fn is_valid_query_byte(b: u8) -> bool {
    is_valid_path_byte(b) || matches!(b, b'=' | b'&' | b';' | b',')
}

/// Parsed HTTP/1.1 response returned by the bounded framing parser.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpResponseView<'a> {
    /// Numeric HTTP status code (for example `200`).
    pub status: u16,
    /// Declared `Content-Length` if present.
    pub content_length: usize,
    /// Exact response body slice.
    pub body: &'a [u8],
}

/// Parses a complete HTTP/1.1 `200 OK` response, strictly enforcing header size,
/// `Content-Length` agreement, and `policy.max_download_bytes`.
pub fn parse_http_response<'a>(
    raw: &'a [u8],
    policy: UkiFetchPolicy,
) -> Result<HttpResponseView<'a>, UkiUrlError> {
    let header_end = find_header_end(raw)
        .filter(|&end| end <= MAX_HTTP_HEADER_BYTES)
        .ok_or(UkiUrlError::MalformedHttpResponse)?;
    let header_str =
        core::str::from_utf8(&raw[..header_end]).map_err(|_| UkiUrlError::MalformedHttpResponse)?;
    let mut lines = header_str.split("\r\n");
    let status_line = lines.next().ok_or(UkiUrlError::MalformedHttpResponse)?;
    let status = parse_status_line(status_line)?;
    if status != 200 {
        return Err(UkiUrlError::UnexpectedStatus(status));
    }

    let mut content_length: Option<usize> = None;
    for line in lines {
        let (name, value) = line
            .split_once(':')
            .ok_or(UkiUrlError::MalformedHttpResponse)?;
        if name.eq_ignore_ascii_case("content-length") {
            let trimmed = value.trim();
            if trimmed.is_empty() || !trimmed.bytes().all(|b| b.is_ascii_digit()) {
                return Err(UkiUrlError::InvalidContentLength);
            }
            let parsed = trimmed
                .parse::<usize>()
                .map_err(|_| UkiUrlError::InvalidContentLength)?;
            if content_length.replace(parsed).is_some() {
                // Reject duplicate Content-Length headers (request/response smuggling).
                return Err(UkiUrlError::InvalidContentLength);
            }
        }
    }

    let declared = content_length.ok_or(UkiUrlError::InvalidContentLength)?;
    if declared > policy.max_download_bytes || declared > MAX_UKI_DOWNLOAD_BYTES {
        return Err(UkiUrlError::PayloadTooLarge);
    }

    let body_start = header_end
        .checked_add(4)
        .ok_or(UkiUrlError::MalformedHttpResponse)?;
    let body = raw
        .get(body_start..)
        .ok_or(UkiUrlError::MalformedHttpResponse)?;
    if body.len() != declared {
        return Err(UkiUrlError::InvalidContentLength);
    }

    Ok(HttpResponseView {
        status,
        content_length: declared,
        body,
    })
}

fn find_header_end(raw: &[u8]) -> Option<usize> {
    let limit = raw.len().min(MAX_HTTP_HEADER_BYTES.saturating_add(4));
    let slice = &raw[..limit];
    slice.windows(4).position(|w| w == b"\r\n\r\n")
}

fn parse_status_line(line: &str) -> Result<u16, UkiUrlError> {
    let mut parts = line.split_ascii_whitespace();
    let version = parts.next().ok_or(UkiUrlError::MalformedHttpResponse)?;
    if version != "HTTP/1.1" && version != "HTTP/1.0" {
        return Err(UkiUrlError::MalformedHttpResponse);
    }
    let code_str = parts.next().ok_or(UkiUrlError::MalformedHttpResponse)?;
    if code_str.len() != 3 || !code_str.bytes().all(|b| b.is_ascii_digit()) {
        return Err(UkiUrlError::MalformedHttpResponse);
    }
    code_str
        .parse::<u16>()
        .map_err(|_| UkiUrlError::MalformedHttpResponse)
}

/// Validates that `bytes` starts with a bounds-checked PE32+ header for `x86_64` or `aarch64`.
pub fn validate_uki_pe_header(bytes: &[u8]) -> Result<u16, UkiUrlError> {
    if bytes.len() < 0x40 || bytes[0] != b'M' || bytes[1] != b'Z' {
        return Err(UkiUrlError::InvalidPeHeader);
    }
    let e_lfanew =
        u32::from_le_bytes([bytes[0x3c], bytes[0x3d], bytes[0x3e], bytes[0x3f]]) as usize;
    let sig_end = e_lfanew
        .checked_add(4 + 20 + 2)
        .ok_or(UkiUrlError::InvalidPeHeader)?;
    if sig_end > bytes.len() {
        return Err(UkiUrlError::InvalidPeHeader);
    }
    if &bytes[e_lfanew..e_lfanew + 4] != b"PE\0\0" {
        return Err(UkiUrlError::InvalidPeHeader);
    }
    let machine = u16::from_le_bytes([bytes[e_lfanew + 4], bytes[e_lfanew + 5]]);
    if machine != PE_MACHINE_X86_64
        && machine != PE_MACHINE_AARCH64
        && machine != PE_MACHINE_RISCV64
    {
        return Err(UkiUrlError::InvalidPeHeader);
    }
    let opt_magic = u16::from_le_bytes([bytes[e_lfanew + 24], bytes[e_lfanew + 25]]);
    if opt_magic != 0x020b {
        return Err(UkiUrlError::InvalidPeHeader);
    }
    Ok(machine)
}

/// Computes SHA-256 of `payload` and verifies it matches `expected` in constant time.
pub fn verify_uki_sha256(payload: &[u8], expected: &[u8; 32]) -> Result<(), UkiUrlError> {
    let actual: [u8; 32] = Sha256::digest(payload).into();
    let mut diff = 0u8;
    for (a, b) in actual.iter().zip(expected.iter()) {
        diff |= a ^ b;
    }
    if diff == 0 {
        Ok(())
    } else {
        Err(UkiUrlError::DigestMismatch)
    }
}

/// Decodes a 64-character hex string into a 32-byte SHA-256 digest.
pub fn parse_sha256_hex(hex: &str) -> Result<[u8; 32], UkiUrlError> {
    let bytes = hex.as_bytes();
    if bytes.len() != 64 {
        return Err(UkiUrlError::DigestMismatch);
    }
    let mut out = [0u8; 32];
    for (i, slot) in out.iter_mut().enumerate() {
        let hi = hex_nibble(bytes[i * 2]).ok_or(UkiUrlError::DigestMismatch)?;
        let lo = hex_nibble(bytes[i * 2 + 1]).ok_or(UkiUrlError::DigestMismatch)?;
        *slot = (hi << 4) | lo;
    }
    Ok(out)
}

const fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Lifecycle state of a `uki-url` fetch and verification session.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UkiFetchState {
    /// URL validated, no request sent yet.
    Pending,
    /// HTTP/1.1 GET request formatted and sent.
    Requested,
    /// Bounded HTTP `200` body received.
    Received(usize),
    /// PE32+ header validated for a supported architecture.
    VerifiedPe(u16),
    /// SHA-256 digest verified (or waived by explicit policy).
    Ready,
    /// Fail-closed terminal error state.
    Failed(UkiUrlError),
}

/// Pure-safe state machine driving `uki-url` fetch verification.
pub struct UkiFetchSession {
    url: ParsedUkiUrl,
    policy: UkiFetchPolicy,
    expected_digest: Option<[u8; 32]>,
    state: UkiFetchState,
    payload: Vec<u8>,
}

impl UkiFetchSession {
    /// Creates a new validated `uki-url` session.
    pub fn new(
        raw_url: &str,
        policy: UkiFetchPolicy,
        expected_digest: Option<[u8; 32]>,
    ) -> Result<Self, UkiUrlError> {
        let url = parse_uki_url(raw_url, policy)?;
        if policy.require_sha256 && expected_digest.is_none() {
            return Err(UkiUrlError::MissingExpectedDigest);
        }
        Ok(Self {
            url,
            policy,
            expected_digest,
            state: UkiFetchState::Pending,
            payload: Vec::new(),
        })
    }

    /// Returns the current lifecycle state.
    #[must_use]
    pub const fn state(&self) -> UkiFetchState {
        self.state
    }

    /// Formats the HTTP/1.1 GET request and advances `Pending -> Requested`.
    pub fn begin_request(&mut self) -> Result<String, UkiUrlError> {
        if self.state != UkiFetchState::Pending {
            return Err(UkiUrlError::InvalidStateTransition);
        }
        self.state = UkiFetchState::Requested;
        Ok(self.url.build_http_get_request())
    }

    /// Parses a raw HTTP response and advances `Requested -> Received`.
    pub fn ingest_response(&mut self, raw: &[u8]) -> Result<usize, UkiUrlError> {
        if self.state != UkiFetchState::Requested {
            return Err(UkiUrlError::InvalidStateTransition);
        }
        match parse_http_response(raw, self.policy) {
            Ok(resp) => {
                self.payload.clear();
                self.payload.extend_from_slice(resp.body);
                self.state = UkiFetchState::Received(resp.content_length);
                Ok(resp.content_length)
            }
            Err(err) => {
                self.state = UkiFetchState::Failed(err);
                Err(err)
            }
        }
    }

    /// Validates PE32+ header and SHA-256 digest, advancing `Received -> VerifiedPe -> Ready`.
    pub fn verify_payload(&mut self) -> Result<&[u8], UkiUrlError> {
        if !matches!(self.state, UkiFetchState::Received(_)) {
            return Err(UkiUrlError::InvalidStateTransition);
        }
        let machine = match validate_uki_pe_header(&self.payload) {
            Ok(m) => m,
            Err(err) => {
                self.payload.clear();
                self.state = UkiFetchState::Failed(err);
                return Err(err);
            }
        };
        self.state = UkiFetchState::VerifiedPe(machine);

        if let Some(expected) = &self.expected_digest
            && let Err(err) = verify_uki_sha256(&self.payload, expected)
        {
            self.payload.clear();
            self.state = UkiFetchState::Failed(err);
            return Err(err);
        }
        self.state = UkiFetchState::Ready;
        Ok(&self.payload)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    fn sample_pe(machine: u16) -> Vec<u8> {
        let mut buf = vec![0u8; 0x80];
        buf[0] = b'M';
        buf[1] = b'Z';
        buf[0x3c..0x40].copy_from_slice(&0x40u32.to_le_bytes());
        buf[0x40..0x44].copy_from_slice(b"PE\0\0");
        buf[0x44..0x46].copy_from_slice(&machine.to_le_bytes());
        buf[0x58..0x5a].copy_from_slice(&0x020bu16.to_le_bytes());
        buf
    }

    #[test]
    fn parses_https_and_rejects_downgrade_or_injection() {
        let policy = UkiFetchPolicy {
            require_sha256: false,
            max_redirects: 2,
            ..UkiFetchPolicy::default()
        };
        let u = parse_uki_url(
            "https://boot.example.org:8443/uki/elysia.efi?slot=a",
            policy,
        )
        .expect("valid https url");
        assert_eq!(u.scheme, UkiScheme::Https);
        assert_eq!(u.host, "boot.example.org");
        assert_eq!(u.port, 8443);
        assert_eq!(u.host_header(), "boot.example.org:8443");
        assert_eq!(u.request_target(), "/uki/elysia.efi?slot=a");

        assert_eq!(
            parse_uki_url("http://boot.example.org/a.efi", policy),
            Err(UkiUrlError::InsecureHttpRejected)
        );
        assert_eq!(
            parse_uki_url("https://boot.example.org/a.efi\r\nX-Bad: 1", policy),
            Err(UkiUrlError::ControlCharacter)
        );
        assert_eq!(
            parse_uki_url("https://boot.example.org/../secret.efi", policy),
            Err(UkiUrlError::InvalidPath)
        );
        assert_eq!(
            parse_uki_url("https://user:pass@boot.example.org/a.efi", policy),
            Err(UkiUrlError::UserInfoForbidden)
        );

        let permissive = UkiFetchPolicy {
            allow_insecure_http: true,
            max_redirects: 2,
            require_sha256: false,
            ..UkiFetchPolicy::default()
        };
        assert_eq!(
            validate_redirect(&u, "http://boot.example.org/next.efi", 0, permissive),
            Err(UkiUrlError::HttpsDowngradeRejected)
        );
        assert_eq!(
            validate_redirect(&u, "https://boot.example.org/next.efi", 2, permissive),
            Err(UkiUrlError::TooManyRedirects)
        );
    }

    #[test]
    fn full_fetch_session_verifies_pe_and_sha256() {
        let pe = sample_pe(PE_MACHINE_X86_64);
        let digest: [u8; 32] = Sha256::digest(&pe).into();
        let mut raw =
            format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n", pe.len()).into_bytes();
        raw.extend_from_slice(&pe);

        let policy = UkiFetchPolicy::default();
        let mut session =
            UkiFetchSession::new("https://boot.example.org/elysia.efi", policy, Some(digest))
                .expect("session");
        let req = session.begin_request().expect("request");
        assert!(req.starts_with("GET /elysia.efi HTTP/1.1\r\nHost: boot.example.org\r\n"));
        assert_eq!(session.ingest_response(&raw), Ok(pe.len()));
        assert_eq!(session.verify_payload().expect("verified"), pe.as_slice());
        assert_eq!(session.state(), UkiFetchState::Ready);
    }

    #[test]
    fn accepts_riscv64_pe_header() {
        let pe = sample_pe(PE_MACHINE_RISCV64);
        assert_eq!(validate_pe_header(&pe), Ok(PE_MACHINE_RISCV64));
    }

    #[test]
    fn rejects_mismatched_digest_and_duplicate_content_length() {
        let pe = sample_pe(PE_MACHINE_AARCH64);
        let bad_digest = [0xAAu8; 32];
        let mut raw =
            format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n", pe.len()).into_bytes();
        raw.extend_from_slice(&pe);
        let mut session = UkiFetchSession::new(
            "https://boot.example.org/arm64.efi",
            UkiFetchPolicy::default(),
            Some(bad_digest),
        )
        .expect("session");
        session.begin_request().expect("req");
        session.ingest_response(&raw).expect("ingest");
        assert_eq!(session.verify_payload(), Err(UkiUrlError::DigestMismatch));
        assert_eq!(
            session.state(),
            UkiFetchState::Failed(UkiUrlError::DigestMismatch)
        );

        let dup = b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nContent-Length: 0\r\n\r\n";
        assert_eq!(
            parse_http_response(dup, UkiFetchPolicy::default()),
            Err(UkiUrlError::InvalidContentLength)
        );
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    #[kani::proof]
    fn kani_parse_port_never_accepts_zero() {
        let bytes = [b'0'; 1];
        let s = core::str::from_utf8(&bytes).unwrap();
        assert!(parse_port(s).is_err());
    }

    #[kani::proof]
    fn kani_https_downgrade_always_rejected() {
        let allow_http: bool = kani::any();
        let max_redirects: u8 = kani::any();
        let used: u8 = kani::any();
        let policy = UkiFetchPolicy {
            allow_insecure_http: allow_http,
            max_download_bytes: 1024,
            max_redirects,
            require_sha256: false,
        };
        assert!(!redirect_policy_allows(
            UkiScheme::Https,
            UkiScheme::Http,
            used,
            policy
        ));
    }

    #[kani::proof]
    fn kani_validate_pe_rejects_short_buffer() {
        let len = usize::from(kani::any::<u8>() & 0x3f);
        let buf = [0u8; 64];
        assert_eq!(
            validate_uki_pe_header(&buf[..len]),
            Err(UkiUrlError::InvalidPeHeader)
        );
    }
}
