//! Pure-safe bounded HTTP download orchestrator built on [`eficore_abi::http`].
//!
//! Enforces strict `200 OK` status, rejects duplicate/oversized `Content-Length`
//! headers before buffering, and bounds chunk iterations.

use alloc::string::String;
use alloc::vec::Vec;
use anyhow::{Context, Result, bail};
use eficore_abi::http::{HttpSession, locate_http_handles};
use uefi_raw::protocol::network::http::HttpStatusCode;

/// Maximum response chunk iterations permitted per download.
const MAX_RESPONSE_CHUNKS: usize = 16_384;

/// Parses and validates an optional `Content-Length` header list (case-insensitive).
///
/// Rejects duplicate, empty, non-digit, overflowing, or over-limit values.
fn parse_bounded_content_length(
    headers: &[(String, String)],
    max_bytes: usize,
) -> Result<Option<usize>> {
    let mut declared: Option<usize> = None;
    for (name, value) in headers {
        if !name.eq_ignore_ascii_case("content-length") {
            continue;
        }
        let trimmed = value.trim();
        if trimmed.is_empty() || !trimmed.bytes().all(|b| b.is_ascii_digit()) {
            bail!("invalid HTTP Content-Length header");
        }
        let parsed = trimmed
            .parse::<usize>()
            .context("HTTP Content-Length overflow")?;
        if declared.replace(parsed).is_some() {
            bail!("duplicate HTTP Content-Length headers rejected");
        }
        if parsed > max_bytes {
            bail!(
                "HTTP payload size ({} bytes) exceeds limit ({} bytes)",
                parsed,
                max_bytes
            );
        }
    }
    Ok(declared)
}

/// Fetches a resource from `url` over `EFI_HTTP_PROTOCOL`, enforcing a strict `max_bytes`
/// limit and `200 OK` response status.
pub fn fetch_bytes(url: &str, max_bytes: usize) -> Result<Vec<u8>> {
    if max_bytes == 0 {
        bail!("HTTP download size limit must be non-zero");
    }
    if url.is_empty() || url.bytes().any(|b| b <= 0x20 || b == 0x7f) {
        bail!("invalid HTTP URL");
    }

    let handles =
        locate_http_handles().context("no UEFI EFI_HTTP_SERVICE_BINDING_PROTOCOL handles found")?;
    if handles.is_empty() {
        bail!("no UEFI HTTP network interface available");
    }

    let mut last_error: Option<anyhow::Error> = None;
    for handle in handles {
        match fetch_from_handle(handle, url, max_bytes) {
            Ok(bytes) => return Ok(bytes),
            Err(err) => last_error = Some(err),
        }
    }

    Err(last_error.unwrap_or_else(|| anyhow::anyhow!("EFI_HTTP_PROTOCOL fetch failed")))
}

fn fetch_from_handle(handle: uefi::Handle, url: &str, max_bytes: usize) -> Result<Vec<u8>> {
    let (mut session, first) =
        HttpSession::get(handle, url).context("unable to perform UEFI HTTP GET request")?;
    if first.status != HttpStatusCode::STATUS_200_OK {
        bail!(
            "unexpected HTTP status {:?} while fetching {}",
            first.status,
            url
        );
    }

    let declared_len = parse_bounded_content_length(&first.headers, max_bytes)?;
    let mut body = first.body;
    if body.len() > max_bytes {
        bail!("HTTP response body exceeded limit ({} bytes)", max_bytes);
    }

    if let Some(expected) = declared_len {
        let mut chunks = 0usize;
        while body.len() < expected {
            if chunks >= MAX_RESPONSE_CHUNKS {
                bail!("HTTP response exceeded maximum chunk limit");
            }
            let chunk = session
                .read_more(&mut body)
                .context("unable to read HTTP response body chunk")?;
            if chunk.is_empty() {
                bail!("HTTP response truncated before Content-Length");
            }
            if body.len() > expected || body.len() > max_bytes {
                bail!("HTTP response body exceeded declared Content-Length");
            }
            chunks += 1;
        }
        if body.len() != expected {
            bail!(
                "HTTP response body length ({}) did not match Content-Length ({})",
                body.len(),
                expected
            );
        }
    } else {
        let mut chunks = 0usize;
        loop {
            if chunks >= MAX_RESPONSE_CHUNKS {
                bail!("HTTP response exceeded maximum chunk limit");
            }
            let chunk = match session.read_more(&mut body) {
                Ok(c) => c,
                Err(_) => break,
            };
            if chunk.is_empty() {
                break;
            }
            if body.len() > max_bytes {
                bail!("HTTP response body exceeded limit ({} bytes)", max_bytes);
            }
            chunks += 1;
        }
    }

    Ok(body)
}
