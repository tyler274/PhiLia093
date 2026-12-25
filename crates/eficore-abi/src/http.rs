//! Minimal UEFI `EFI_HTTP_PROTOCOL` binding shim for `philia093-eficore`.
//!
//! Pure-safe framing, `Content-Length` validation, and bounded buffering live
//! in `#![forbid(unsafe_code)]` `philia093-eficore::http`.

use alloc::vec::Vec;
use anyhow::Result;
use uefi::Handle;
use uefi::Identify;
use uefi::boot::SearchType;
use uefi::proto::network::http::{HttpBinding, HttpHelper, HttpHelperResponse};

/// Returns all UEFI handles exposing `EFI_HTTP_SERVICE_BINDING_PROTOCOL`.
pub fn locate_http_handles() -> Result<Vec<Handle>> {
    let handles = uefi::boot::locate_handle_buffer(SearchType::ByProtocol(&HttpBinding::GUID))?;
    Ok(handles.iter().copied().collect())
}

/// Active `EFI_HTTP_PROTOCOL` session handle scoped to one UEFI NIC interface.
pub struct HttpSession(HttpHelper);

impl HttpSession {
    /// Opens, configures, issues a `GET` request, and returns the first response chunk.
    pub fn get(handle: Handle, url: &str) -> Result<(Self, HttpHelperResponse)> {
        let mut http = HttpHelper::new(handle)?;
        http.configure()?;
        http.request_get(url)?;
        let first = http.response_first(true)?;
        Ok((Self(http), first))
    }

    /// Reads the next response body chunk into `body`.
    pub fn read_more<'a>(&mut self, body: &'a mut Vec<u8>) -> Result<&'a [u8]> {
        Ok(self.0.response_more(body)?)
    }
}
