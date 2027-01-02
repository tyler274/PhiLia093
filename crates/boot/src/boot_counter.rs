use alloc::{format, string::String};
use anyhow::{Context, Result, anyhow, bail};
use philia093_bls::BootCounter;
use uefi::{
    CString16, Handle,
    data_types::Align,
    fs::PathBuf,
    mem::AlignedBuffer,
    proto::media::file::{File, FileAttribute, FileInfo, FileMode},
    proto::media::fs::SimpleFileSystem,
};

/// The size of the fixed part of a file info: three sizes, three timestamps and the attributes.
const FILE_INFO_HEADER_SIZE: usize = 3 * 8 + 3 * 16 + 8;

/// Where the boot counter of an entry is stored, so that a try can be consumed when the
/// entry is booted.
#[derive(Clone)]
pub struct BootCounterTarget {
    /// The counter as it is currently encoded in the file name.
    pub counter: BootCounter,
    /// The handle of the filesystem that holds the entry file.
    pub filesystem: Handle,
    /// The directory that holds the entry file.
    pub directory: PathBuf,
    /// The entry id, which is the file name without the counter and extension.
    pub id: String,
    /// The current file name, including the counter and the extension.
    pub file_name: String,
    /// The extension of the file name, such as `.conf`, in its original case.
    pub extension: String,
    /// Whether booting the entry uses up a try. An entry whose tries are not used up still
    /// has them, so it can be bad.
    pub counting: bool,
}

impl BootCounterTarget {
    /// Returns `true` when this entry has no remaining boot attempts.
    #[inline]
    #[must_use]
    pub const fn is_exhausted(&self) -> bool {
        self.counter.tries_left == 0
    }

    /// Computes the renamed file name after consuming one boot attempt.
    #[must_use]
    pub fn next_file_name(&self) -> String {
        format!(
            "{}{}",
            self.counter.decremented().render(&self.id),
            self.extension
        )
    }

    /// Consumes one try by renaming the entry file, such as `foo+3.conf` to `foo+2-1.conf`.
    /// The file is renamed in place without copying it, as unified kernel images are large and
    /// a copy interrupted by a crash would leave a truncated image behind.
    /// Returns the path of the renamed file.
    pub fn consume(&self) -> Result<PathBuf> {
        if self.id.is_empty() || self.file_name.is_empty() {
            bail!("boot counter entry has empty id or file name");
        }
        let new_name = self.next_file_name();
        let new_name_16 =
            CString16::try_from(new_name.as_str()).context("invalid new entry file name")?;
        if new_name == self.file_name {
            let mut unchanged = self.directory.clone();
            unchanged.push(PathBuf::from(new_name_16));
            return Ok(unchanged);
        }

        let mut fs = uefi::boot::open_protocol_exclusive::<SimpleFileSystem>(self.filesystem)
            .context("unable to open the entry filesystem")?;
        let mut root = fs
            .open_volume()
            .context("unable to open the entry volume")?;

        // Open the entry file for writing.
        let mut from = self.directory.clone();
        from.push(PathBuf::from(
            CString16::try_from(self.file_name.as_str()).context("invalid entry file name")?,
        ));
        let from_name =
            CString16::try_from(format!("{}", from).as_str()).context("invalid entry file path")?;
        let handle = root
            .open(&from_name, FileMode::ReadWrite, FileAttribute::empty())
            .context("unable to open the entry file")?;
        let mut file = handle
            .into_regular_file()
            .ok_or_else(|| anyhow!("the entry is not a regular file"))?;

        // Renaming a file is done by setting its file info with a different name.
        let info = file
            .get_boxed_info::<FileInfo>()
            .context("unable to get the entry file info")?;
        // A read-only file is left as it is, as the counter is not meant to be changed.
        if info.attribute().contains(FileAttribute::READ_ONLY) {
            bail!("the entry file is read-only");
        }
        // The info is a fixed header followed by the null-terminated UCS-2 name.
        let name_bytes = new_name
            .len()
            .checked_add(1)
            .and_then(|units| units.checked_mul(2))
            .ok_or_else(|| anyhow!("new entry file name length overflows buffer size"))?;
        let size = FILE_INFO_HEADER_SIZE
            .checked_add(name_bytes)
            .and_then(|total| total.checked_add(<FileInfo as Align>::alignment()))
            .ok_or_else(|| anyhow!("entry file info buffer size overflow"))?;
        let mut storage = AlignedBuffer::from_size_align(size, <FileInfo as Align>::alignment())
            .context("unable to allocate the entry file info")?;
        let renamed = FileInfo::new(
            storage.as_slice_mut(),
            info.file_size(),
            info.physical_size(),
            *info.create_time(),
            *info.last_access_time(),
            *info.modification_time(),
            info.attribute(),
            &new_name_16,
        )
        .map_err(|error| anyhow!("unable to build the renamed entry file info: {:?}", error))?;
        file.set_info(renamed)
            .context("unable to rename the entry file")?;
        file.flush()
            .context("unable to flush the renamed entry file")?;

        let mut to = self.directory.clone();
        to.push(PathBuf::from(new_name_16));
        Ok(to)
    }
}
