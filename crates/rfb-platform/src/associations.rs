//! Opens `rustvnc://` links and `.vnc` files with this program.
//!
//! The entries belong to the current user, so no administrator rights are needed.

use std::io;
use std::path::Path;

#[cfg(target_os = "linux")]
#[path = "associations/linux.rs"]
mod imp;
#[cfg(windows)]
#[path = "associations/windows.rs"]
mod imp;
#[cfg(not(any(windows, target_os = "linux")))]
#[path = "associations/unsupported.rs"]
mod imp;

/// Who opens links and files with this program.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum AssociationStatus {
    /// Nobody, or another program opens them.
    #[default]
    None,
    /// The current user, with [`associate`]. [`dissociate`] ends it.
    User,
    /// The installation of this program, for all users.
    Installation,
}

/// Returns whether links and files open with the program at `exe`.
#[must_use]
pub fn association_status(exe: &Path) -> AssociationStatus {
    imp::status(exe)
}

/// Opens links and files with the program at `exe` from now on.
pub fn associate(exe: &Path) -> io::Result<()> {
    imp::associate(exe)
}

/// Removes what [`associate`] added.
pub fn dissociate() -> io::Result<()> {
    imp::dissociate()
}
