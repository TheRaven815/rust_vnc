//! Systems where the installation package registers links and files.

use std::io;
use std::path::Path;

use super::AssociationStatus;

pub(super) fn status(_exe: &Path) -> AssociationStatus {
    AssociationStatus::None
}

pub(super) fn associate(_exe: &Path) -> io::Result<()> {
    Err(io::ErrorKind::Unsupported.into())
}

pub(super) fn dissociate() -> io::Result<()> {
    Err(io::ErrorKind::Unsupported.into())
}
