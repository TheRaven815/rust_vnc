//! Small desktop integrations that need OS FFI calls:
//!
//! - [`associations`]: opens `rustvnc://` links and `.vnc` files with this program.
//! - [`keyboard`]: keeps system shortcuts such as Alt+Tab and the Windows key away from the
//!   local desktop while a remote session has the focus.
//! - [`console`]: lets the GUI program print to the terminal it was started from (Windows).
//!
//! The unsafe code lives here so that `rfb-app` can keep `#![forbid(unsafe_code)]`.

#![deny(unsafe_code)]

pub mod associations;
pub mod console;
pub mod keyboard;

pub use associations::{AssociationStatus, associate, association_status, dissociate};
pub use console::ParentConsole;
pub use keyboard::{GrabError, GrabbedKey, ModifierKey, SystemKey, SystemKeyGrab};
