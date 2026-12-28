//! Small desktop integrations that need OS FFI calls:
//!
//! - [`keyboard`]: keeps system shortcuts such as Alt+Tab and the Windows key away from the
//!   local desktop while a remote session has the focus.
//! - [`console`]: lets the GUI program print to the terminal it was started from (Windows).
//!
//! The unsafe code lives here so that `rfb-app` can keep `#![forbid(unsafe_code)]`.

#![deny(unsafe_code)]

pub mod console;
pub mod keyboard;

pub use console::ParentConsole;
pub use keyboard::{GrabError, GrabbedKey, ModifierKey, SystemKey, SystemKeyGrab};
