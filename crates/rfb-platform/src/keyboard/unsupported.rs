//! Desktops without an implementation.

use std::sync::Arc;

use super::{GrabError, OnKey};

pub(super) struct Grab;

#[allow(clippy::unused_self)]
impl Grab {
    pub(super) fn new(_on_key: OnKey) -> Self {
        Self
    }

    pub(super) fn grab<W>(&mut self, _window: &Arc<W>) -> Result<(), GrabError> {
        Err(GrabError::Unsupported("not implemented".to_owned()))
    }

    pub(super) fn release(&mut self) {}
}
