//! Mouse and keyboard injection on the host. One backend per platform.

use addesk_proto::InputEvent;

pub trait InputInjector {
    type Error: std::error::Error;

    /// Applies one input event to the local machine.
    fn inject(&mut self, event: InputEvent) -> Result<(), Self::Error>;
}
