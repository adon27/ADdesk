//! ADdesk desktop app for Windows and Linux.

fn main() {
    println!(
        "ADdesk {} (protocol {})",
        env!("CARGO_PKG_VERSION"),
        addesk_core::proto::PROTOCOL_VERSION
    );
}
