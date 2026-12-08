//! Fuzz target for the message parser (spec §5): must never panic, and any accepted input
//! must re-encode to exactly the same bytes (canonical encoding).
#![no_main]

use libfuzzer_sys::fuzz_target;
use protocol::wire::Message;

fuzz_target!(|data: &[u8]| {
    if let Ok(message) = Message::parse(data) {
        let encoded = message.encode().expect("a parsed message always re-encodes");
        assert_eq!(encoded, data, "non-canonical encoding accepted");
    }
});
