#![no_main]

use libfuzzer_sys::fuzz_target;
use rp_vcard::{Card, Limits, Version, parse};

// No input may panic; whatever parses must write back to text that parses
// to the same card, convert both ways, and survive placeholder extraction.
fuzz_target!(|data: &[u8]| {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    let Ok(card) = parse(text, &Limits::STORED) else {
        return;
    };
    let _ = card.index();
    let written = card.to_text();
    let again = parse(&written, &Limits::STORED).expect("written text parses");
    assert_eq!(again, card);
    for to in [Version::V3, Version::V4] {
        parse(&card.converted(to).to_text(), &Limits::STORED).expect("converted text parses");
    }
    if card.validate_stored().is_ok() {
        let mut stored = card.clone();
        let blobs = stored.extract_binaries(64);
        assert_eq!(Card::expand_binaries(&stored.to_text(), &blobs), written);
    }
});
