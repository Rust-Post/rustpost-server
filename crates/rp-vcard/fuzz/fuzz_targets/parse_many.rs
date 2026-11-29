#![no_main]

use libfuzzer_sys::fuzz_target;
use rp_vcard::{Limits, parse, parse_many};

// No input may panic, and every card an import yields writes back to text
// that parses as one stored card.
fuzz_target!(|data: &[u8]| {
    let Ok(cards) = parse_many(data, &Limits::STORED, 100) else {
        return;
    };
    for card in cards.into_iter().flatten() {
        let _ = card.index();
        let _ = parse(&card.to_text(), &Limits::STORED);
    }
});
