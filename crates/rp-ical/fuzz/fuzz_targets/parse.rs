#![no_main]

use libfuzzer_sys::fuzz_target;
use rp_ical::{Limits, TimeZone, parse};

// No input may panic, and whatever parses must write back to text that
// parses to the same object.
fuzz_target!(|data: &[u8]| {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    let Ok(object) = parse(text, &Limits::STORED) else {
        return;
    };
    let _ = object.validate_stored();
    let _ = object.index(&TimeZone::UTC);
    let _ = rp_ical::recur::expand(&object, 1_767_225_600, 1_798_761_600, &TimeZone::UTC, 1000);
    let again = parse(&object.to_text(), &Limits::STORED).expect("written text parses");
    assert_eq!(again, object);
});
