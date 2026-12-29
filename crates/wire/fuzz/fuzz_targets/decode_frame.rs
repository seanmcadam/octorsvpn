// SPDX-License-Identifier: GPL-2.0-only

//! Fuzz `decode`: never panic; a successful decode re-encodes to a frame
//! the decoder accepts; truncated input shorter than 32 bytes is
//! `OVPN-W3001`. Also decode a TCP length-prefixed read when the prefix
//! matches.

#![no_main]

use libfuzzer_sys::fuzz_target;
use octorsvpn_wire::{decode, encode};

fuzz_target!(|data: &[u8]| {
    check_one(data);
    if data.len() >= 2 {
        let len = u16::from_be_bytes([data[0], data[1]]) as usize;
        if data.len() >= 2 + len {
            check_one(&data[2..2 + len]);
        }
    }
});

fn check_one(data: &[u8]) {
    if data.len() < 32 {
        match decode(data) {
            Err(err) => assert_eq!(err.code(), Some("OVPN-W3001")),
            Ok(_) => panic!("truncated input decoded"),
        }
        return;
    }

    match decode(data) {
        Err(_) => {}
        Ok(frame) => {
            let encoded = encode(&frame).expect("successful decode must re-encode");
            let again = decode(&encoded).expect("re-encoded frame must decode");
            let encoded_again = encode(&again).expect("second encode");
            assert_eq!(encoded, encoded_again);
        }
    }
}
