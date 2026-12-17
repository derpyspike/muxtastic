//! Small shared formatting helpers.

/// Lowercase hexadecimal without an allocation per byte.
pub fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write;

    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        let _ = write!(out, "{byte:02x}");
    }
    out
}

/// Standard CRC-32 (IEEE 802.3, reflected polynomial `0xEDB88320`, initial
/// value and final XOR `0xFFFFFFFF`): the same as zlib's `crc32` and the
/// firmware's ErriezCRC32 `crc32Buffer`.
pub fn crc32(bytes: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for byte in bytes {
        crc ^= u32::from(*byte);
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
        }
    }
    !crc
}

/// The NodeNum Meshtastic 2.8+ gives a node with this public key:
/// `crc32Buffer(public_key)` (NodeDB.cpp). Older firmware took it from the
/// MAC address instead. `None` unless the key is 32 bytes.
pub fn meshtastic_key_node_num(public_key: &[u8]) -> Option<u32> {
    (public_key.len() == 32).then(|| crc32(public_key))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn crc32_matches_the_standard_check_value() {
        // The catalogue check value of CRC-32/ISO-HDLC.
        assert_eq!(crc32(b"123456789"), 0xCBF4_3926);
        assert_eq!(crc32(b""), 0);
        assert_eq!(meshtastic_key_node_num(&[0u8; 31]), None);
        // zlib.crc32(bytes(32)) == 0x190A55AD
        assert_eq!(meshtastic_key_node_num(&[0u8; 32]), Some(0x190A_55AD));
    }
}
