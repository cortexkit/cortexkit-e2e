//! Shared in-crate helpers for reading and checking appended Store journal records.

use std::path::Path;

use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;
use serde_json::Value;

/// Reads appended native frames and returns their canonical authority-record payloads.
pub(crate) fn authority_journal_tail(root: &Path, offset: usize) -> Vec<Value> {
    let bytes = std::fs::read(root.join(crate::aimock_v3::AUTHORITY_JOURNAL_ID)).unwrap();
    assert!(bytes.len() >= offset);
    assert!(bytes[offset..].is_empty() || bytes[offset..].ends_with(b"\n"));
    bytes[offset..]
        .split(|byte| *byte == b'\n')
        .filter(|line| !line.is_empty())
        .map(|line| {
            let frame: Value = serde_json::from_slice(line).unwrap();
            assert_eq!(crate::canonical_value(&frame).as_bytes(), line);
            let payload = BASE64
                .decode(frame["payloadBase64"].as_str().unwrap())
                .unwrap();
            let record: Value = serde_json::from_slice(&payload).unwrap();
            assert_eq!(crate::canonical_value(&record).as_bytes(), payload);
            record
        })
        .collect()
}
