# Chaos wire golden fixtures

The valid envelope uses the public RFC 8032 test-vector 1 Ed25519 seed
`9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60` and public key
`d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a`.
These are published test credentials and must never be used outside fixtures.

Both implementations verify this exact signing preimage without parsing or reserializing the payload:

```text
UTF8("cortexkit-chaos-control-envelope") || 0x00 ||
UTF8(schemaVersion) || 0x00 ||
ASCII(decimal protocolVersion) || 0x00 ||
UTF8(payloadType) || 0x00 ||
base64_decode(payloadBase64)
```

The NUL-delimited schema and protocol context prevents a signature from being moved to another wire version or payload type. `payloadSha256` independently checks the same decoded payload bytes before signature verification.

Generation grant responses carry a separately signed host witness. Its exact preimage is `UTF8("cortexkit-chaos-host-witness") || 0x00 || base64_decode(payloadBase64)`, and its key must have the `host-witness` trust role. The shared corpus also fixes the safe-integer and 1 MiB decoded-payload boundaries so TypeScript and Rust cannot drift.
The adverse keyring corpus covers all 14 ZIP-215 encodings that `ed25519-dalek` maps to the eight small-order points. TypeScript performs equivalent cofactor-based point validation while rejecting non-canonical aliases more strictly.
