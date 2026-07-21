# Chaos wire golden fixtures

The valid envelope uses the public RFC 8032 test-vector 1 Ed25519 seed
`9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60` and public key
`d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a`.
These are published test credentials and must never be used outside fixtures.

Both implementations verify this exact signing preimage without parsing or reserializing the payload:

```text
UTF8("cortexkit-chaos-control-envelope/v2") || 0x00 ||
U32BE(len(schemaVersion)) || UTF8(schemaVersion) ||
U32BE(len(protocolVersion)) || ASCII(decimal protocolVersion) ||
U32BE(len(payloadType)) || UTF8(payloadType) ||
U32BE(len(keyId)) || UTF8(keyId) ||
U32BE(len(payload)) || base64_decode(payloadBase64)
```

The length-prefixed schema, protocol, payload type, key identity, and payload context prevent a signature from being moved to another wire version or payload type. `payloadSha256` independently checks the same decoded payload bytes before signature verification.

Generation grant requests are signed by their embedded ephemeral key, and `keyId` is the SHA-256 fingerprint of that key's Ed25519 SPKI. The request becomes authority only after an opaque native Kubernetes TokenReview binds its token digest and workload identity. Generation grant responses carry a separately signed host witness. Its exact preimage is `UTF8("cortexkit-chaos-host-witness") || 0x00 || base64_decode(payloadBase64)`, and its key must have the `host-witness` trust role. The shared corpus also fixes the safe-integer and 1 MiB decoded-payload boundaries so TypeScript and Rust cannot drift.
The adverse corpus covers all 14 ZIP-215 encodings that `ed25519-dalek` maps to the eight small-order points plus on-curve public-key and signature-R encodings with nontrivial torsion components. TypeScript uses bounded extended-Edwards scalar multiplication to require `[8]P != identity` and `[L]P == identity`; Rust applies the equivalent pinned `curve25519-dalek` canonical, small-order, and torsion-free predicates before `ed25519-dalek::verify_strict`.

`authority-parity.v1.json` is consumed directly by the real TypeScript and Rust validators. Its canonical RFC3339 policy is `YYYY-MM-DDTHH:mm:ss[.1-9 digits](Z|+HH:MM|-HH:MM)`: uppercase `T`/`Z`, Gregorian years 0001-9999, seconds 00-59 (leap seconds are rejected), and numeric offsets 00:00-23:59. The unknown-local-offset form `-00:00` is rejected, while `Z` and `+00:00` identify UTC instants. Both implementations convert valid timestamps to exact integer nanoseconds before ordering them; neither relies on a platform date parser or floating-point time.

## Chaos-aimock v3 normalized native corpus

`aimock-authority.v3.normalized.json` is generated only by the Rust `generate_aimock_v3_fixture` binary. The generator appends canonical payloads through the shipped `chaos.native-store-frame/v3` encoder to real file descriptors, calls `fsync`, rereads exact bytes from the same descriptor, verifies stable `fstat` metadata, closes, reopens, and replays before projecting host-specific file identities to declared test-only semantic slots.

The normalized frame version and slot receipts are deliberately non-production test types. TypeScript can validate and consume those checked vectors but has no native-frame encoder, append preview, Store receipt constructor, or authority conversion. The semantic role plan is explicit and bijective; it never assigns slots by traversal order or by sorting device/inode tuples. The corpus retains v2 fixtures because production cutover has not occurred.

The corrected v3 corpus covers every frozen action/transaction, episode/provider, operation/runner, lifecycle, and recovery schema. Only durable Store record schemas enter `ProductionActualStoreCorpus`, through the secure preopened-directory `openat` path and their exact authority, command, episode, or audit journal. Non-Store transport and envelope schemas remain deterministic signed fixed inputs. The coverage manifest distinguishes real-chain schemas from fixed schema, union, null, error, cause, and signature vectors.

After append/fsync/same-descriptor reread, close/reopen, and replay, only verified output enters the separate `chaos.test-only.*` normalizer. Canonical encoded inner values are recursively normalized, digest/length joins are recomputed, and normalized signed vectors are re-signed with deterministic fixture-only Ed25519 keys. Normalized identities and receipts have no production deserializer or conversion.

The v3 sources remain offline/parity and native-wire infrastructure only. Current v2 production inspection paths remain unchanged until the later native sidecar cutover; no listener, socket bind, chart route, or public `AuthorityContext` is introduced here.

The v3 corpus also carries a serializer-backed representative recovery plan with all four embedded pre-recovery inventory root preimages, the raw canonical-size measurement table used to select the generated 256 KiB aggregate cap, exact cap-boundary metadata vectors, and a Store-observed historical plan locator. Production-shaped bytes are parsed before normalization. Normalized directory identities, file identities, heads, and canonical-byte wrappers use only `chaos.test-only.*` tags and therefore cannot enter either production parser. The historical durability vector changes only a hypothetical current physical-state value and preserves the located plan bytes and all four historical roots; it is schema/corpus evidence, not an effect-execution claim.
The same measurement vector records raw physical content separately from canonical metadata: command bundles are 8 files / 920 total bytes / 115 maximum, ingress bodies are 8 / 888 / 111, and the combined total is 1,808 bytes. Exact boundary vectors share the generated 128 MiB aggregate content-scan constant; the production rule keeps the existing 10 MiB and 4 MiB per-file caps, checks the aggregate before each file read, and requires fixed-buffer streaming rather than aggregate allocation.
