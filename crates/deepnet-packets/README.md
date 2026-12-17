# Protocol editor

This crate parses, edits and generates files. It has no network send API.

`PacketDocument::detect` identifies a complete supported message. `parse` selects
the format explicitly. `generate` builds a structural template. `edit` returns a
new validated document, preserving the original bytes. Unknown edits fail.

The editor validates the wire format independently from Wireshark. Its tests
also compare six supported dissectors with the locally provisioned TShark.
Discord discovery is checked against its documented fixed layout because the
bundled Wireshark has no Discord discovery dissector.

| Format | Supported edits | Limits |
| --- | --- | --- |
| TLS ClientHello | SNI, ALPN, padding, size, extension removal/order, random, session ID, ciphers | Complete ClientHello only. PSK/ECH must be removed before changing authenticated ClientHello bytes. Removing PSK also removes early_data. |
| QUIC client Initial v1/v2 | ClientHello fields, PADDING frames, total size, version, CID, token, packet number | Initial AEAD and header protection are recalculated. Original client DCID and a packet number fitting the encoded width must be available. Server Initial, Retry and 1-RTT are not edited. |
| STUN | Type, transaction ID, attributes, padding, size | HMAC key required for authenticated edits. FINGERPRINT is always recalculated. Target size is aligned to four bytes. |
| HTTP/1 | Method, target, Host and non-framing headers, X-Padding, size | Complete request; rejects ambiguous Content-Length/Transfer-Encoding and invalid framing. Body is preserved. |
| DTLS ClientHello | TLS-style fields, padding, size | Epoch zero. Reassembles complete nonconflicting ClientHello fragments in supplied records; normalizes output to one record. |
| WireGuard handshake | Sender/receiver index with MAC1 recalculation | Fixed sizes, no padding. `receiver_public_key` required for index edits and `cookie_key` for a nonzero MAC2. Noise encrypted fields stay read-only. Generated templates are not authenticated handshakes. |
| Discord IP discovery | Type, SSRC, address, port | Fixed 74-byte current format; changing a request to response requires an address. |

`padding` means TLS padding extension bytes for TLS/DTLS, outer PADDING frames
for QUIC, STUN PADDING attribute bytes, or X-Padding value bytes for HTTP.
`target_size` includes TLS/DTLS record headers or the complete UDP payload.

Multiple TLS records may carry one ClientHello. Messages following that
ClientHello are rejected rather than discarded. Unknown extensions and GREASE
are preserved. QUIC CRYPTO fragments can be out of order or overlapping if their
bytes agree. Use `from_quic_datagrams` to join fragments across client Initial
datagrams; its result is a synthetic Initial, not the original datagrams.

`CryptoStatus::Verified` for QUIC means Initial AEAD is valid. Those public
Initial keys do not authenticate a peer. For STUN it means the supplied key
verified MESSAGE-INTEGRITY. A valid ClientHello template cannot continue the
captured TLS session because private key exchange state is unavailable.

Valid editable `fields` keys:

- TLS/DTLS: `random`, `session_id`, `cipher_suites` (hex, comma-separated ciphers).
- QUIC: the above plus `version` (hex), `dcid`, `scid`, `token` (hex),
  `packet_number` (decimal). SCID changes also update its transport parameter.
- STUN: `message_type` (hex), `transaction_id` (hex), `attribute:xxxx` (hex).
  Integrity and fingerprint attributes cannot be changed through that escape.
- HTTP: `method`, `path`, `host`, `header:Name`.
- WireGuard: `sender_index`, `receiver_index` (decimal),
  `receiver_public_key`, `cookie_key` (hex).
- Discord: `type`, `ssrc`, `port` (decimal), `address` (IP string).

All protocol inspectors expose additional metadata which may be read-only.
Malformed/truncated lengths, duplicate critical fields and conflicts fail
without assertions. Message and reassembly allocations have explicit limits.
