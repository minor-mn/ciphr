# ciphr

Cryptographic primitives in pure Crystal. No OpenSSL (LibCrypto) or GMP bindings.

## Installation

Add the dependency to your `shard.yml` and run `shards install`:

```yaml
dependencies:
  ciphr:
    github: minor-mn/ciphr
```

## Usage

```crystal
require "ciphr"
```

### Digests

`Ciphr::Digest::MD5`, `SHA1`, `SHA256` and `SHA512` implement the standard
library's `Digest` interface.

```crystal
Ciphr::Digest::SHA256.hexdigest("abc") # => "ba7816bf..."
Ciphr::Digest::SHA256.digest("abc")    # => Bytes

digest = Ciphr::Digest::SHA1.new
digest.update("a").update("bc")
digest.final # => Bytes
```

### TurboSHAKE and KangarooTwelve

`Ciphr::Digest::TurboSHAKE128`, `TurboSHAKE256`, `KT128` and `KT256`
(RFC 9861) implement the same interface, with a configurable output size.

```crystal
Ciphr::Digest::KT128.hexdigest("abc")         # 32-byte output (KT256: 64)
Ciphr::Digest::TurboSHAKE128.hexdigest("abc") # 32-byte output (TurboSHAKE256: 64)

# With a customization string and output size in bytes
Ciphr::Digest::KT128.new(customization: "my app", digest_size: 100).update("abc").final

# With a domain separation byte (0x01..0x7f, default 0x1f)
Ciphr::Digest::TurboSHAKE128.new(domain: 0x01, digest_size: 100).update("abc").final
```

### HMAC

```crystal
Ciphr::HMAC.hexdigest(Ciphr::Algorithm::SHA256, "key", "data") # => "5031fe3d..."
Ciphr::HMAC.digest(:sha1, "key", "data")                       # => Bytes

# With a digest instance
Ciphr::HMAC.digest(Ciphr::Digest::SHA512.new, "key", "data")

# With any `::Digest` implementation and its block size in bytes
Ciphr::HMAC.digest(some_digest, 64, "key", "data")
```

`Ciphr::Algorithm` has `MD5`, `SHA1`, `SHA256` and `SHA512`.

### P-256 public keys

`Ciphr::P256::PublicKey` loads a public key from its 32-byte big-endian
coordinates and validates it: not the point at infinity, `0 < x, y < p`, and
on the curve.

```crystal
key = Ciphr::P256::PublicKey.new(x, y) # raises Ciphr::P256::InvalidPublicKey
key.x                                  # => Bytes (32 bytes)
key.y                                  # => Bytes (32 bytes)

Ciphr::P256::PublicKey.new?(x, y) # => PublicKey or nil
```

`#verify` checks an ES256 signature (ECDSA with P-256 and SHA-256). The
signature is the 64-byte concatenation `r || s`.

```crystal
key.verify(message, signature) # => true or false
```

### ChaCha20-Poly1305

`Ciphr::ChaCha20Poly1305` is the standard AEAD of RFC 8439. The key is 32 random
bytes, the nonce 12 bytes and the tag 16 bytes.

```crystal
box = Ciphr::ChaCha20Poly1305.new(key)

# aad (optional) is authenticated but not encrypted
ciphertext, tag = box.encrypt(nonce, plaintext, aad)
box.decrypt(nonce, ciphertext, tag, aad) # raises Ciphr::AuthenticationError if invalid
```

Never use a nonce twice with the same key. The nonce is short, so prefer a
counter over random nonces unless the key encrypts few messages.

### Twofish with TurboSHAKE

`Ciphr::TwofishTurboSHAKE` encrypts with Twofish-256-CTR and authenticates with
TurboSHAKE256. The key is 32 random bytes, the nonce 24 bytes and the tag 32
bytes. Never use a nonce twice with the same key; random nonces are fine.

This is a custom construction, not a standard. It is specified in
[twofish_turbo_shake.cr](src/ciphr/twofish_turbo_shake.cr).

```crystal
box = Ciphr::TwofishTurboSHAKE.new(key)
nonce = Random::Secure.random_bytes(24)

# aad (optional) is authenticated but not encrypted
ciphertext, tag = box.encrypt(nonce, plaintext, aad)
box.decrypt(nonce, ciphertext, tag, aad) # raises Ciphr::AuthenticationError if invalid
```

For large data, the stream methods encrypt from one `IO` to another in 64 KiB
chunks (see `chunk_size`), each with its own tag. The nonce is not written to
the output.

```crystal
box.encrypt_stream(nonce, input, output, aad)
box.decrypt_stream(nonce, input, output, aad)
```

`decrypt_stream` writes each chunk once it is authenticated. If it raises
`Ciphr::AuthenticationError`, the stream was modified or truncated: discard what
has been written.

### X25519 key agreement

`Ciphr::X25519::PrivateKey` implements X25519 (RFC 7748). Both sides compute the
same shared secret from their own private key and the peer's public key.

```crystal
key = Ciphr::X25519::PrivateKey.generate
key.public_key # => Bytes (32 bytes), send this to the peer

# raises Ciphr::X25519::InvalidPublicKey for malformed and low-order public keys
secret = key.shared_secret(peer_public_key) # => Bytes (32 bytes)

key.to_slice                              # => Bytes (32 bytes), to store the key
Ciphr::X25519::PrivateKey.new(stored_key) # loads it again
```

Do not use the shared secret as a key directly. Hash it together with both
public keys, in an order both sides agree on:

```crystal
session_key = Ciphr::Digest::KT256.new(customization: "my app v1", digest_size: 32)
  .update(secret).update(client_public_key).update(server_public_key).final
```

X25519 alone does not authenticate the peer: the public keys must be verified by
other means.

### Twofish

`Ciphr::Twofish` is the bare block cipher, for study and experiments. It has no
mode of operation or authentication: to encrypt data, use
`Ciphr::TwofishTurboSHAKE`.

```crystal
cipher = Ciphr::Twofish.new(key) # 16, 24 or 32 bytes
block = Bytes.new(16)
cipher.encrypt_block(plaintext, block) # plaintext is 16 bytes
cipher.decrypt_block(block, block)     # in place
```

## Development

```sh
crystal spec
```
