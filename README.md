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

### Authenticated encryption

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
