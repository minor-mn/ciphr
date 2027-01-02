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

`Ciphr::Digest::MD5`, `SHA1`, `SHA256`, `SHA384` and `SHA512` implement the
standard library's `Digest` interface.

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

### SHA-3 and SHAKE

`Ciphr::Digest::SHA3_256`, `SHA3_512`, `SHAKE128` and `SHAKE256` (FIPS 202)
implement the same interface.

```crystal
Ciphr::Digest::SHA3_256.hexdigest("abc")
Ciphr::Digest::SHAKE128.new(digest_size: 100).update("abc").final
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

`Ciphr::Algorithm` has `MD5`, `SHA1`, `SHA256`, `SHA384` and `SHA512`.

### HKDF

`Ciphr::HKDF` derives keys from a secret (RFC 5869), like the result of a key
agreement. It is not suitable for passwords.

```crystal
Ciphr::HKDF.derive(:sha256, secret, 32, salt: salt, info: "my app v1") # => Bytes (32 bytes)

# Several keys from one secret
key = Ciphr::HKDF.extract(:sha256, salt, secret)
Ciphr::HKDF.expand(:sha256, key, "client", 32)
Ciphr::HKDF.expand(:sha256, key, "server", 32)
```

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

# With another hash: SHA384 or SHA512
key.verify(message, signature, :sha384)
```

### P-256 private keys

`Ciphr::P256::PrivateKey` signs with ES256. The same message always gets the same
signature (deterministic ECDSA, RFC 6979).

```crystal
key = Ciphr::P256::PrivateKey.generate
signature = key.sign(message)             # => Bytes (64 bytes, r || s)
key.public_key.verify(message, signature) # => true

key.to_slice                            # => Bytes (32 bytes), to store the key
Ciphr::P256::PrivateKey.new(stored_key) # raises Ciphr::P256::InvalidPrivateKey
```

`#shared_secret` is the key agreement ECDH. Both sides compute the same secret from
their own private key and the peer's public key.

```crystal
peer = Ciphr::P256::PublicKey.new(x, y) # raises Ciphr::P256::InvalidPublicKey
secret = key.shared_secret(peer)        # => Bytes (32 bytes)
```

Do not use it as a key directly, but derive keys from it, for example with
[HKDF](#hkdf). As with [X25519](#x25519-key-agreement), the public keys must be
verified by other means.

### P-384 public keys

`Ciphr::P384::PublicKey` works like the P-256 one, with 48-byte coordinates and
96-byte signatures. `#verify` checks ES384 signatures (ECDSA with P-384 and
SHA-384), or others with the hash SHA256 or SHA512.

```crystal
key = Ciphr::P384::PublicKey.new(x, y) # raises Ciphr::P384::InvalidPublicKey
Ciphr::P384::PublicKey.new?(x, y)      # => PublicKey or nil

key.verify(message, signature) # => true or false (ES384)
key.verify(message, signature, :sha256)
```

### P-384 private keys

`Ciphr::P384::PrivateKey` works like the P-256 one, with 48-byte keys and secrets. It
signs with ES384 (ECDSA with P-384 and SHA-384).

```crystal
key = Ciphr::P384::PrivateKey.generate
signature = key.sign(message)             # => Bytes (96 bytes, r || s)
key.public_key.verify(message, signature) # => true

key.to_slice                     # => Bytes (48 bytes), to store the key
secret = key.shared_secret(peer) # => Bytes (48 bytes)
```

### RSA public keys

`Ciphr::RSA::PublicKey` verifies RSA signatures with PKCS#1 v1.5 (RS256, RS384,
RS512) and PSS (PS256, PS384, PS512) padding. It takes the big-endian modulus and exponent, like the `n` and `e` of a JWK after
Base64url decoding. The modulus must have 2048 to 16384 bits.

```crystal
key = Ciphr::RSA::PublicKey.new(n, e) # raises Ciphr::RSA::InvalidPublicKey
Ciphr::RSA::PublicKey.new?(n, e)      # => PublicKey or nil

key.verify(message, signature)     # => true or false (RS256)
key.verify_pss(message, signature) # => true or false (PS256)

# With another hash: SHA384 or SHA512
key.verify(message, signature, :sha384)
key.verify_pss(message, signature, :sha384)
```

The salt of a PSS signature must be as long as the hash, like in TLS and JWS. Pass
`salt_size` for another size.

### Ed25519 private keys

`Ciphr::Ed25519::PrivateKey` signs with Ed25519 (RFC 8032). The key is 32 random
bytes, the seed of the RFC.

```crystal
key = Ciphr::Ed25519::PrivateKey.generate
key = Ciphr::Ed25519::PrivateKey.new(bytes)

key.sign(message) # => 64 bytes
key.public_key    # => Ciphr::Ed25519::PublicKey
key.to_slice      # => 32 bytes, secret
```

### Ed25519 public keys

`Ciphr::Ed25519::PublicKey` verifies Ed25519 signatures (RFC 8032). The key is 32
bytes, the signature 64 bytes.

```crystal
key = Ciphr::Ed25519::PublicKey.new(bytes) # raises Ciphr::Ed25519::InvalidPublicKey
Ciphr::Ed25519::PublicKey.new?(bytes)      # => PublicKey or nil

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

For large data, `encrypt_stream` and `decrypt_stream` work from one `IO` to
another, see [Streams](#streams). The stream nonce is 24 bytes and may be random.
The stream format is not part of RFC 8439. It is specified in
[chacha20_poly1305.cr](src/ciphr/chacha20_poly1305.cr) and needs only HKDF-SHA256
and ChaCha20-Poly1305, so it can be read with Apple's CryptoKit, for example.

### AES-GCM

`Ciphr::AES256GCM` and `Ciphr::AES128GCM` have the same interface, with a 32-byte or
16-byte key, a 12-byte nonce and a 16-byte tag. Never use a nonce twice with the
same key.

They need a CPU with AES instructions, which nearly all x86-64 and most ARM64 CPUs
have. `new` raises `NotImplementedError` on others.

```crystal
Ciphr::AES256GCM.supported? # => true

box = Ciphr::AES256GCM.new(key)
ciphertext, tag = box.encrypt(nonce, plaintext, aad)
box.decrypt(nonce, ciphertext, tag, aad) # raises Ciphr::AuthenticationError if invalid
```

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

### Streams

`Ciphr::ChaCha20Poly1305` and `Ciphr::TwofishTurboSHAKE` can encrypt from one `IO`
to another in chunks, each with its own tag, using constant memory.

```crystal
nonce = Random::Secure.random_bytes(24)
box.encrypt_stream(nonce, input, output, aad)
box.decrypt_stream(nonce, input, output, aad)

# The chunk size is 64 KiB by default. It must be the same on both sides.
box.encrypt_stream(nonce, input, output, aad, chunk_size: 16 * 1024)
```

The nonce is not written to the output. `decrypt_stream` writes each chunk once it
is authenticated. If it raises `Ciphr::AuthenticationError`, the stream was
modified or truncated: discard what has been written.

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

### ML-KEM-768 key encapsulation

`Ciphr::MLKEM768` (FIPS 203) agrees on a shared secret that is expected to withstand
quantum computers. One side sends its public key, the other one answers with a
ciphertext.

```crystal
key = Ciphr::MLKEM768::PrivateKey.generate
key.public_key.to_slice # => Bytes (1184 bytes), send this to the peer

# The peer; raises Ciphr::MLKEM768::InvalidPublicKey for malformed keys
ciphertext, secret = Ciphr::MLKEM768::PublicKey.new(bytes).encapsulate

key.decapsulate(ciphertext) # => Bytes (32 bytes), the same secret

key.to_slice                                # => Bytes (64 bytes), the seed to store
Ciphr::MLKEM768::PrivateKey.new(stored_key) # loads it again
```

A modified ciphertext gives a different secret, not an error. Combine the secret
with one from X25519 by hashing both, to stay safe if either is broken.

### ML-DSA signatures

`Ciphr::MLDSA44`, `Ciphr::MLDSA65` and `Ciphr::MLDSA87` (FIPS 204) sign so that it is
expected to withstand quantum computers. They differ in their strength and sizes:

| | Public key | Signature |
|---|---|---|
| `MLDSA44` | 1312 bytes | 2420 bytes |
| `MLDSA65` | 1952 bytes | 3309 bytes |
| `MLDSA87` | 2592 bytes | 4627 bytes |

```crystal
key = Ciphr::MLDSA65::PrivateKey.generate
signature = key.sign(message)             # => Bytes (3309 bytes)
key.public_key.verify(message, signature) # => true

key.public_key.to_slice # => Bytes (1952 bytes), send this to the peer
# The peer; raises Ciphr::MLDSA::InvalidPublicKey for another size
Ciphr::MLDSA65::PublicKey.new(bytes).verify(message, signature)

key.to_slice                               # => Bytes (32 bytes), the seed to store
Ciphr::MLDSA65::PrivateKey.new(stored_key) # loads it again
```

A message gets another signature each time. `sign(message, deterministic: true)` gives
the same one. A context of up to 255 bytes tells what a signature is for, and it is
only valid with the same one:

```crystal
signature = key.sign(message, "invoice")
key.public_key.verify(message, signature, "invoice") # => true
key.public_key.verify(message, signature)            # => false
```

### ChaCha20-Poly1305 for SSH

`Ciphr::OpenSSHChaCha20Poly1305` is the cipher `chacha20-poly1305@openssh.com`, with a
64-byte key. It is only for SSH packets and differs from RFC 8439; for anything else
use `Ciphr::ChaCha20Poly1305`.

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
