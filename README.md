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

## Development

```sh
crystal spec
```
