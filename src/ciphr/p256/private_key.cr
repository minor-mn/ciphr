require "random/secure"
require "./base_table"
require "./public_key"
require "../hmac"

module Ciphr::P256
  # Raised when a private key fails validation.
  class InvalidPrivateKey < Exception
  end

  # A private key on the NIST P-256 curve.
  #
  # The computation has no secret-dependent branches or memory accesses in the
  # source code. The compiler gives no guarantee beyond that.
  #
  # ```
  # key = Ciphr::P256::PrivateKey.generate
  # signature = key.sign(message)             # => 64 bytes (ES256)
  # key.public_key.verify(message, signature) # => true
  #
  # key.shared_secret(peer_public_key) # => 32 bytes, the same on both sides
  # ```
  class PrivateKey
    # Size in bytes of a private key.
    KEY_SIZE = 32

    @key : Bytes

    # The public key that belongs to this key.
    getter public_key : PublicKey do
      x, y = BaseTable.instance.multiply(UInt256.decode(@key))
      PublicKey.new(UInt256.encode(x), UInt256.encode(y))
    end

    # Generates a random private key.
    def self.generate : PrivateKey
      loop do
        key = Random::Secure.random_bytes(KEY_SIZE)
        return new(key) if PrivateKey.scalar?(UInt256.decode(key))
      end
    end

    # Loads a private key from a 32-byte big-endian integer, like the `d` of a
    # JWK after Base64url decoding.
    #
    # Raises `InvalidPrivateKey` unless it is at least 1 and less than the order
    # of the curve.
    def initialize(key : Bytes)
      raise InvalidPrivateKey.new("private key must be #{KEY_SIZE} bytes") unless key.size == KEY_SIZE
      raise InvalidPrivateKey.new("private key out of range") unless PrivateKey.scalar?(UInt256.decode(key))
      @key = key.dup
    end

    # Returns the ES256 signature (ECDSA with P-256 and SHA-256) of *message*.
    #
    # It is the 64-byte concatenation r || s, each a 32-byte big-endian integer.
    # The same message always gets the same signature (RFC 6979).
    def sign(message : Bytes) : Bytes
      n = ORDER
      e = n.reduce(UInt256.decode(Digest::SHA256.digest(message)))
      d = n.to_montgomery(UInt256.decode(@key))

      each_nonce(UInt256.encode(e)) do |k|
        x, _ = BaseTable.instance.multiply(k)
        r = n.reduce(x)

        # s = (e + r * d) / k
        sum = n.add(n.to_montgomery(e), n.mul(n.to_montgomery(r), d))
        s = n.from_montgomery(n.mul(sum, n.inverse(n.to_montgomery(k))))
        next if r == UInt256::ZERO || s == UInt256::ZERO

        signature = Bytes.new(PublicKey::SIGNATURE_SIZE)
        UInt256.encode(r).copy_to(signature)
        UInt256.encode(s).copy_to(signature + 32)
        return signature
      end
    end

    # :ditto:
    def sign(message) : Bytes
      sign(message.to_slice)
    end

    # Returns the secret shared with the owner of *peer_public_key* (ECDH): the x
    # coordinate of the common point, 32 bytes big-endian.
    #
    # It is not uniformly random: derive keys from it with a hash instead of
    # using it as a key.
    def shared_secret(peer_public_key : PublicKey) : Bytes
      # Not infinity: the order of the curve is prime and the key is less.
      point = CompletePoint.from_affine(UInt256.decode(peer_public_key.x), UInt256.decode(peer_public_key.y))
      x, _ = (point * UInt256.decode(@key)).affine
      UInt256.encode(x)
    end

    # Returns the 32 bytes of the private key, to store it.
    def to_slice : Bytes
      @key.dup
    end

    # Does not reveal the key.
    def inspect(io : IO) : Nil
      to_s(io)
    end

    # Returns whether 1 <= *value* < n, without leaking anything else.
    protected def self.scalar?(value : Limbs) : Bool
      _, below_one = UInt256.sub(value, UInt256::ONE)
      _, below_n = UInt256.sub(value, ORDER.value)
      (below_n & (below_one ^ 1)) == 1
    end

    # Yields secret numbers derived from the key and the reduced message *hash*
    # (RFC 6979, section 3.2), until the block returns. The first one is
    # practically always used.
    private def each_nonce(hash : Bytes, & : Limbs ->) : NoReturn
      v = Bytes.new(32, 1_u8)
      k = Bytes.new(32)
      2.times do |i|
        k = hmac(k, v, Bytes[i], @key, hash)
        v = hmac(k, v)
      end

      loop do
        v = hmac(k, v)
        nonce = UInt256.decode(v)
        yield nonce if PrivateKey.scalar?(nonce)
        k = hmac(k, v, Bytes[0])
        v = hmac(k, v)
      end
    end

    private def hmac(key : Bytes, *data : Bytes) : Bytes
      HMAC.digest(Algorithm::SHA256, key, Slice.join(data))
    end
  end
end
