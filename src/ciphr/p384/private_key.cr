require "random/secure"
require "./base_table"
require "./public_key"
require "../hmac"

module Ciphr::P384
  # Raised when a private key fails validation.
  class InvalidPrivateKey < Exception
  end

  # A private key on the NIST P-384 curve.
  #
  # The computation has no secret-dependent branches or memory accesses in the
  # source code. The compiler gives no guarantee beyond that.
  #
  # ```
  # key = Ciphr::P384::PrivateKey.generate
  # signature = key.sign(message)             # => 96 bytes (ES384)
  # key.public_key.verify(message, signature) # => true
  #
  # key.shared_secret(peer_public_key) # => 48 bytes, the same on both sides
  # ```
  class PrivateKey
    # Size in bytes of a private key.
    KEY_SIZE = 48

    @key : Bytes

    # The public key that belongs to this key.
    getter public_key : PublicKey do
      x, y = BaseTable.instance.multiply(UInt384.decode(@key))
      PublicKey.new(UInt384.encode(x), UInt384.encode(y))
    end

    # Generates a random private key.
    def self.generate : PrivateKey
      loop do
        key = Random::Secure.random_bytes(KEY_SIZE)
        return new(key) if PrivateKey.scalar?(UInt384.decode(key))
      end
    end

    # Loads a private key from a 48-byte big-endian integer, like the `d` of a
    # JWK after Base64url decoding.
    #
    # Raises `InvalidPrivateKey` unless it is at least 1 and less than the order
    # of the curve.
    def initialize(key : Bytes)
      raise InvalidPrivateKey.new("private key must be #{KEY_SIZE} bytes") unless key.size == KEY_SIZE
      raise InvalidPrivateKey.new("private key out of range") unless PrivateKey.scalar?(UInt384.decode(key))
      @key = key.dup
    end

    # Returns the ES384 signature (ECDSA with P-384 and SHA-384) of *message*.
    #
    # It is the 96-byte concatenation r || s, each a 48-byte big-endian integer.
    # The same message always gets the same signature (RFC 6979).
    def sign(message : Bytes) : Bytes
      n = ORDER
      e = n.reduce(UInt384.decode(Digest::SHA384.digest(message)))
      d = n.to_montgomery(UInt384.decode(@key))

      each_nonce(UInt384.encode(e)) do |k|
        x, _ = BaseTable.instance.multiply(k)
        r = n.reduce(x)

        # s = (e + r * d) / k
        sum = n.add(n.to_montgomery(e), n.mul(n.to_montgomery(r), d))
        s = n.from_montgomery(n.mul(sum, n.inverse(n.to_montgomery(k))))
        next if r == UInt384::ZERO || s == UInt384::ZERO

        signature = Bytes.new(PublicKey::SIGNATURE_SIZE)
        UInt384.encode(r).copy_to(signature)
        UInt384.encode(s).copy_to(signature + KEY_SIZE)
        return signature
      end
    end

    # :ditto:
    def sign(message) : Bytes
      sign(message.to_slice)
    end

    # Returns the secret shared with the owner of *peer_public_key* (ECDH): the x
    # coordinate of the common point, 48 bytes big-endian.
    #
    # It is not uniformly random: derive keys from it with a hash instead of
    # using it as a key.
    def shared_secret(peer_public_key : PublicKey) : Bytes
      # Not infinity: the order of the curve is prime and the key is less.
      point = CompletePoint.from_affine(UInt384.decode(peer_public_key.x), UInt384.decode(peer_public_key.y))
      x, _ = (point * UInt384.decode(@key)).affine
      UInt384.encode(x)
    end

    # Returns the 48 bytes of the private key, to store it.
    def to_slice : Bytes
      @key.dup
    end

    # Does not reveal the key.
    def inspect(io : IO) : Nil
      to_s(io)
    end

    # Returns whether 1 <= *value* < n, without leaking anything else.
    protected def self.scalar?(value : Limbs) : Bool
      _, below_one = UInt384.sub(value, UInt384::ONE)
      _, below_n = UInt384.sub(value, ORDER.value)
      (below_n & (below_one ^ 1)) == 1
    end

    # Yields secret numbers derived from the key and the reduced message *hash*
    # (RFC 6979, section 3.2), until the block returns. The first one is
    # practically always used.
    private def each_nonce(hash : Bytes, & : Limbs ->) : NoReturn
      v = Bytes.new(KEY_SIZE, 1_u8)
      k = Bytes.new(KEY_SIZE)
      2.times do |i|
        k = hmac(k, v, Bytes[i], @key, hash)
        v = hmac(k, v)
      end

      loop do
        v = hmac(k, v)
        nonce = UInt384.decode(v)
        yield nonce if PrivateKey.scalar?(nonce)
        k = hmac(k, v, Bytes[0])
        v = hmac(k, v)
      end
    end

    private def hmac(key : Bytes, *data : Bytes) : Bytes
      HMAC.digest(Algorithm::SHA384, key, Slice.join(data))
    end
  end
end
