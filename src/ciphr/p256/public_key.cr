require "./point"
require "../algorithm"

module Ciphr::P256
  # Raised when a public key fails validation.
  class InvalidPublicKey < Exception
  end

  # A validated public key (an affine point) on the NIST P-256 curve.
  #
  # ```
  # key = Ciphr::P256::PublicKey.new(x, y) # raises InvalidPublicKey if invalid
  # key.x                                  # => 32 bytes, big-endian
  # key.verify(message, signature)         # => true or false (ES256)
  # ```
  struct PublicKey
    # Size in bytes of each coordinate.
    COORDINATE_SIZE = 32

    # Size in bytes of a signature (r || s).
    SIGNATURE_SIZE = 64

    # The affine x coordinate, 32 bytes big-endian.
    getter x : Bytes

    # The affine y coordinate, 32 bytes big-endian.
    getter y : Bytes

    # Loads a public key from its 32-byte big-endian coordinates.
    #
    # Raises `InvalidPublicKey` unless the point is not the point at infinity,
    # 0 < x, y < p, and the point is on the curve.
    def initialize(x : Bytes, y : Bytes)
      unless x.size == COORDINATE_SIZE && y.size == COORDINATE_SIZE
        raise InvalidPublicKey.new("coordinates must be #{COORDINATE_SIZE} bytes each")
      end

      px = UInt256.decode(x)
      py = UInt256.decode(y)

      # An affine pair cannot encode the point at infinity; all-zero is the
      # conventional stand-in for it.
      if px == UInt256::ZERO && py == UInt256::ZERO
        raise InvalidPublicKey.new("point at infinity")
      end

      {px, py}.each do |coordinate|
        unless coordinate != UInt256::ZERO && UInt256.compare(coordinate, FIELD.value) < 0
          raise InvalidPublicKey.new("coordinate out of range")
        end
      end

      raise InvalidPublicKey.new("point is not on the curve") unless Point.on_curve?(px, py)

      @x = x.dup
      @y = y.dup
    end

    # Returns the key if the coordinates are valid, `nil` otherwise.
    def self.new?(x : Bytes, y : Bytes) : PublicKey?
      new(x, y)
    rescue InvalidPublicKey
      nil
    end

    # Verifies an ECDSA signature of *message*: ES256, or with another hash than
    # SHA-256, as some certificates have. Only SHA-2 is supported.
    #
    # *signature* is the 64-byte concatenation r || s, each a 32-byte
    # big-endian integer. Returns `false` for a malformed signature.
    def verify(message : Bytes, signature : Bytes, algorithm : Algorithm = Algorithm::SHA256) : Bool
      unless algorithm.sha256? || algorithm.sha384? || algorithm.sha512?
        raise ArgumentError.new("unsupported algorithm #{algorithm}")
      end
      return false unless signature.size == SIGNATURE_SIZE

      r = UInt256.decode(signature[0, 32])
      s = UInt256.decode(signature[32, 32])
      return false unless scalar?(r) && scalar?(s)

      n = ORDER
      # The leftmost 256 bits of the hash
      e = n.reduce(UInt256.decode(algorithm.new_digest.update(message).final[0, COORDINATE_SIZE]))

      w = n.inverse(n.to_montgomery(s))
      u1 = n.from_montgomery(n.mul(n.to_montgomery(e), w))
      u2 = n.from_montgomery(n.mul(n.to_montgomery(r), w))

      q = Point.from_affine(UInt256.decode(@x), UInt256.decode(@y))
      point = Point.multiply_add(u1, G, u2, q)
      return false if point.infinity?

      n.reduce(point.affine_x) == r
    end

    # :ditto:
    def verify(message, signature : Bytes, algorithm : Algorithm = Algorithm::SHA256) : Bool
      verify(message.to_slice, signature, algorithm)
    end

    # Returns whether 1 <= *value* < n.
    private def scalar?(value : Limbs) : Bool
      value != UInt256::ZERO && UInt256.compare(value, ORDER.value) < 0
    end
  end
end
