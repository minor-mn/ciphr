require "./point"
require "../algorithm"

module Ciphr::P384
  # Raised when a public key fails validation.
  class InvalidPublicKey < Exception
  end

  # A validated public key (an affine point) on the NIST P-384 curve.
  #
  # ```
  # key = Ciphr::P384::PublicKey.new(x, y) # raises InvalidPublicKey if invalid
  # key.x                                  # => 48 bytes, big-endian
  # key.verify(message, signature)         # => true or false (ES384)
  # ```
  struct PublicKey
    # Size in bytes of each coordinate.
    COORDINATE_SIZE = 48

    # Size in bytes of a signature (r || s).
    SIGNATURE_SIZE = 96

    # The affine x coordinate, 48 bytes big-endian.
    getter x : Bytes

    # The affine y coordinate, 48 bytes big-endian.
    getter y : Bytes

    # Loads a public key from its 48-byte big-endian coordinates.
    #
    # Raises `InvalidPublicKey` unless the point is not the point at infinity,
    # 0 < x, y < p, and the point is on the curve.
    def initialize(x : Bytes, y : Bytes)
      unless x.size == COORDINATE_SIZE && y.size == COORDINATE_SIZE
        raise InvalidPublicKey.new("coordinates must be #{COORDINATE_SIZE} bytes each")
      end

      px = UInt384.decode(x)
      py = UInt384.decode(y)

      # An affine pair cannot encode the point at infinity; all-zero is the
      # conventional stand-in for it.
      if px == UInt384::ZERO && py == UInt384::ZERO
        raise InvalidPublicKey.new("point at infinity")
      end

      {px, py}.each do |coordinate|
        unless coordinate != UInt384::ZERO && UInt384.compare(coordinate, FIELD.value) < 0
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

    # Verifies an ECDSA signature of *message*: ES384, or with another hash than
    # SHA-384, as some certificates have. Only SHA-2 is supported.
    #
    # *signature* is the 96-byte concatenation r || s, each a 48-byte
    # big-endian integer. Returns `false` for a malformed signature.
    def verify(message : Bytes, signature : Bytes, algorithm : Algorithm = Algorithm::SHA384) : Bool
      unless algorithm.sha256? || algorithm.sha384? || algorithm.sha512?
        raise ArgumentError.new("unsupported algorithm #{algorithm}")
      end
      return false unless signature.size == SIGNATURE_SIZE

      r = UInt384.decode(signature[0, COORDINATE_SIZE])
      s = UInt384.decode(signature[COORDINATE_SIZE, COORDINATE_SIZE])
      return false unless scalar?(r) && scalar?(s)

      n = ORDER
      e = n.reduce(hash(message, algorithm))

      w = n.inverse(n.to_montgomery(s))
      u1 = n.from_montgomery(n.mul(n.to_montgomery(e), w))
      u2 = n.from_montgomery(n.mul(n.to_montgomery(r), w))

      q = Point.from_affine(UInt384.decode(@x), UInt384.decode(@y))
      point = Point.multiply_add(u1, G, u2, q)
      return false if point.infinity?

      n.reduce(point.affine_x) == r
    end

    # :ditto:
    def verify(message, signature : Bytes, algorithm : Algorithm = Algorithm::SHA384) : Bool
      verify(message.to_slice, signature, algorithm)
    end

    # Returns the leftmost 384 bits of the hash as an integer.
    private def hash(message : Bytes, algorithm : Algorithm) : Limbs
      hash = algorithm.new_digest.update(message).final
      bytes = Bytes.new(COORDINATE_SIZE)
      size = Math.min(hash.size, bytes.size)
      hash[0, size].copy_to(bytes + (bytes.size - size))
      UInt384.decode(bytes)
    end

    # Returns whether 1 <= *value* < n.
    private def scalar?(value : Limbs) : Bool
      value != UInt384::ZERO && UInt384.compare(value, ORDER.value) < 0
    end
  end
end
