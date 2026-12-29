require "./point"
require "./scalar"
require "../digest/sha512"

# Ed25519 signatures (RFC 8032).
module Ciphr::Ed25519
  # Raised when a public key is not the encoding of a point on the curve.
  class InvalidPublicKey < Exception
  end

  # An Ed25519 public key.
  #
  # ```
  # key = Ciphr::Ed25519::PublicKey.new(bytes) # raises InvalidPublicKey if invalid
  # key.verify(message, signature)             # => true or false
  # ```
  struct PublicKey
    # Size in bytes of a public key.
    KEY_SIZE = 32

    # Size in bytes of a signature.
    SIGNATURE_SIZE = 64

    @key : Bytes

    # The negated point -A.
    @negated : Point

    # Loads a public key from its 32 bytes.
    #
    # Raises `InvalidPublicKey` if they do not encode a point on the curve.
    def initialize(key : Bytes)
      raise InvalidPublicKey.new("public key must be #{KEY_SIZE} bytes") unless key.size == KEY_SIZE
      point = Point.decode?(key) || raise InvalidPublicKey.new("public key is not a point on the curve")
      @key = key.dup
      @negated = point.negate
    end

    # Returns the key if it is valid, `nil` otherwise.
    def self.new?(key : Bytes) : PublicKey?
      new(key)
    rescue InvalidPublicKey
      nil
    end

    # Verifies a 64-byte Ed25519 *signature* of *message*. Returns `false` for a
    # malformed signature.
    def verify(message : Bytes, signature : Bytes) : Bool
      return false unless signature.size == SIGNATURE_SIZE

      r = signature[0, 32]
      s = Scalar.decode(signature[32, 32])
      return false unless Scalar.canonical?(s)

      k = Scalar.reduce(Digest::SHA512.new.update(r).update(@key).update(message).final)

      # s B = R + k A
      Point.multiply_add(s, k, @negated).encode == r
    end

    # :ditto:
    def verify(message, signature : Bytes) : Bool
      verify(message.to_slice, signature)
    end

    # Returns the 32 bytes of the key.
    def to_slice : Bytes
      @key.dup
    end

    def_equals_and_hash @key
  end
end
