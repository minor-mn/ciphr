require "./modulus"
require "../digest/sha256"

module Ciphr::RSA
  # Raised when a public key fails validation.
  class InvalidPublicKey < Exception
  end

  # An RSA public key.
  #
  # ```
  # key = Ciphr::RSA::PublicKey.new(n, e) # raises InvalidPublicKey if invalid
  # key.verify(message, signature)        # => true or false (RS256)
  # ```
  struct PublicKey
    # Accepted size of the modulus in bits. RS256 requires at least 2048.
    MODULUS_BITS = 2048..16384

    # DER encoding of a SHA-256 DigestInfo, up to the hash (RFC 8017, section
    # 9.2).
    private DIGEST_INFO = StaticArray[
      0x30_u8, 0x31_u8, 0x30_u8, 0x0d_u8, 0x06_u8, 0x09_u8, 0x60_u8, 0x86_u8, 0x48_u8, 0x01_u8,
      0x65_u8, 0x03_u8, 0x04_u8, 0x02_u8, 0x01_u8, 0x05_u8, 0x00_u8, 0x04_u8, 0x20_u8,
    ]

    # The modulus, big-endian without leading zeros.
    getter n : Bytes

    # The public exponent, big-endian without leading zeros.
    getter e : Bytes

    @modulus : Modulus
    @exponent : UInt64

    # Loads a public key from its big-endian modulus and exponent, like the `n`
    # and `e` of a JWK after Base64url decoding. Leading zeros are ignored.
    #
    # Raises `InvalidPublicKey` unless *n* is odd and has 2048 to 16384 bits, and
    # *e* is odd, at least 3 and has at most 64 bits.
    def initialize(n : Bytes, e : Bytes)
      @n = PublicKey.strip(n)
      @e = PublicKey.strip(e)

      bits = @n.empty? ? 0 : 8 * @n.size - @n[0].leading_zeros_count
      raise InvalidPublicKey.new("modulus size is out of range") unless MODULUS_BITS.includes?(bits)
      raise InvalidPublicKey.new("modulus is even") if @n[-1].even?

      raise InvalidPublicKey.new("exponent is out of range") if @e.size > 8
      @exponent = @e.reduce(0_u64) { |value, byte| value << 8 | byte }
      raise InvalidPublicKey.new("exponent is out of range") if @exponent < 3
      raise InvalidPublicKey.new("exponent is even") if @exponent.even?

      @modulus = Modulus.new(@n)
    end

    # Returns the key if it is valid, `nil` otherwise.
    def self.new?(n : Bytes, e : Bytes) : PublicKey?
      new(n, e)
    rescue InvalidPublicKey
      nil
    end

    # Verifies an RS256 signature (RSASSA-PKCS1-v1_5 with SHA-256) of *message*.
    #
    # *signature* must be as long as the modulus. Returns `false` for a
    # malformed signature.
    def verify(message, signature : Bytes) : Bool
      return false unless signature.size == @n.size
      return false unless encoded = @modulus.pow?(signature, @exponent)

      # Compare with the only valid encoding instead of parsing the padding.
      encoded == encode(Digest::SHA256.digest(message))
    end

    # Returns a copy of *bytes* without leading zeros.
    protected def self.strip(bytes : Bytes) : Bytes
      bytes[(bytes.index { |byte| byte != 0 } || bytes.size)..].dup
    end

    # EMSA-PKCS1-v1_5: 00 01 ff ... ff 00 || DigestInfo || hash
    private def encode(hash : Bytes) : Bytes
      encoded = Bytes.new(@n.size, 0xff_u8)
      encoded[0] = 0x00_u8
      encoded[1] = 0x01_u8
      hash.copy_to(encoded + (encoded.size - hash.size))
      info = encoded.size - hash.size - DIGEST_INFO.size
      DIGEST_INFO.to_slice.copy_to(encoded + info)
      encoded[info - 1] = 0x00_u8
      encoded
    end
  end
end
