require "./modulus"
require "../algorithm"

module Ciphr::RSA
  # Raised when a public key fails validation.
  class InvalidPublicKey < Exception
  end

  # An RSA public key.
  #
  # ```
  # key = Ciphr::RSA::PublicKey.new(n, e) # raises InvalidPublicKey if invalid
  # key.verify(message, signature)        # => true or false (RS256)
  # key.verify_pss(message, signature)    # => true or false (PS256)
  # ```
  struct PublicKey
    # Accepted size of the modulus in bits. RS256 and PS256 require at least
    # 2048.
    MODULUS_BITS = 2048..16384

    # DER encoding of a SHA-256 DigestInfo, up to the hash (RFC 8017, section
    # 9.2). Other hashes differ in three bytes, see `#digest_info`.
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

    # Verifies an RSASSA-PKCS1-v1_5 signature of *message*: RS256, or RS384 and
    # RS512 with another *algorithm*. Only SHA-2 is supported.
    #
    # *signature* must be as long as the modulus. Returns `false` for a
    # malformed signature.
    def verify(message : Bytes, signature : Bytes, algorithm : Algorithm = Algorithm::SHA256) : Bool
      info = digest_info(algorithm)
      return false unless encoded = decrypt(signature)

      # Compare with the only valid encoding instead of parsing the padding.
      encoded == encode(info, algorithm.new_digest.update(message).final)
    end

    # :ditto:
    def verify(message, signature : Bytes, algorithm : Algorithm = Algorithm::SHA256) : Bool
      verify(message.to_slice, signature, algorithm)
    end

    # Verifies an RSASSA-PSS signature of *message*: PS256, or PS384 and PS512
    # with another *algorithm*. Only SHA-2 is supported, also for the mask (MGF1).
    #
    # The salt must have *salt_size* bytes, by default as many as the hash, like
    # in TLS and JWS. Returns `false` for a malformed signature.
    def verify_pss(message : Bytes, signature : Bytes, algorithm : Algorithm = Algorithm::SHA256, salt_size : Int32? = nil) : Bool
      digest_info(algorithm) # checks it
      digest = algorithm.new_digest
      hash_size = digest.digest_size
      salt_size ||= hash_size
      raise ArgumentError.new("salt_size must not be negative") if salt_size < 0
      return false unless encoded = decrypt(signature)

      # EMSA-PSS-VERIFY (RFC 8017, section 9.1.2). The encoding has one bit less
      # than the modulus, which may be a whole byte.
      unused_bits = (@n[0].leading_zeros_count + 1) % 8
      if unused_bits == 0
        return false unless encoded[0] == 0
        encoded += 1
      end
      zeros = encoded.size - hash_size - salt_size - 2
      return false if zeros < 0 || encoded[-1] != 0xbc

      block = encoded[0, encoded.size - hash_size - 1]
      hash = encoded[block.size, hash_size]
      return false unless block[0] >> (8 - unused_bits) == 0
      unmask(block, hash, digest)
      block[0] &= 0xff_u8 >> unused_bits
      return false unless block[0, zeros].all?(&.zero?) && block[zeros] == 1

      message_hash = digest.reset.update(message).final
      digest.reset.update(Bytes.new(8)).update(message_hash).update(block + (zeros + 1)).final == hash
    end

    # :ditto:
    def verify_pss(message, signature : Bytes, algorithm : Algorithm = Algorithm::SHA256, salt_size : Int32? = nil) : Bool
      verify_pss(message.to_slice, signature, algorithm, salt_size)
    end

    # Returns a copy of *bytes* without leading zeros.
    protected def self.strip(bytes : Bytes) : Bytes
      bytes[(bytes.index { |byte| byte != 0 } || bytes.size)..].dup
    end

    # Returns what was signed, or `nil` if *signature* is out of range.
    private def decrypt(signature : Bytes) : Bytes?
      @modulus.pow?(signature, @exponent) if signature.size == @n.size
    end

    private def digest_info(algorithm : Algorithm) : StaticArray(UInt8, 19)
      identifier, size = case algorithm
                         when .sha256? then {1_u8, 32_u8}
                         when .sha384? then {2_u8, 48_u8}
                         when .sha512? then {3_u8, 64_u8}
                         else               raise ArgumentError.new("unsupported algorithm #{algorithm}")
                         end
      info = DIGEST_INFO
      info[1] = 17_u8 + size
      info[14] = identifier
      info[18] = size
      info
    end

    # XORs *block* with the output of MGF1 for *seed* (RFC 8017, appendix B.2.1).
    private def unmask(block : Bytes, seed : Bytes, digest : Digest::Base) : Nil
      counter = Bytes.new(4)
      offset = 0
      while offset < block.size
        IO::ByteFormat::BigEndian.encode((offset // digest.digest_size).to_u32, counter)
        digest.reset.update(seed).update(counter).final.each do |byte|
          break if offset == block.size
          block[offset] ^= byte
          offset += 1
        end
      end
    end

    # EMSA-PKCS1-v1_5: 00 01 ff ... ff 00 || DigestInfo || hash
    private def encode(digest_info : StaticArray(UInt8, 19), hash : Bytes) : Bytes
      encoded = Bytes.new(@n.size, 0xff_u8)
      encoded[0] = 0x00_u8
      encoded[1] = 0x01_u8
      hash.copy_to(encoded + (encoded.size - hash.size))
      info = encoded.size - hash.size - digest_info.size
      digest_info.to_slice.copy_to(encoded + info)
      encoded[info - 1] = 0x00_u8
      encoded
    end
  end
end
