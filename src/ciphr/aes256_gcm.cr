require "crypto/subtle"
require "./authentication_error"
require "./cpu"
require "./aes256_gcm/*"

# Authenticated encryption with AES-256 in Galois/Counter Mode (NIST SP
# 800-38D), with 96-bit nonces and 128-bit tags.
#
# Needs a CPU with AES and carry-less multiplication instructions, see
# `.supported?`. There is no fallback in software.
#
# A nonce must never be used twice with the same key: that reveals the XOR of
# the plaintexts and allows forgeries. The nonce is short, so prefer a counter
# over random nonces unless the key encrypts few messages.
#
# ```
# box = Ciphr::AES256GCM.new(key)
# ciphertext, tag = box.encrypt(nonce, plaintext, aad)
# box.decrypt(nonce, ciphertext, tag, aad) # raises AuthenticationError if invalid
# ```
class Ciphr::AES256GCM
  KEY_SIZE   = 32
  NONCE_SIZE = 12
  TAG_SIZE   = 16

  # Encryption alternates with hashing at this size to stay in the CPU cache.
  # Must be a multiple of `Instructions::CTR_SIZE`.
  private PART_SIZE = 16 * 1024

  # Round keys, as little-endian words.
  @keys = StaticArray(UInt32, 60).new(0_u32)

  # Powers 1 to 8 of the hash key, two words each.
  @powers = StaticArray(UInt64, 16).new(0_u64)

  # Whether this CPU has the instructions that `.new` needs.
  def self.supported? : Bool
    CPU::AES_GCM
  end

  # *key* must be 32 uniformly random bytes, not a password.
  #
  # Raises `NotImplementedError` unless `.supported?`.
  def initialize(key : Bytes)
    raise ArgumentError.new("key must be #{KEY_SIZE} bytes") unless key.size == KEY_SIZE
    raise NotImplementedError.new("AES-256-GCM on a CPU without AES instructions") unless CPU::AES_GCM

    expand_key(key)
    compute_powers
  end

  # Encrypts *plaintext* and returns the ciphertext and its 16-byte tag.
  #
  # *aad* is authenticated but not encrypted, and is needed to decrypt.
  def encrypt(nonce : Bytes, plaintext, aad = Bytes.empty) : {Bytes, Bytes}
    counter = counter(nonce)
    plaintext = plaintext.to_slice
    aad = aad.to_slice
    ciphertext = Bytes.new(plaintext.size)

    state = StaticArray(UInt64, 2).new(0_u64)
    hash(pointerof(state), aad)
    mask = tag_mask(pointerof(counter))

    offset = 0
    while offset < plaintext.size
      size = Math.min(PART_SIZE, plaintext.size - offset)
      part = ciphertext[offset, size]
      xor(pointerof(counter), plaintext[offset, size], part)
      hash(pointerof(state), part)
      offset += size
    end

    {ciphertext, tag(pointerof(state), mask, aad.size, ciphertext.size)}
  end

  # Verifies *tag* and returns the decrypted plaintext.
  #
  # Raises `AuthenticationError` without decrypting if the tag is invalid.
  def decrypt(nonce : Bytes, ciphertext : Bytes, tag : Bytes, aad = Bytes.empty) : Bytes
    counter = counter(nonce)
    aad = aad.to_slice

    state = StaticArray(UInt64, 2).new(0_u64)
    hash(pointerof(state), aad)
    hash(pointerof(state), ciphertext)
    mask = tag_mask(pointerof(counter))
    expected = tag(pointerof(state), mask, aad.size, ciphertext.size)
    unless tag.size == TAG_SIZE && Crypto::Subtle.constant_time_compare(expected, tag)
      raise AuthenticationError.new("authentication failed")
    end

    plaintext = Bytes.new(ciphertext.size)
    xor(pointerof(counter), ciphertext, plaintext)
    plaintext
  end

  # Does not reveal the key.
  def inspect(io : IO) : Nil
    to_s(io)
  end

  # The AES-256 key schedule (FIPS 197, section 5.2).
  private def expand_key(key : Bytes) : Nil
    8.times { |i| @keys[i] = IO::ByteFormat::LittleEndian.decode(UInt32, key[4 * i, 4]) }
    8.upto(59) do |i|
      word = @keys[i - 1]
      case i % 8
      when 0 then word = Instructions.sub_word(word.rotate_right(8)) ^ (1_u32 << (i // 8 - 1))
      when 4 then word = Instructions.sub_word(word)
      end
      @keys[i] = @keys[i - 8] ^ word
    end
  end

  private def compute_powers : Nil
    # The hash key is the encryption of a zero block.
    counter = StaticArray(UInt32, 4).new(0_u32)
    block = StaticArray(UInt8, 16).new(0_u8)
    xor(pointerof(counter), block.to_slice, block.to_slice)
    high = IO::ByteFormat::BigEndian.decode(UInt64, block.to_slice[0, 8])
    low = IO::ByteFormat::BigEndian.decode(UInt64, block.to_slice[8, 8])

    # Multiply it by x to use POLYVAL (mulX_POLYVAL in RFC 8452).
    carry = 0_u64 &- (high >> 63)
    @powers[0] = (low << 1) ^ (carry & 1)
    @powers[1] = (high << 1 | low >> 63) ^ (carry & 0xc200000000000000_u64)

    # Hashing a zero block multiplies the state by the key.
    zero = StaticArray(UInt8, 16).new(0_u8)
    1.upto(7) do |i|
      power = StaticArray[@powers[2 * i - 2], @powers[2 * i - 1]]
      Instructions.ghash1(power.to_unsafe, @powers.to_unsafe, zero.to_unsafe, 1)
      @powers[2 * i] = power[0]
      @powers[2 * i + 1] = power[1]
    end
  end

  # Returns the first counter block as four words.
  private def counter(nonce : Bytes) : StaticArray(UInt32, 4)
    raise ArgumentError.new("nonce must be #{NONCE_SIZE} bytes") unless nonce.size == NONCE_SIZE
    counter = StaticArray(UInt32, 4).new(1_u32)
    3.times { |i| counter[i] = IO::ByteFormat::BigEndian.decode(UInt32, nonce[4 * i, 4]) }
    counter
  end

  # Returns the encrypted first counter block and advances *counter* past it.
  private def tag_mask(counter : StaticArray(UInt32, 4)*) : StaticArray(UInt8, 16)
    mask = StaticArray(UInt8, 16).new(0_u8)
    first = counter.value
    xor(pointerof(first), mask.to_slice, mask.to_slice)
    counter.value[3] = 2_u32
    mask
  end

  # XORs *src* with the key stream into *dst*, which may be the same memory.
  # Only the last call for a message may have a size that is not a multiple of
  # `Instructions::CTR_SIZE`.
  private def xor(counter : StaticArray(UInt32, 4)*, src : Bytes, dst : Bytes) : Nil
    raise IndexError.new if dst.size < src.size
    counter = counter.as(UInt32*)

    count = src.size // Instructions::CTR_SIZE
    Instructions.ctr(@keys.to_unsafe, counter, src.to_unsafe, dst.to_unsafe, count)

    rest = src + count * Instructions::CTR_SIZE
    unless rest.empty?
      buffer = StaticArray(UInt8, Instructions::CTR_SIZE).new(0_u8)
      rest.copy_to(buffer.to_slice)
      Instructions.ctr(@keys.to_unsafe, counter, buffer.to_unsafe, buffer.to_unsafe, 1)
      buffer.to_slice[0, rest.size].copy_to(dst + count * Instructions::CTR_SIZE)
    end
  end

  # Adds *data*, padded with zeros to a multiple of 16 bytes, to the hash.
  private def hash(state : StaticArray(UInt64, 2)*, data : Bytes) : Nil
    state = state.as(UInt64*)

    count = data.size // 128
    Instructions.ghash8(state, @powers.to_unsafe, data.to_unsafe, count)
    data += count * 128

    count = data.size // 16
    Instructions.ghash1(state, @powers.to_unsafe, data.to_unsafe, count)
    data += count * 16

    unless data.empty?
      block = StaticArray(UInt8, 16).new(0_u8)
      data.copy_to(block.to_slice)
      Instructions.ghash1(state, @powers.to_unsafe, block.to_unsafe, 1)
    end
  end

  private def tag(state : StaticArray(UInt64, 2)*, mask : StaticArray(UInt8, 16), aad_size : Int32, size : Int32) : Bytes
    # Lengths in bits
    lengths = StaticArray(UInt8, 16).new(0_u8)
    IO::ByteFormat::BigEndian.encode(aad_size.to_u64 * 8, lengths.to_slice[0, 8])
    IO::ByteFormat::BigEndian.encode(size.to_u64 * 8, lengths.to_slice[8, 8])
    hash(state, lengths.to_slice)

    tag = Bytes.new(TAG_SIZE)
    IO::ByteFormat::BigEndian.encode(state.value[1], tag[0, 8])
    IO::ByteFormat::BigEndian.encode(state.value[0], tag[8, 8])
    tag.map_with_index! { |byte, i| byte ^ mask[i] }
  end
end
