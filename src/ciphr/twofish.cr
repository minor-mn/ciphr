module Ciphr
  # The Twofish block cipher with 128, 192 and 256-bit keys.
  #
  # This is the bare 16-byte block operation, without a mode of operation or
  # authentication: use `TwofishTurboSHAKE` to encrypt data. It uses
  # key-dependent table lookups, so it is not hardened against cache-timing
  # attacks.
  #
  # ```
  # cipher = Ciphr::Twofish.new(key) # 16, 24 or 32 bytes
  # cipher.encrypt_block(plaintext, ciphertext)
  # cipher.decrypt_block(ciphertext, plaintext)
  # ```
  class Twofish
    # Block size in bytes.
    BLOCK_SIZE = 16

    @cipher = TwofishCipher.new

    # *key* must be 16, 24 or 32 bytes.
    def initialize(key : Bytes)
      @cipher.setup(key)
    end

    # Encrypts the 16-byte block *src* into *dst*, which may be the same memory.
    def encrypt_block(src : Bytes, dst : Bytes) : Nil
      check_block(src, dst)
      @cipher.encrypt_block(src, dst)
    end

    # Decrypts the 16-byte block *src* into *dst*, which may be the same memory.
    def decrypt_block(src : Bytes, dst : Bytes) : Nil
      check_block(src, dst)
      @cipher.decrypt_block(src, dst)
    end

    # Does not reveal the key.
    def inspect(io : IO) : Nil
      to_s(io)
    end

    private def check_block(src : Bytes, dst : Bytes) : Nil
      unless src.size == BLOCK_SIZE && dst.size == BLOCK_SIZE
        raise ArgumentError.new("blocks must be #{BLOCK_SIZE} bytes")
      end
    end
  end

  # The implementation of `Twofish`. This is a mutable struct of about 4 KiB, so
  # that `TwofishTurboSHAKE`, which needs a new key for every message, can keep
  # it on the stack: allocating it takes longer than expanding the key.
  #
  # Declare it as `cipher = uninitialized TwofishCipher`, then call `setup`.
  #
  # :nodoc:
  struct TwofishCipher
    # The fixed permutations q0 and q1, concatenated.
    private Q = begin
      nibbles = [
        [
          "817d6f320b59eca4", "ecb81235f4a6709d", "ba5e6d90c8f32471", "d7f4126e9b3085ca",
        ],
        [
          "28bdf76e31940ac5", "1e2b4c376da5f908", "4c75169a0ed82b3f", "b951c3de647f208a",
        ],
      ].map &.map &.chars.map(&.to_i(16))

      Bytes.new(512) do |i|
        t = nibbles[i >> 8]
        a, b = (i & 0xff) >> 4, i & 0x0f
        2.times do |round|
          mixed = a ^ b
          rotated = a ^ ((b >> 1) | (b << 3) & 0x0f) ^ ((a << 3) & 0x0f)
          a, b = t[2 * round][mixed], t[2 * round + 1][rotated]
        end
        (b << 4 | a).to_u8
      end
    end

    # Which of q0/q1 (as an offset into `Q`) byte position *i* goes through
    # before key word *j* is mixed in: `Q_KEYED[i * 4 + j]`.
    private Q_KEYED = Slice[
      0, 0, 256, 256,
      0, 256, 256, 0,
      256, 0, 0, 0,
      256, 256, 0, 256,
    ]

    # The last q0/q1 lookup and the MDS matrix product combined:
    # `MDS[position * 256 + byte]`.
    private MDS = begin
      last = [256, 0, 256, 0]
      # One column per row of this table.
      columns = [
        [0x01, 0x5b, 0xef, 0xef],
        [0xef, 0xef, 0x5b, 0x01],
        [0x5b, 0xef, 0x01, 0xef],
        [0x5b, 0x01, 0xef, 0x5b],
      ]
      Slice(UInt32).new(1024) do |i|
        byte = Q[last[i >> 8] + (i & 0xff)].to_i
        word = 0_u32
        columns[i >> 8].each_with_index do |coefficient, row|
          word |= multiply(coefficient, byte, 0x169).to_u32 << (8 * row)
        end
        word
      end
    end

    # Whitening keys (0..7) and round keys (8..39).
    @subkeys = uninitialized UInt32[40]

    # The key-dependent S-boxes combined with the MDS matrix.
    @sboxes = uninitialized UInt32[1024]

    # Expands *key*, which must be 16, 24 or 32 bytes.
    def setup(key : Bytes) : Nil
      unless key.size.in?(16, 24, 32)
        raise ArgumentError.new("Twofish key must be 16, 24 or 32 bytes")
      end

      k = key.size // 8
      # Padded to 4 words; only the first k are used.
      even = StaticArray(UInt32, 4).new(0_u32)
      odd = StaticArray(UInt32, 4).new(0_u32)
      sbox_key = StaticArray(UInt32, 4).new(0_u32)
      k.times do |i|
        even[i] = decode(key, 8 * i)
        odd[i] = decode(key, 8 * i + 4)
        sbox_key[k - 1 - i] = reed_solomon(even[i], odd[i])
      end

      # The 40 values of the function h, xored together from the four byte
      # positions.
      a = StaticArray(UInt32, 20).new(0_u32)
      b = StaticArray(UInt32, 20).new(0_u32)
      each_h(even, k, 20, 2, 0) { |_, i, value| a.to_unsafe[i] ^= value }
      each_h(odd, k, 20, 2, 1) { |_, i, value| b.to_unsafe[i] ^= value }
      20.times do |i|
        t = b[i].rotate_left(8)
        @subkeys[2 * i] = a[i] &+ t
        @subkeys[2 * i + 1] = (a[i] &+ t &+ t).rotate_left(9)
      end

      sboxes = @sboxes.to_unsafe
      each_h(sbox_key, k, 256, 1, 0) { |position, i, value| sboxes[position * 256 + i] = value }
    end

    # Encrypts the 16-byte block *src* into *dst*.
    def encrypt_block(src : Bytes, dst : Bytes) : Nil
      store(encrypt(decode(src, 0), decode(src, 4), decode(src, 8), decode(src, 12)), dst)
    end

    # Decrypts the 16-byte block *src* into *dst*.
    def decrypt_block(src : Bytes, dst : Bytes) : Nil
      store(decrypt(decode(src, 0), decode(src, 4), decode(src, 8), decode(src, 12)), dst)
    end

    # Encrypts one block given and returned as four little-endian words.
    def encrypt(r0 : UInt32, r1 : UInt32, r2 : UInt32, r3 : UInt32) : {UInt32, UInt32, UInt32, UInt32}
      k = @subkeys.to_unsafe
      r0 ^= k[0]
      r1 ^= k[1]
      r2 ^= k[2]
      r3 ^= k[3]

      8.times do |i|
        # Two rounds at a time, so that the halves need no swapping.
        t0 = g(r0)
        t1 = g8(r1)
        r2 = (r2 ^ (t0 &+ t1 &+ k[4 * i + 8])).rotate_right(1)
        r3 = r3.rotate_left(1) ^ (t0 &+ t1 &+ t1 &+ k[4 * i + 9])

        t0 = g(r2)
        t1 = g8(r3)
        r0 = (r0 ^ (t0 &+ t1 &+ k[4 * i + 10])).rotate_right(1)
        r1 = r1.rotate_left(1) ^ (t0 &+ t1 &+ t1 &+ k[4 * i + 11])
      end

      {r2 ^ k[4], r3 ^ k[5], r0 ^ k[6], r1 ^ k[7]}
    end

    # The inverse of `#encrypt`.
    def decrypt(r2 : UInt32, r3 : UInt32, r0 : UInt32, r1 : UInt32) : {UInt32, UInt32, UInt32, UInt32}
      k = @subkeys.to_unsafe
      r2 ^= k[4]
      r3 ^= k[5]
      r0 ^= k[6]
      r1 ^= k[7]

      7.downto(0) do |i|
        t0 = g(r2)
        t1 = g8(r3)
        r0 = r0.rotate_left(1) ^ (t0 &+ t1 &+ k[4 * i + 10])
        r1 = (r1 ^ (t0 &+ t1 &+ t1 &+ k[4 * i + 11])).rotate_right(1)

        t0 = g(r0)
        t1 = g8(r1)
        r2 = r2.rotate_left(1) ^ (t0 &+ t1 &+ k[4 * i + 8])
        r3 = (r3 ^ (t0 &+ t1 &+ t1 &+ k[4 * i + 9])).rotate_right(1)
      end

      {r0 ^ k[0], r1 ^ k[1], r2 ^ k[2], r3 ^ k[3]}
    end

    private def store(words : {UInt32, UInt32, UInt32, UInt32}, dst : Bytes) : Nil
      words.each_with_index do |word, i|
        IO::ByteFormat::LittleEndian.encode(word, dst[4 * i, 4])
      end
    end

    # XORs *src* with the CTR key stream into *dst*, which may be the same
    # memory. The counter is a 128-bit big-endian block that starts at zero, so
    # a key must only ever be used for one call.
    def ctr(src : Bytes, dst : Bytes) : Nil
      raise ArgumentError.new("dst is too small") if dst.size < src.size

      # The counter stays below 2^32 because the size of a slice does, so only
      # the last word of the block changes. The first round and half of the
      # second are then the same for all blocks.
      k = @subkeys.to_unsafe
      r0 = k[0]
      r1 = k[1]
      t0 = g(r0)
      t1 = g8(r1)
      r2 = (k[2] ^ (t0 &+ t1 &+ k[8])).rotate_right(1)
      f1 = t0 &+ t1 &+ t1 &+ k[9]
      r1 = r1.rotate_left(1)
      t0 = g(r2)
      counter = 0_u32

      # Four blocks at a time, interleaved so that the CPU can work on them in
      # parallel.
      while src.size >= 4 * Twofish::BLOCK_SIZE
        {% for n in 0..3 %}
          d{{ n }} = ((counter &+ {{ n }}).byte_swap ^ k[3]).rotate_left(1) ^ f1
          t1 = g8(d{{ n }})
          a{{ n }} = (r0 ^ (t0 &+ t1 &+ k[10])).rotate_right(1)
          b{{ n }} = r1 ^ (t0 &+ t1 &+ t1 &+ k[11])
          c{{ n }} = r2
        {% end %}

        i = 12
        while i < 40
          {% for n in 0..3 %}
            u = g(a{{ n }})
            v = g8(b{{ n }})
            c{{ n }} = (c{{ n }} ^ (u &+ v &+ k[i])).rotate_right(1)
            d{{ n }} = d{{ n }}.rotate_left(1) ^ (u &+ v &+ v &+ k[i + 1])
          {% end %}
          {% for n in 0..3 %}
            u = g(c{{ n }})
            v = g8(d{{ n }})
            a{{ n }} = (a{{ n }} ^ (u &+ v &+ k[i + 2])).rotate_right(1)
            b{{ n }} = b{{ n }}.rotate_left(1) ^ (u &+ v &+ v &+ k[i + 3])
          {% end %}
          i &+= 4
        end

        {% for n in 0..3 %}
          xor_block({c{{ n }} ^ k[4], d{{ n }} ^ k[5], a{{ n }} ^ k[6], b{{ n }} ^ k[7]}, src[{{ 16 * n }}, 16], dst[{{ 16 * n }}, 16])
        {% end %}
        counter &+= 4
        src += 4 * Twofish::BLOCK_SIZE
        dst += 4 * Twofish::BLOCK_SIZE
      end

      until src.empty?
        words = encrypt(0_u32, 0_u32, 0_u32, counter.byte_swap)
        counter &+= 1

        if src.size >= Twofish::BLOCK_SIZE
          xor_block(words, src[0, Twofish::BLOCK_SIZE], dst[0, Twofish::BLOCK_SIZE])
          src += Twofish::BLOCK_SIZE
          dst += Twofish::BLOCK_SIZE
        else
          block = uninitialized UInt8[16]
          store(words, block.to_slice)
          src.each_with_index { |byte, i| dst[i] = byte ^ block[i] }
          break
        end
      end
    end

    @[AlwaysInline]
    private def xor_block(words : {UInt32, UInt32, UInt32, UInt32}, src : Bytes, dst : Bytes) : Nil
      words.each_with_index do |word, i|
        IO::ByteFormat::LittleEndian.encode(word ^ decode(src, 4 * i), dst[4 * i, 4])
      end
    end

    @[AlwaysInline]
    private def g(x : UInt32) : UInt32
      # Indices are at most 4 * 256 - 1.
      s = @sboxes.to_unsafe
      s[x & 0xff] ^ (s + 256)[(x >> 8) & 0xff] ^ (s + 512)[(x >> 16) & 0xff] ^ (s + 768)[x >> 24]
    end

    # `g(x.rotate_left(8))` without the rotation.
    @[AlwaysInline]
    private def g8(x : UInt32) : UInt32
      s = @sboxes.to_unsafe
      (s + 256)[x & 0xff] ^ (s + 512)[(x >> 8) & 0xff] ^ (s + 768)[(x >> 16) & 0xff] ^ s[x >> 24]
    end

    @[AlwaysInline]
    private def decode(bytes : Bytes, offset : Int32) : UInt32
      IO::ByteFormat::LittleEndian.decode(UInt32, bytes[offset, 4])
    end

    # Computes the function h with the *k* key words in *list*, separately for
    # each byte position, for the *count* inputs `start + step * i`. Yields the
    # position, i and the result.
    @[AlwaysInline]
    private def each_h(list : StaticArray(UInt32, 4), k : Int32, count : Int32, step : Int32, start : Int32, & : Int32, Int32, UInt32 ->) : Nil
      # Indices are bytes, so the lookups need no bounds checks.
      4.times do |position|
        q0 = Q.to_unsafe + Q_KEYED[position * 4 + 0]
        q1 = Q.to_unsafe + Q_KEYED[position * 4 + 1]
        q2 = Q.to_unsafe + Q_KEYED[position * 4 + 2]
        q3 = Q.to_unsafe + Q_KEYED[position * 4 + 3]
        k0 = (list[0] >> (8 * position)).to_u8!
        k1 = (list[1] >> (8 * position)).to_u8!
        k2 = (list[2] >> (8 * position)).to_u8!
        k3 = (list[3] >> (8 * position)).to_u8!
        mds = MDS.to_unsafe + position * 256

        i = 0
        while i < count
          y = (start &+ step &* i).to_u8!
          y = q3[y] ^ k3 if k > 3
          y = q2[y] ^ k2 if k > 2
          y = q1[y] ^ k1
          y = q0[y] ^ k0
          yield position, i, mds[y]
          i &+= 1
        end
      end
    end

    # Derives one S-box key word from 8 key bytes, given as two little-endian
    # words: the remainder of a division by the generator polynomial of the
    # Reed-Solomon code, over GF(2^8) modulo 0x14d.
    private def reed_solomon(low : UInt32, high : UInt32) : UInt32
      word = high
      8.times do |i|
        word ^= low if i == 4
        top = word >> 24
        # top * x and top * (x + 1/x), without branching on the key
        g2 = ((top << 1) ^ (0x14d_u32 & (0_u32 &- (top >> 7)))) & 0xff
        g3 = (top >> 1) ^ (0xa6_u32 & (0_u32 &- (top & 1))) ^ g2
        word = (word << 8) ^ (g3 << 24) ^ (g2 << 16) ^ (g3 << 8) ^ top
      end
      word
    end

    # Multiplies in GF(2^8) modulo *polynomial*.
    protected def self.multiply(a : Int32, b : Int32, polynomial : Int32) : Int32
      result = 0
      8.times do |bit|
        result ^= a if b.bit(bit) == 1
        a <<= 1
        a ^= polynomial if a & 0x100 != 0
      end
      result
    end
  end
end
