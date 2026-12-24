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

    # Which of q0/q1 byte position *i* goes through last.
    private Q_LAST = Slice[256, 0, 256, 0]

    # MDS matrix products: `MDS[column * 256 + byte]`.
    private MDS = begin
      # One column per row of this table.
      columns = [
        [0x01, 0x5b, 0xef, 0xef],
        [0xef, 0xef, 0x5b, 0x01],
        [0x5b, 0xef, 0x01, 0xef],
        [0x5b, 0x01, 0xef, 0x5b],
      ]
      Slice(UInt32).new(1024) do |i|
        word = 0_u32
        columns[i >> 8].each_with_index do |coefficient, row|
          word |= multiply(coefficient, i & 0xff, 0x169).to_u32 << (8 * row)
        end
        word
      end
    end

    private RS = [
      [0x01, 0xa4, 0x55, 0x87, 0x5a, 0x58, 0xdb, 0x9e],
      [0xa4, 0x56, 0x82, 0xf3, 0x1e, 0xc6, 0x68, 0xe5],
      [0x02, 0xa1, 0xfc, 0xc1, 0x47, 0xae, 0x3d, 0x19],
      [0xa4, 0x55, 0x87, 0x5a, 0x58, 0xdb, 0x9e, 0x03],
    ]

    # Whitening keys (0..7) and round keys (8..39).
    @subkeys = StaticArray(UInt32, 40).new(0_u32)

    # The key-dependent S-boxes combined with the MDS matrix.
    @sboxes = StaticArray(UInt32, 1024).new(0_u32)

    # *key* must be 16, 24 or 32 bytes.
    def initialize(key : Bytes)
      unless key.size.in?(16, 24, 32)
        raise ArgumentError.new("Twofish key must be 16, 24 or 32 bytes")
      end

      k = key.size // 8
      even = Slice(UInt32).new(k) { |i| decode(key, 8 * i) }
      odd = Slice(UInt32).new(k) { |i| decode(key, 8 * i + 4) }
      sbox_key = Slice(UInt32).new(k) { |i| reed_solomon(key[8 * (k - 1 - i), 8]) }

      20.times do |i|
        a = b = 0_u32
        4.times do |position|
          a ^= Twofish.h(position, 2 * i, even)
          b ^= Twofish.h(position, 2 * i + 1, odd)
        end
        b = b.rotate_left(8)
        @subkeys[2 * i] = a &+ b
        @subkeys[2 * i + 1] = (a &+ b &+ b).rotate_left(9)
      end

      1024.times do |i|
        @sboxes[i] = Twofish.h(i >> 8, i & 0xff, sbox_key)
      end
    end

    # Encrypts the 16-byte block *src* into *dst*, which may be the same memory.
    def encrypt_block(src : Bytes, dst : Bytes) : Nil
      check_block(src, dst)
      store(encrypt(decode(src, 0), decode(src, 4), decode(src, 8), decode(src, 12)), dst)
    end

    # Decrypts the 16-byte block *src* into *dst*, which may be the same memory.
    def decrypt_block(src : Bytes, dst : Bytes) : Nil
      check_block(src, dst)
      store(decrypt(decode(src, 0), decode(src, 4), decode(src, 8), decode(src, 12)), dst)
    end

    # Does not reveal the key.
    def inspect(io : IO) : Nil
      to_s(io)
    end

    # Encrypts one block given and returned as four little-endian words.
    private def encrypt(r0 : UInt32, r1 : UInt32, r2 : UInt32, r3 : UInt32) : {UInt32, UInt32, UInt32, UInt32}
      k = @subkeys.to_unsafe
      r0 ^= k[0]
      r1 ^= k[1]
      r2 ^= k[2]
      r3 ^= k[3]

      8.times do |i|
        # Two rounds at a time, so that the halves need no swapping.
        t0 = g(r0)
        t1 = g(r1.rotate_left(8))
        r2 = (r2 ^ (t0 &+ t1 &+ k[4 * i + 8])).rotate_right(1)
        r3 = r3.rotate_left(1) ^ (t0 &+ t1 &+ t1 &+ k[4 * i + 9])

        t0 = g(r2)
        t1 = g(r3.rotate_left(8))
        r0 = (r0 ^ (t0 &+ t1 &+ k[4 * i + 10])).rotate_right(1)
        r1 = r1.rotate_left(1) ^ (t0 &+ t1 &+ t1 &+ k[4 * i + 11])
      end

      {r2 ^ k[4], r3 ^ k[5], r0 ^ k[6], r1 ^ k[7]}
    end

    # The inverse of `#encrypt`.
    private def decrypt(r2 : UInt32, r3 : UInt32, r0 : UInt32, r1 : UInt32) : {UInt32, UInt32, UInt32, UInt32}
      k = @subkeys.to_unsafe
      r2 ^= k[4]
      r3 ^= k[5]
      r0 ^= k[6]
      r1 ^= k[7]

      7.downto(0) do |i|
        t0 = g(r2)
        t1 = g(r3.rotate_left(8))
        r0 = r0.rotate_left(1) ^ (t0 &+ t1 &+ k[4 * i + 10])
        r1 = (r1 ^ (t0 &+ t1 &+ t1 &+ k[4 * i + 11])).rotate_right(1)

        t0 = g(r0)
        t1 = g(r1.rotate_left(8))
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

    private def check_block(src : Bytes, dst : Bytes) : Nil
      unless src.size == BLOCK_SIZE && dst.size == BLOCK_SIZE
        raise ArgumentError.new("blocks must be #{BLOCK_SIZE} bytes")
      end
    end

    # XORs *src* with the CTR key stream into *dst*, which may be the same
    # memory. The counter is a 128-bit big-endian block that starts at zero, so
    # a key must only ever be used for one call.
    #
    # :nodoc:
    def ctr(src : Bytes, dst : Bytes) : Nil
      raise ArgumentError.new("dst is too small") if dst.size < src.size

      block = uninitialized UInt8[16]
      counter = 0_u64
      until src.empty?
        # The upper 64 bits of the counter are always zero.
        words = encrypt(0_u32, 0_u32, (counter >> 32).to_u32!.byte_swap, counter.to_u32!.byte_swap)
        counter &+= 1

        if src.size >= BLOCK_SIZE
          words.each_with_index do |word, i|
            IO::ByteFormat::LittleEndian.encode(word ^ decode(src, 4 * i), dst[4 * i, 4])
          end
          src += BLOCK_SIZE
          dst += BLOCK_SIZE
        else
          words.each_with_index do |word, i|
            IO::ByteFormat::LittleEndian.encode(word, block.to_slice[4 * i, 4])
          end
          src.each_with_index { |byte, i| dst[i] = byte ^ block[i] }
          break
        end
      end
    end

    @[AlwaysInline]
    private def g(x : UInt32) : UInt32
      # Indices are at most 4 * 256 - 1.
      s = @sboxes.to_unsafe
      s[x & 0xff] ^ s[256 + ((x >> 8) & 0xff)] ^ s[512 + ((x >> 16) & 0xff)] ^ s[768 + (x >> 24)]
    end

    @[AlwaysInline]
    private def decode(bytes : Bytes, offset : Int32) : UInt32
      IO::ByteFormat::LittleEndian.decode(UInt32, bytes[offset, 4])
    end

    # The contribution of the input byte *x* at *position* to the function h
    # with the key words *list*.
    protected def self.h(position : Int32, x : Int32, list : Slice(UInt32)) : UInt32
      y = x
      (list.size - 1).downto(0) do |j|
        y = Q[Q_KEYED[position * 4 + j] + y].to_i ^ ((list[j] >> (8 * position)) & 0xff).to_i
      end
      MDS[position * 256 + Q[Q_LAST[position] + y]]
    end

    # Derives one S-box key word from 8 key bytes.
    private def reed_solomon(bytes : Bytes) : UInt32
      word = 0_u32
      RS.each_with_index do |coefficients, row|
        sum = 0
        coefficients.each_with_index do |coefficient, i|
          sum ^= Twofish.multiply(coefficient, bytes[i].to_i, 0x14d)
        end
        word |= sum.to_u32 << (8 * row)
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
