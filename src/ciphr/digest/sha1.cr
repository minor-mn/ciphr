require "./base"

module Ciphr::Digest
  # SHA-1 (FIPS 180-4).
  class SHA1 < Base
    extend ::Digest::ClassMethods

    private H0 = StaticArray[
      0x67452301_u32, 0xefcdab89_u32, 0x98badcfe_u32, 0x10325476_u32, 0xc3d2e1f0_u32,
    ]

    @h : StaticArray(UInt32, 5) = H0

    def initialize
      super(64)
    end

    def digest_size : Int32
      20
    end

    def final_impl(dst : Bytes) : Nil
      pad(8, IO::ByteFormat::BigEndian)
      @h.each_with_index do |word, i|
        IO::ByteFormat::BigEndian.encode(word, dst[i * 4, 4])
      end
    end

    private def reset_state : Nil
      @h = H0
    end

    private def process_block(block : Bytes) : Nil
      w = uninitialized UInt32[80]
      16.times do |i|
        w[i] = IO::ByteFormat::BigEndian.decode(UInt32, block[i * 4, 4])
      end
      16.upto(79) do |i|
        w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1)
      end

      a, b, c, d, e = @h[0], @h[1], @h[2], @h[3], @h[4]

      80.times do |i|
        case i
        when 0...20
          f = (b & c) | (~b & d)
          k = 0x5a827999_u32
        when 20...40
          f = b ^ c ^ d
          k = 0x6ed9eba1_u32
        when 40...60
          f = (b & c) | (b & d) | (c & d)
          k = 0x8f1bbcdc_u32
        else
          f = b ^ c ^ d
          k = 0xca62c1d6_u32
        end

        t = a.rotate_left(5) &+ f &+ e &+ k &+ w[i]
        e = d
        d = c
        c = b.rotate_left(30)
        b = a
        a = t
      end

      @h[0] &+= a
      @h[1] &+= b
      @h[2] &+= c
      @h[3] &+= d
      @h[4] &+= e
    end
  end
end
