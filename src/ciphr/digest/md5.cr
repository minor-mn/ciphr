require "./base"

module Ciphr::Digest
  # MD5 (RFC 1321).
  class MD5 < Base
    extend ::Digest::ClassMethods

    private H0 = StaticArray[0x67452301_u32, 0xefcdab89_u32, 0x98badcfe_u32, 0x10325476_u32]

    private K = StaticArray[
      0xd76aa478_u32, 0xe8c7b756_u32, 0x242070db_u32, 0xc1bdceee_u32,
      0xf57c0faf_u32, 0x4787c62a_u32, 0xa8304613_u32, 0xfd469501_u32,
      0x698098d8_u32, 0x8b44f7af_u32, 0xffff5bb1_u32, 0x895cd7be_u32,
      0x6b901122_u32, 0xfd987193_u32, 0xa679438e_u32, 0x49b40821_u32,
      0xf61e2562_u32, 0xc040b340_u32, 0x265e5a51_u32, 0xe9b6c7aa_u32,
      0xd62f105d_u32, 0x02441453_u32, 0xd8a1e681_u32, 0xe7d3fbc8_u32,
      0x21e1cde6_u32, 0xc33707d6_u32, 0xf4d50d87_u32, 0x455a14ed_u32,
      0xa9e3e905_u32, 0xfcefa3f8_u32, 0x676f02d9_u32, 0x8d2a4c8a_u32,
      0xfffa3942_u32, 0x8771f681_u32, 0x6d9d6122_u32, 0xfde5380c_u32,
      0xa4beea44_u32, 0x4bdecfa9_u32, 0xf6bb4b60_u32, 0xbebfbc70_u32,
      0x289b7ec6_u32, 0xeaa127fa_u32, 0xd4ef3085_u32, 0x04881d05_u32,
      0xd9d4d039_u32, 0xe6db99e5_u32, 0x1fa27cf8_u32, 0xc4ac5665_u32,
      0xf4292244_u32, 0x432aff97_u32, 0xab9423a7_u32, 0xfc93a039_u32,
      0x655b59c3_u32, 0x8f0ccc92_u32, 0xffeff47d_u32, 0x85845dd1_u32,
      0x6fa87e4f_u32, 0xfe2ce6e0_u32, 0xa3014314_u32, 0x4e0811a1_u32,
      0xf7537e82_u32, 0xbd3af235_u32, 0x2ad7d2bb_u32, 0xeb86d391_u32,
    ]

    private S = StaticArray[
      7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22,
      5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20,
      4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23,
      6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21,
    ]

    @h : StaticArray(UInt32, 4) = H0

    def initialize
      super(64)
    end

    def digest_size : Int32
      16
    end

    def final_impl(dst : Bytes) : Nil
      pad(8, IO::ByteFormat::LittleEndian)
      @h.each_with_index do |word, i|
        IO::ByteFormat::LittleEndian.encode(word, dst[i * 4, 4])
      end
    end

    private def reset_state : Nil
      @h = H0
    end

    private def process_block(block : Bytes) : Nil
      m = uninitialized UInt32[16]
      16.times do |i|
        m[i] = IO::ByteFormat::LittleEndian.decode(UInt32, block[i * 4, 4])
      end

      a, b, c, d = @h[0], @h[1], @h[2], @h[3]

      64.times do |i|
        case i
        when 0...16
          f = (b & c) | (~b & d)
          g = i
        when 16...32
          f = (d & b) | (~d & c)
          g = (5 * i + 1) % 16
        when 32...48
          f = b ^ c ^ d
          g = (3 * i + 5) % 16
        else
          f = c ^ (b | ~d)
          g = (7 * i) % 16
        end

        f = f &+ a &+ K[i] &+ m[g]
        a = d
        d = c
        c = b
        b = b &+ f.rotate_left(S[i])
      end

      @h[0] &+= a
      @h[1] &+= b
      @h[2] &+= c
      @h[3] &+= d
    end
  end
end
