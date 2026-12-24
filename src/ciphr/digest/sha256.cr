require "./base"

module Ciphr::Digest
  # SHA-256 (FIPS 180-4).
  class SHA256 < Base
    extend ::Digest::ClassMethods

    private H0 = StaticArray[
      0x6a09e667_u32, 0xbb67ae85_u32, 0x3c6ef372_u32, 0xa54ff53a_u32,
      0x510e527f_u32, 0x9b05688c_u32, 0x1f83d9ab_u32, 0x5be0cd19_u32,
    ]

    private K = StaticArray[
      0x428a2f98_u32, 0x71374491_u32, 0xb5c0fbcf_u32, 0xe9b5dba5_u32,
      0x3956c25b_u32, 0x59f111f1_u32, 0x923f82a4_u32, 0xab1c5ed5_u32,
      0xd807aa98_u32, 0x12835b01_u32, 0x243185be_u32, 0x550c7dc3_u32,
      0x72be5d74_u32, 0x80deb1fe_u32, 0x9bdc06a7_u32, 0xc19bf174_u32,
      0xe49b69c1_u32, 0xefbe4786_u32, 0x0fc19dc6_u32, 0x240ca1cc_u32,
      0x2de92c6f_u32, 0x4a7484aa_u32, 0x5cb0a9dc_u32, 0x76f988da_u32,
      0x983e5152_u32, 0xa831c66d_u32, 0xb00327c8_u32, 0xbf597fc7_u32,
      0xc6e00bf3_u32, 0xd5a79147_u32, 0x06ca6351_u32, 0x14292967_u32,
      0x27b70a85_u32, 0x2e1b2138_u32, 0x4d2c6dfc_u32, 0x53380d13_u32,
      0x650a7354_u32, 0x766a0abb_u32, 0x81c2c92e_u32, 0x92722c85_u32,
      0xa2bfe8a1_u32, 0xa81a664b_u32, 0xc24b8b70_u32, 0xc76c51a3_u32,
      0xd192e819_u32, 0xd6990624_u32, 0xf40e3585_u32, 0x106aa070_u32,
      0x19a4c116_u32, 0x1e376c08_u32, 0x2748774c_u32, 0x34b0bcb5_u32,
      0x391c0cb3_u32, 0x4ed8aa4a_u32, 0x5b9cca4f_u32, 0x682e6ff3_u32,
      0x748f82ee_u32, 0x78a5636f_u32, 0x84c87814_u32, 0x8cc70208_u32,
      0x90befffa_u32, 0xa4506ceb_u32, 0xbef9a3f7_u32, 0xc67178f2_u32,
    ]

    @h : StaticArray(UInt32, 8) = H0

    def initialize
      super(64)
    end

    def digest_size : Int32
      32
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
      w = uninitialized UInt32[64]
      16.times do |i|
        w[i] = IO::ByteFormat::BigEndian.decode(UInt32, block[i * 4, 4])
      end
      16.upto(63) do |i|
        x = w[i - 15]
        y = w[i - 2]
        s0 = x.rotate_right(7) ^ x.rotate_right(18) ^ (x >> 3)
        s1 = y.rotate_right(17) ^ y.rotate_right(19) ^ (y >> 10)
        w[i] = w[i - 16] &+ s0 &+ w[i - 7] &+ s1
      end

      a, b, c, d, e, f, g, h = @h[0], @h[1], @h[2], @h[3], @h[4], @h[5], @h[6], @h[7]

      64.times do |i|
        s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25)
        ch = (e & f) ^ (~e & g)
        t1 = h &+ s1 &+ ch &+ K[i] &+ w[i]
        s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22)
        maj = (a & b) ^ (a & c) ^ (b & c)
        t2 = s0 &+ maj

        h = g
        g = f
        f = e
        e = d &+ t1
        d = c
        c = b
        b = a
        a = t1 &+ t2
      end

      @h[0] &+= a
      @h[1] &+= b
      @h[2] &+= c
      @h[3] &+= d
      @h[4] &+= e
      @h[5] &+= f
      @h[6] &+= g
      @h[7] &+= h
    end
  end
end
