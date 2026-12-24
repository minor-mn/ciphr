require "../cpu"
require "./base"

module Ciphr::Digest
  # SHA-256 (FIPS 180-4).
  #
  # Uses the SHA-256 instructions of ARM64 and x86-64 CPUs that have them.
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
      {% if (flag?(:aarch64) || flag?(:x86_64)) && !flag?(:interpreted) %}
        return process_block_hardware(block) if hardware?
      {% end %}
      process_block_software(block)
    end

    private def hardware? : Bool
      CPU::SHA256
    end

    {% if flag?(:aarch64) %}
      # v0, v1: state (ABCD, EFGH), v2, v3: its initial value,
      # v4 to v7: message schedule, v16, v17: temporary
      private def process_block_hardware(block : Bytes) : Nil
        {% begin %}
          {%
            code = [
              ".arch_extension sha2",
              "ldp q0, q1, [$0]",
              "ldp q4, q5, [$1]",
              "ldp q6, q7, [$1, #32]",
              "mov v2.16b, v0.16b",
              "mov v3.16b, v1.16b",
            ]
            (4..7).each { |i| code << "rev32 v#{i}.16b, v#{i}.16b" }

            # Four rounds each
            (0..15).each do |i|
              w0 = 4 + i % 4
              w1 = 4 + (i + 1) % 4
              w2 = 4 + (i + 2) % 4
              w3 = 4 + (i + 3) % 4
              code << "ldr q16, [$2, ##{16 * i}]"
              code << "add v16.4s, v16.4s, v#{w0}.4s"
              code << "sha256su0 v#{w0}.4s, v#{w1}.4s" if i < 12
              code << "mov v17.16b, v0.16b"
              code << "sha256h q0, q1, v16.4s"
              code << "sha256h2 q1, q17, v16.4s"
              code << "sha256su1 v#{w0}.4s, v#{w2}.4s, v#{w3}.4s" if i < 12
            end

            code << "add v0.4s, v0.4s, v2.4s"
            code << "add v1.4s, v1.4s, v3.4s"
            code << "stp q0, q1, [$0]"
          %}
          asm({{ code.join("\n") }}
                  :: "r"(pointerof(@h)), "r"(block.to_unsafe), "r"(pointerof(K))
                  : "v0", "v1", "v2", "v3", "v4", "v5", "v6", "v7", "v16", "v17", "memory"
                  : "volatile")
        {% end %}
      end
    {% elsif flag?(:x86_64) %}
      # xmm1, xmm2: state (ABEF, CDGH), xmm9, xmm10: its initial value,
      # xmm3 to xmm6: message schedule, xmm8: byte order, xmm0, xmm7: temporary
      private def process_block_hardware(block : Bytes) : Nil
        {% begin %}
          {%
            code = [
              "movdqu ($0), %xmm1",
              "movdqu 16($0), %xmm2",
              "pshufd $$0xb1, %xmm1, %xmm1",
              "pshufd $$0x1b, %xmm2, %xmm2",
              "movdqa %xmm1, %xmm7",
              "palignr $$8, %xmm2, %xmm1",
              "pblendw $$0xf0, %xmm7, %xmm2",
              "movdqa %xmm1, %xmm9",
              "movdqa %xmm2, %xmm10",
              "movq $3, %xmm8",
              "movq $4, %xmm7",
              "punpcklqdq %xmm7, %xmm8",
            ]

            # Four rounds each
            (0..15).each do |i|
              w0 = 3 + i % 4
              w1 = 3 + (i + 1) % 4
              w2 = 3 + (i + 2) % 4
              w3 = 3 + (i + 3) % 4
              if i < 4
                code << "movdqu #{16 * i}($1), %xmm#{w0}"
                code << "pshufb %xmm8, %xmm#{w0}"
              else
                code << "sha256msg1 %xmm#{w1}, %xmm#{w0}"
                code << "movdqa %xmm#{w3}, %xmm7"
                code << "palignr $$4, %xmm#{w2}, %xmm7"
                code << "paddd %xmm7, %xmm#{w0}"
                code << "sha256msg2 %xmm#{w3}, %xmm#{w0}"
              end
              code << "movdqu #{16 * i}($2), %xmm0"
              code << "paddd %xmm#{w0}, %xmm0"
              code << "sha256rnds2 %xmm0, %xmm1, %xmm2"
              code << "pshufd $$0x0e, %xmm0, %xmm0"
              code << "sha256rnds2 %xmm0, %xmm2, %xmm1"
            end

            code << "paddd %xmm9, %xmm1"
            code << "paddd %xmm10, %xmm2"
            code << "pshufd $$0x1b, %xmm1, %xmm7"
            code << "pshufd $$0xb1, %xmm2, %xmm2"
            code << "movdqa %xmm7, %xmm1"
            code << "pblendw $$0xf0, %xmm2, %xmm1"
            code << "palignr $$8, %xmm7, %xmm2"
            code << "movdqu %xmm1, ($0)"
            code << "movdqu %xmm2, 16($0)"
          %}
          asm({{ code.join("\n") }}
                  :: "r"(pointerof(@h)), "r"(block.to_unsafe), "r"(pointerof(K)),
                     "r"(0x0405060700010203_u64), "r"(0x0c0d0e0f08090a0b_u64)
                  : "xmm0", "xmm1", "xmm2", "xmm3", "xmm4", "xmm5", "xmm6", "xmm7", "xmm8", "xmm9", "xmm10", "memory"
                  : "volatile")
        {% end %}
      end
    {% end %}

    private def process_block_software(block : Bytes) : Nil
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
