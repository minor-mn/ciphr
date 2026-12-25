class Ciphr::AESGCM
  # The parts of AES-GCM that use CPU instructions. Must only be called if
  # `CPU::AES_GCM`. These instructions take constant time.
  #
  # GHASH is computed as POLYVAL (RFC 8452, appendix A), which avoids shifting
  # every product by one bit. Its field elements are 128-bit little-endian
  # integers, so GHASH blocks are byte-reversed.
  #
  # :nodoc:
  module Instructions
    # Bytes encrypted at once by `ctr10` and `ctr14`.
    CTR_SIZE = 128

    {% if flag?(:aarch64) && !flag?(:interpreted) %}
      # Applies the AES S-box to each byte of *word*.
      def self.sub_word(word : UInt32) : UInt32
        result = 0_u32
        # ShiftRows has no effect on four equal columns.
        asm(".arch_extension aes
             dup v0.4s, ${1:w}
             movi v1.16b, #0
             aese v0.16b, v1.16b
             umov ${0:w}, v0.s[0]"
                : "=r"(result) : "r"(word) : "v0", "v1" : "volatile")
        result
      end

      {% for rounds in [10, 14] %}
        # XORs *count* times 128 bytes of *src* with the key stream into *dst*,
        # with {{ rounds }} rounds: 10 for AES-128, 14 for AES-256.
        #
        # *counter* is the counter block as four big-endian words, in native byte
        # order. It is advanced.
        @[NoInline]
        def self.ctr{{ rounds }}(keys : UInt32*, counter : UInt32*, src : UInt8*, dst : UInt8*, count : Int32) : Nil
          return if count == 0
          remaining = count.to_u64

          # v0 to v7: blocks, v16: round key or input, v17: counter, v18: one
          {% begin %}
            {%
              code = [
                ".arch_extension aes",
                "ldr q17, [$4]",
                "movi v18.16b, #0",
                "mov w9, #1",
                "mov v18.s[3], w9",
                "1:",
              ]
              (0..7).each do |i|
                code << "rev32 v#{i}.16b, v17.16b"
                code << "add v17.4s, v17.4s, v18.4s"
              end
              (0...rounds).each do |round|
                code << "ldr q16, [$3, ##{16 * round}]"
                (0..7).each do |i|
                  code << "aese v#{i}.16b, v16.16b"
                  code << "aesmc v#{i}.16b, v#{i}.16b" if round < rounds - 1
                end
              end
              code << "ldr q19, [$3, ##{16 * rounds}]"
              (0..7).each do |i|
                code << "ldr q16, [$0, ##{16 * i}]"
                code << "eor v#{i}.16b, v#{i}.16b, v19.16b"
                code << "eor v#{i}.16b, v#{i}.16b, v16.16b"
                code << "str q#{i}, [$1, ##{16 * i}]"
              end
              code << "add $0, $0, #128"
              code << "add $1, $1, #128"
              code << "subs $2, $2, #1"
              code << "b.ne 1b"
              code << "str q17, [$4]"
            %}
            asm({{ code.join("\n") }}
                    : "=&r"(src), "=&r"(dst), "=&r"(remaining)
                    : "r"(keys), "r"(counter), "0"(src), "1"(dst), "2"(remaining)
                    : "v0", "v1", "v2", "v3", "v4", "v5", "v6", "v7", "v16", "v17", "v18", "v19", "x9", "cc", "memory"
                    : "volatile")
          {% end %}
        end
      {% end %}

      {% for blocks in [1, 8] %}
        # Adds *count* times {{ blocks }} blocks of *data* to the hash *state*.
        #
        # *powers* are the powers of the hash key, from the first on.
        @[NoInline]
        def self.ghash{{ blocks }}(state : UInt64*, powers : UInt64*, data : UInt8*, count : Int32) : Nil
          return if count == 0
          remaining = count.to_u64

          # v0: state, v1 to v3: low, middle and high part of the product,
          # v4: polynomial, v5: zero, v6: block, v7: power, v16, v17: temporary
          {% begin %}
            {%
              code = [
                ".arch_extension aes",
                "ldr q0, [$2]",
                "movi v5.16b, #0",
                "mov x9, #0xc200000000000000",
                "fmov d4, x9",
                "1:",
                "movi v1.16b, #0",
                "movi v2.16b, #0",
                "movi v3.16b, #0",
              ]
              (0...blocks).each do |i|
                code << "ldr q6, [$0, ##{16 * i}]"
                code << "ldr q7, [$3, ##{16 * (blocks - 1 - i)}]"
                code << "rev64 v6.16b, v6.16b"
                code << "ext v6.16b, v6.16b, v6.16b, #8"
                code << "eor v6.16b, v6.16b, v0.16b" if i == 0
                code << "pmull v16.1q, v6.1d, v7.1d"
                code << "pmull2 v17.1q, v6.2d, v7.2d"
                code << "ext v7.16b, v7.16b, v7.16b, #8"
                code << "eor v1.16b, v1.16b, v16.16b"
                code << "eor v3.16b, v3.16b, v17.16b"
                code << "pmull v16.1q, v6.1d, v7.1d"
                code << "pmull2 v17.1q, v6.2d, v7.2d"
                code << "eor v2.16b, v2.16b, v16.16b"
                code << "eor v2.16b, v2.16b, v17.16b"
              end
              code << "ext v16.16b, v5.16b, v2.16b, #8"
              code << "ext v2.16b, v2.16b, v5.16b, #8"
              code << "eor v1.16b, v1.16b, v16.16b"
              code << "eor v3.16b, v3.16b, v2.16b"
              # Montgomery reduction, 64 bits at a time
              (0..1).each do
                code << "pmull v16.1q, v1.1d, v4.1d"
                code << "ext v1.16b, v1.16b, v1.16b, #8"
                code << "eor v1.16b, v1.16b, v16.16b"
              end
              code << "eor v0.16b, v1.16b, v3.16b"
              code << "add $0, $0, ##{16 * blocks}"
              code << "subs $1, $1, #1"
              code << "b.ne 1b"
              code << "str q0, [$2]"
            %}
            asm({{ code.join("\n") }}
                    : "=&r"(data), "=&r"(remaining)
                    : "r"(state), "r"(powers), "0"(data), "1"(remaining)
                    : "v0", "v1", "v2", "v3", "v4", "v5", "v6", "v7", "v16", "v17", "x9", "cc", "memory"
                    : "volatile")
          {% end %}
        end
      {% end %}
    {% elsif flag?(:x86_64) && !flag?(:interpreted) %}
      # Applies the AES S-box to each byte of *word*.
      def self.sub_word(word : UInt32) : UInt32
        result = 0_u32
        asm("movd $1, %xmm0
             pshufd $$0, %xmm0, %xmm0
             aeskeygenassist $$0, %xmm0, %xmm0
             movd %xmm0, $0"
                : "=r"(result) : "r"(word) : "xmm0" : "volatile")
        result
      end

      {% for rounds in [10, 14] %}
        # XORs *count* times 128 bytes of *src* with the key stream into *dst*,
        # with {{ rounds }} rounds: 10 for AES-128, 14 for AES-256.
        #
        # *counter* is the counter block as four big-endian words, in native byte
        # order. It is advanced.
        @[NoInline]
        def self.ctr{{ rounds }}(keys : UInt32*, counter : UInt32*, src : UInt8*, dst : UInt8*, count : Int32) : Nil
          return if count == 0
          remaining = count.to_u64

          # xmm0 to xmm7: blocks, xmm8: counter, xmm9: one, xmm10: byte order,
          # xmm11: round key or input
          {% begin %}
            {%
              code = [
                "movdqu ($4), %xmm8",
                "movl $$1, %eax",
                "movd %eax, %xmm9",
                "pslldq $$12, %xmm9",
                "movabsq $$0x0405060700010203, %rax",
                "movq %rax, %xmm10",
                "movabsq $$0x0c0d0e0f08090a0b, %rax",
                "movq %rax, %xmm11",
                "punpcklqdq %xmm11, %xmm10",
                "1:",
                "movdqu ($3), %xmm11",
              ]
              (0..7).each do |i|
                code << "movdqa %xmm8, %xmm#{i}"
                code << "paddd %xmm9, %xmm8"
                code << "pshufb %xmm10, %xmm#{i}"
                code << "pxor %xmm11, %xmm#{i}"
              end
              (1..rounds).each do |round|
                code << "movdqu #{16 * round}($3), %xmm11"
                (0..7).each do |i|
                  code << (round < rounds ? "aesenc %xmm11, %xmm#{i}" : "aesenclast %xmm11, %xmm#{i}")
                end
              end
              (0..7).each do |i|
                code << "movdqu #{16 * i}($0), %xmm11"
                code << "pxor %xmm11, %xmm#{i}"
                code << "movdqu %xmm#{i}, #{16 * i}($1)"
              end
              code << "subq $$-128, $0"
              code << "subq $$-128, $1"
              code << "decq $2"
              code << "jnz 1b"
              code << "movdqu %xmm8, ($4)"
            %}
            asm({{ code.join("\n") }}
                    : "=&r"(src), "=&r"(dst), "=&r"(remaining)
                    : "r"(keys), "r"(counter), "0"(src), "1"(dst), "2"(remaining)
                    : "xmm0", "xmm1", "xmm2", "xmm3", "xmm4", "xmm5", "xmm6", "xmm7", "xmm8", "xmm9", "xmm10", "xmm11", "rax", "cc", "memory"
                    : "volatile")
          {% end %}
        end
      {% end %}

      {% for blocks in [1, 8] %}
        # Adds *count* times {{ blocks }} blocks of *data* to the hash *state*.
        #
        # *powers* are the powers of the hash key, from the first on.
        @[NoInline]
        def self.ghash{{ blocks }}(state : UInt64*, powers : UInt64*, data : UInt8*, count : Int32) : Nil
          return if count == 0
          remaining = count.to_u64

          # xmm0: state, xmm1 to xmm3: low, middle and high part of the product,
          # xmm4: polynomial, xmm5: byte order, xmm6: block, xmm7: power,
          # xmm8: temporary
          {% begin %}
            {%
              code = [
                "movdqu ($2), %xmm0",
                "movabsq $$0xc200000000000000, %rax",
                "movq %rax, %xmm4",
                "movabsq $$0x08090a0b0c0d0e0f, %rax",
                "movq %rax, %xmm5",
                "movabsq $$0x0001020304050607, %rax",
                "movq %rax, %xmm6",
                "punpcklqdq %xmm6, %xmm5",
                "1:",
                "pxor %xmm1, %xmm1",
                "pxor %xmm2, %xmm2",
                "pxor %xmm3, %xmm3",
              ]
              (0...blocks).each do |i|
                code << "movdqu #{16 * i}($0), %xmm6"
                code << "movdqu #{16 * (blocks - 1 - i)}($3), %xmm7"
                code << "pshufb %xmm5, %xmm6"
                code << "pxor %xmm0, %xmm6" if i == 0
                code << "movdqa %xmm6, %xmm8"
                code << "pclmulqdq $$0x00, %xmm7, %xmm8"
                code << "pxor %xmm8, %xmm1"
                code << "movdqa %xmm6, %xmm8"
                code << "pclmulqdq $$0x11, %xmm7, %xmm8"
                code << "pxor %xmm8, %xmm3"
                code << "movdqa %xmm6, %xmm8"
                code << "pclmulqdq $$0x10, %xmm7, %xmm8"
                code << "pxor %xmm8, %xmm2"
                code << "pclmulqdq $$0x01, %xmm7, %xmm6"
                code << "pxor %xmm6, %xmm2"
              end
              code << "movdqa %xmm2, %xmm8"
              code << "pslldq $$8, %xmm8"
              code << "psrldq $$8, %xmm2"
              code << "pxor %xmm8, %xmm1"
              code << "pxor %xmm2, %xmm3"
              # Montgomery reduction, 64 bits at a time
              (0..1).each do
                code << "movdqa %xmm4, %xmm8"
                code << "pclmulqdq $$0x00, %xmm1, %xmm8"
                code << "pshufd $$0x4e, %xmm1, %xmm1"
                code << "pxor %xmm8, %xmm1"
              end
              code << "movdqa %xmm1, %xmm0"
              code << "pxor %xmm3, %xmm0"
              code << "addq $$#{16 * blocks}, $0"
              code << "decq $1"
              code << "jnz 1b"
              code << "movdqu %xmm0, ($2)"
            %}
            asm({{ code.join("\n") }}
                    : "=&r"(data), "=&r"(remaining)
                    : "r"(state), "r"(powers), "0"(data), "1"(remaining)
                    : "xmm0", "xmm1", "xmm2", "xmm3", "xmm4", "xmm5", "xmm6", "xmm7", "xmm8", "rax", "cc", "memory"
                    : "volatile")
          {% end %}
        end
      {% end %}
    {% else %}
      # Never called, see `CPU::AES_GCM`.
      {% for name in %w(sub_word ctr10 ctr14 ghash1 ghash8) %}
        def self.{{ name.id }}(*args) : NoReturn
          raise NotImplementedError.new("AES instructions")
        end
      {% end %}
    {% end %}
  end
end
