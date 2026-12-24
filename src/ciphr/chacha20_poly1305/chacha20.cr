require "../cpu"

class Ciphr::ChaCha20Poly1305
  # The ChaCha20 stream cipher (RFC 8439, section 2.4).
  #
  # :nodoc:
  struct ChaCha20
    # Key and nonce as little-endian words.
    @key = StaticArray(UInt32, 8).new(0_u32)
    @nonce = StaticArray(UInt32, 3).new(0_u32)

    def initialize(key : Bytes, nonce : Bytes)
      8.times { |i| @key[i] = decode(key, 4 * i) }
      3.times { |i| @nonce[i] = decode(nonce, 4 * i) }
    end

    # Writes the first *dst.size* (at most 64) bytes of key stream block
    # *counter*.
    def block(counter : UInt32, dst : Bytes) : Nil
      stream = uninitialized UInt8[64]
      words = block_words(counter)
      16.times { |i| IO::ByteFormat::LittleEndian.encode(words[i], stream.to_slice[4 * i, 4]) }
      stream.to_slice[0, dst.size].copy_to(dst)
    end

    # XORs *src* with the key stream from block *counter* on into *dst*, which
    # may be the same memory.
    def xor(counter : UInt32, src : Bytes, dst : Bytes) : Nil
      raise IndexError.new if dst.size < src.size

      while src.size >= 1024
        if CPU::AVX2
          xor_16blocks_avx2(counter, src, dst)
        else
          xor_16blocks(counter, src, dst)
        end
        counter &+= 16
        src += 1024
        dst += 1024
      end

      while src.size >= 64
        words = block_words(counter)
        counter &+= 1
        16.times do |i|
          IO::ByteFormat::LittleEndian.encode(words[i] ^ decode(src, 4 * i), dst[4 * i, 4])
        end
        src += 64
        dst += 64
      end

      unless src.empty?
        stream = uninitialized UInt8[64]
        block(counter, stream.to_slice)
        src.each_with_index { |byte, i| dst[i] = byte ^ stream[i] }
      end
    end

    @[AlwaysInline]
    private def decode(bytes : Bytes, offset : Int32) : UInt32
      IO::ByteFormat::LittleEndian.decode(UInt32, bytes[offset, 4])
    end

    # XORs the 1024 bytes of *src* with the key stream from block *counter* on.
    @[NoInline]
    def xor_16blocks(counter : UInt32, src : Bytes, dst : Bytes) : Nil
      xor_16blocks_impl(counter, src, dst)
    end

    # :ditto:
    #
    # The same code, compiled to 8-wide 256-bit SIMD instructions. Must only be
    # called if `CPU::AVX2`. Older compilers lack the annotation.
    {% if flag?(:x86_64) && @top_level.has_constant?("TargetFeature") %}
      @[TargetFeature("+avx2")]
    {% end %}
    @[NoInline]
    def xor_16blocks_avx2(counter : UInt32, src : Bytes, dst : Bytes) : Nil
      xor_16blocks_impl(counter, src, dst)
    end

    # Computes 16 consecutive ChaCha20 blocks in Structure-of-Arrays layout
    # (word i of block k at x[i * 16 + k]) and XORs src into dst.
    # Processing 16 lanes lets LLVM's loop vectorizer emit 4-wide 128-bit SIMD
    # instructions (NEON / SSE2), or 8-wide ones with AVX2, across all 10 double-rounds.
    @[AlwaysInline]
    private def xor_16blocks_impl(counter : UInt32, src : Bytes, dst : Bytes) : Nil
      x = uninitialized StaticArray(UInt32, 256)
      xp = x.to_unsafe

      k0, k1, k2, k3 = @key[0], @key[1], @key[2], @key[3]
      k4, k5, k6, k7 = @key[4], @key[5], @key[6], @key[7]
      n0, n1, n2 = @nonce[0], @nonce[1], @nonce[2]

      16.times do |k|
        xp[0 * 16 + k] = 0x61707865_u32
        xp[1 * 16 + k] = 0x3320646e_u32
        xp[2 * 16 + k] = 0x79622d32_u32
        xp[3 * 16 + k] = 0x6b206574_u32
        xp[4 * 16 + k] = k0
        xp[5 * 16 + k] = k1
        xp[6 * 16 + k] = k2
        xp[7 * 16 + k] = k3
        xp[8 * 16 + k] = k4
        xp[9 * 16 + k] = k5
        xp[10 * 16 + k] = k6
        xp[11 * 16 + k] = k7
        xp[12 * 16 + k] = counter &+ k.to_u32!
        xp[13 * 16 + k] = n0
        xp[14 * 16 + k] = n1
        xp[15 * 16 + k] = n2
      end

      10.times do
        {% for q in [
                      [0, 4, 8, 12], [1, 5, 9, 13], [2, 6, 10, 14], [3, 7, 11, 15],
                      [0, 5, 10, 15], [1, 6, 11, 12], [2, 7, 8, 13], [3, 4, 9, 14],
                    ] %}
          {% a, b, c, d = q[0] * 16, q[1] * 16, q[2] * 16, q[3] * 16 %}
          16.times do |k|
            xa = xp[{{ a }} + k]
            xb = xp[{{ b }} + k]
            xc = xp[{{ c }} + k]
            xd = xp[{{ d }} + k]

            xa &+= xb
            xd = (xd ^ xa).rotate_left(16)
            xc &+= xd
            xb = (xb ^ xc).rotate_left(12)
            xa &+= xb
            xd = (xd ^ xa).rotate_left(8)
            xc &+= xd
            xb = (xb ^ xc).rotate_left(7)

            xp[{{ a }} + k] = xa
            xp[{{ b }} + k] = xb
            xp[{{ c }} + k] = xc
            xp[{{ d }} + k] = xd
          end
        {% end %}
      end

      16.times do |k|
        xp[0 * 16 + k] &+= 0x61707865_u32
        xp[1 * 16 + k] &+= 0x3320646e_u32
        xp[2 * 16 + k] &+= 0x79622d32_u32
        xp[3 * 16 + k] &+= 0x6b206574_u32
        xp[4 * 16 + k] &+= k0
        xp[5 * 16 + k] &+= k1
        xp[6 * 16 + k] &+= k2
        xp[7 * 16 + k] &+= k3
        xp[8 * 16 + k] &+= k4
        xp[9 * 16 + k] &+= k5
        xp[10 * 16 + k] &+= k6
        xp[11 * 16 + k] &+= k7
        xp[12 * 16 + k] &+= counter &+ k.to_u32!
        xp[13 * 16 + k] &+= n0
        xp[14 * 16 + k] &+= n1
        xp[15 * 16 + k] &+= n2
      end

      src_ptr = src.to_unsafe
      dst_ptr = dst.to_unsafe
      16.times do |lane|
        base = lane * 64
        {% for i in 0..15 %}
          w = xp[{{ i * 16 }} + lane] ^ IO::ByteFormat::LittleEndian.decode(UInt32, Slice.new(src_ptr + base + {{ 4 * i }}, 4))
          IO::ByteFormat::LittleEndian.encode(w, Slice.new(dst_ptr + base + {{ 4 * i }}, 4))
        {% end %}
      end
    end

    private def block_words(counter : UInt32) : StaticArray(UInt32, 16)
      s = StaticArray[
        0x61707865_u32, 0x3320646e_u32, 0x79622d32_u32, 0x6b206574_u32,
        @key[0], @key[1], @key[2], @key[3],
        @key[4], @key[5], @key[6], @key[7],
        counter, @nonce[0], @nonce[1], @nonce[2],
      ]
      {% for i in 0..15 %}
        x{{ i }} = s[{{ i }}]
      {% end %}

      10.times do
        # Column rounds, then diagonal rounds
        {% for q in [
                      [0, 4, 8, 12], [1, 5, 9, 13], [2, 6, 10, 14], [3, 7, 11, 15],
                      [0, 5, 10, 15], [1, 6, 11, 12], [2, 7, 8, 13], [3, 4, 9, 14],
                    ] %}
          {% a, b, c, d = q[0], q[1], q[2], q[3] %}
          x{{ a }} &+= x{{ b }}
          x{{ d }} = (x{{ d }} ^ x{{ a }}).rotate_left(16)
          x{{ c }} &+= x{{ d }}
          x{{ b }} = (x{{ b }} ^ x{{ c }}).rotate_left(12)
          x{{ a }} &+= x{{ b }}
          x{{ d }} = (x{{ d }} ^ x{{ a }}).rotate_left(8)
          x{{ c }} &+= x{{ d }}
          x{{ b }} = (x{{ b }} ^ x{{ c }}).rotate_left(7)
        {% end %}
      end

      {% for i in 0..15 %}
        s[{{ i }}] &+= x{{ i }}
      {% end %}
      s
    end
  end
end
