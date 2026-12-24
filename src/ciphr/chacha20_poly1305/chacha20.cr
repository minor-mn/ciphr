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
