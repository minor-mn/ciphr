class Ciphr::ChaCha20Poly1305
  # The Poly1305 one-time authenticator (RFC 8439, section 2.5). `update` is for
  # messages made of zero-padded 16-byte blocks as in the AEAD construction,
  # `update_last` for the end of any other message.
  #
  # Works modulo 2^130 - 5 on limbs of 44, 44 and 42 bits. Runs on secret data:
  # there must be no branch, table index or overflow-checked operation that
  # depends on a value.
  #
  # :nodoc:
  struct Poly1305
    private MASK44 = 0xfffffffffff_u64
    private MASK42 = 0x3ffffffffff_u64

    @r0 : UInt64
    @r1 : UInt64
    @r2 : UInt64
    @s0 : UInt64
    @s1 : UInt64

    @h0 = 0_u64
    @h1 = 0_u64
    @h2 = 0_u64

    # *key* is the 32-byte one-time key r || s.
    def initialize(key : Bytes)
      t0, t1 = decode(key, 0), decode(key, 8)
      # Clamped r
      @r0 = t0 & 0xffc0fffffff_u64
      @r1 = (t0 >> 44 | t1 << 20) & 0xfffffc0ffff_u64
      @r2 = (t1 >> 24) & 0x00ffffffc0f_u64
      @s0 = decode(key, 16)
      @s1 = decode(key, 24)
    end

    # Processes *data*, padded with zeros to a multiple of 16 bytes.
    def update(data : Bytes) : Nil
      while data.size >= 16
        process(decode(data, 0), decode(data, 8))
        data += 16
      end

      unless data.empty?
        block = StaticArray(UInt8, 16).new(0_u8)
        data.copy_to(block.to_slice)
        process(decode(block.to_slice, 0), decode(block.to_slice, 8))
      end
    end

    # Processes the end of a message, without padding it.
    def update_last(data : Bytes) : Nil
      rest = data.size & 15
      update(data[0, data.size - rest])
      return if rest == 0

      block = StaticArray(UInt8, 16).new(0_u8)
      data[data.size - rest, rest].copy_to(block.to_slice)
      block[rest] = 1_u8
      process(decode(block.to_slice, 0), decode(block.to_slice, 8), 0_u64)
    end

    # Processes one block given as two little-endian words. *high* is the bit
    # above them, which a shorter last block contains itself.
    def process(t0 : UInt64, t1 : UInt64, high : UInt64 = 1_u64 << 40) : Nil
      h0 = @h0 &+ (t0 & MASK44)
      h1 = @h1 &+ ((t0 >> 44 | t1 << 20) & MASK44)
      h2 = @h2 &+ (t1 >> 24 | high)

      # 2^132 = 20 (mod p)
      u1 = @r1 &* 20
      u2 = @r2 &* 20

      d0 = wide(h0, @r0) &+ wide(h1, u2) &+ wide(h2, u1)
      d1 = wide(h0, @r1) &+ wide(h1, @r0) &+ wide(h2, u2)
      d2 = wide(h0, @r2) &+ wide(h1, @r1) &+ wide(h2, @r0)

      d1 &+= d0 >> 44
      d2 &+= d1 >> 44
      h0 = (d0.to_u64! & MASK44) &+ (d2 >> 42).to_u64! &* 5

      @h0 = h0 & MASK44
      @h1 = (d1.to_u64! & MASK44) &+ (h0 >> 44)
      @h2 = d2.to_u64! & MASK42
    end

    # Writes the 16-byte tag. The state must not be used afterwards.
    def final(dst : Bytes) : Nil
      h0, h1, h2 = @h0, @h1, @h2

      # Carry until all limbs are in range.
      2.times do
        h2 &+= h1 >> 44
        h1 &= MASK44
        h0 &+= (h2 >> 42) &* 5
        h2 &= MASK42
        h1 &+= h0 >> 44
        h0 &= MASK44
      end

      # g = h - p, which is negative if h is already reduced.
      g0 = h0 &+ 5
      g1 = h1 &+ (g0 >> 44)
      g2 = h2 &+ (g1 >> 44) &- (1_u64 << 42)
      keep = 0_u64 &- (g2 >> 63)
      h0 = (h0 & keep) | (g0 & MASK44 & ~keep)
      h1 = (h1 & keep) | (g1 & MASK44 & ~keep)
      h2 = (h2 & keep) | (g2 & ~keep)

      # (h + s) mod 2^128
      low = (h0 | h1 << 44).to_u128! &+ @s0.to_u128!
      high = (h1 >> 20 | h2 << 24) &+ @s1 &+ (low >> 64).to_u64!
      IO::ByteFormat::LittleEndian.encode(low.to_u64!, dst[0, 8])
      IO::ByteFormat::LittleEndian.encode(high, dst[8, 8])
    end

    @[AlwaysInline]
    private def decode(bytes : Bytes, offset : Int32) : UInt64
      IO::ByteFormat::LittleEndian.decode(UInt64, bytes[offset, 8])
    end

    @[AlwaysInline]
    private def wide(a : UInt64, b : UInt64) : UInt128
      a.to_u128! &* b.to_u128!
    end
  end
end
