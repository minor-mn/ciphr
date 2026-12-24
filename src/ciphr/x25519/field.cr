module Ciphr::X25519
  # Arithmetic modulo 2^255 - 19 on five 51-bit limbs, least significant first.
  # Also used by `Ed25519`.
  #
  # Runs on secret data: there must be no branch, table index or
  # overflow-checked operation that depends on a value.
  #
  # Limbs may exceed 51 bits between operations. `mul` accepts limbs up to 2^54
  # and returns limbs below 2^52, and `sub` needs a subtrahend from `mul` or
  # `decode`. So the result of one `add` or `sub`, or the sum of two such
  # results, may be passed to `mul`.
  #
  # :nodoc:
  module Field
    alias Element = StaticArray(UInt64, 5)

    ZERO = Element[0_u64, 0_u64, 0_u64, 0_u64, 0_u64]
    ONE  = Element[1_u64, 0_u64, 0_u64, 0_u64, 0_u64]

    private MASK = 0x7ffffffffffff_u64

    # Decodes 32 little-endian bytes, ignoring the top bit.
    def self.decode(bytes : Bytes) : Element
      w0, w1, w2, w3 = {0, 8, 16, 24}.map do |offset|
        IO::ByteFormat::LittleEndian.decode(UInt64, bytes[offset, 8])
      end

      Element[
        w0 & MASK,
        (w0 >> 51 | w1 << 13) & MASK,
        (w1 >> 38 | w2 << 26) & MASK,
        (w2 >> 25 | w3 << 39) & MASK,
        (w3 >> 12) & MASK,
      ]
    end

    # Encodes *a*, fully reduced, as 32 little-endian bytes.
    def self.encode(a : Element) : Bytes
      l0, l1, l2, l3, l4 = a[0], a[1], a[2], a[3], a[4]

      # q is 1 if a >= p, else 0; then a - q * p = a + 19 * q - q * 2^255.
      q = (l0 &+ 19) >> 51
      q = (l1 &+ q) >> 51
      q = (l2 &+ q) >> 51
      q = (l3 &+ q) >> 51
      q = (l4 &+ q) >> 51

      l0 &+= 19_u64 &* q
      l1 &+= l0 >> 51
      l2 &+= l1 >> 51
      l3 &+= l2 >> 51
      l4 &+= l3 >> 51
      l0 &= MASK
      l1 &= MASK
      l2 &= MASK
      l3 &= MASK
      l4 &= MASK

      bytes = Bytes.new(32)
      {
        l0 | l1 << 51,
        l1 >> 13 | l2 << 38,
        l2 >> 26 | l3 << 25,
        l3 >> 39 | l4 << 12,
      }.each_with_index do |word, i|
        IO::ByteFormat::LittleEndian.encode(word, bytes[8 * i, 8])
      end
      bytes
    end

    @[AlwaysInline]
    def self.add(a : Element, b : Element) : Element
      Element[a[0] &+ b[0], a[1] &+ b[1], a[2] &+ b[2], a[3] &+ b[3], a[4] &+ b[4]]
    end

    # Adds 2p first so that no limb underflows.
    @[AlwaysInline]
    def self.sub(a : Element, b : Element) : Element
      Element[
        a[0] &+ 0xfffffffffffda_u64 &- b[0],
        a[1] &+ 0xffffffffffffe_u64 &- b[1],
        a[2] &+ 0xffffffffffffe_u64 &- b[2],
        a[3] &+ 0xffffffffffffe_u64 &- b[3],
        a[4] &+ 0xffffffffffffe_u64 &- b[4],
      ]
    end

    def self.mul(a : Element, b : Element) : Element
      a0, a1, a2, a3, a4 = a[0], a[1], a[2], a[3], a[4]
      b0, b1, b2, b3, b4 = b[0], b[1], b[2], b[3], b[4]

      # 2^255 = 19 (mod p)
      c1, c2, c3, c4 = 19_u64 &* b1, 19_u64 &* b2, 19_u64 &* b3, 19_u64 &* b4

      r0 = wide(a0, b0) &+ wide(a1, c4) &+ wide(a2, c3) &+ wide(a3, c2) &+ wide(a4, c1)
      r1 = wide(a0, b1) &+ wide(a1, b0) &+ wide(a2, c4) &+ wide(a3, c3) &+ wide(a4, c2)
      r2 = wide(a0, b2) &+ wide(a1, b1) &+ wide(a2, b0) &+ wide(a3, c4) &+ wide(a4, c3)
      r3 = wide(a0, b3) &+ wide(a1, b2) &+ wide(a2, b1) &+ wide(a3, b0) &+ wide(a4, c4)
      r4 = wide(a0, b4) &+ wide(a1, b3) &+ wide(a2, b2) &+ wide(a3, b1) &+ wide(a4, b0)

      r1 &+= r0 >> 51
      r2 &+= r1 >> 51
      r3 &+= r2 >> 51
      r4 &+= r3 >> 51

      l0 = (r0.to_u64! & MASK) &+ 19_u64 &* (r4 >> 51).to_u64!
      l1 = (r1.to_u64! & MASK) &+ (l0 >> 51)
      Element[l0 & MASK, l1, r2.to_u64! & MASK, r3.to_u64! & MASK, r4.to_u64! & MASK]
    end

    # Returns *a* ^ (2 ^ *count*).
    def self.square(a : Element, count : Int32 = 1) : Element
      count.times { a = mul(a, a) }
      a
    end

    # Returns *a* ^ -1, computed as *a* ^ (p - 2), so 0 for 0.
    def self.invert(a : Element) : Element
      e250, a11 = power_chain(a)
      mul(square(e250, 5), a11)
    end

    # Returns *a* ^ ((p - 5) / 8) = *a* ^ (2^252 - 3), to compute square roots.
    def self.root_power(a : Element) : Element
      e250, _ = power_chain(a)
      mul(square(e250, 2), a)
    end

    # Returns *a* ^ (2^250 - 1) and *a* ^ 11.
    private def self.power_chain(a : Element) : {Element, Element}
      a2 = square(a)
      a9 = mul(square(a2, 2), a)
      a11 = mul(a9, a2)

      # eN is a ^ (2^N - 1)
      e5 = mul(square(a11), a9)
      e10 = mul(square(e5, 5), e5)
      e20 = mul(square(e10, 10), e10)
      e40 = mul(square(e20, 20), e20)
      e50 = mul(square(e40, 10), e10)
      e100 = mul(square(e50, 50), e50)
      e200 = mul(square(e100, 100), e100)
      {mul(square(e200, 50), e50), a11}
    end

    # Returns {b, a} if *swap* is 1, {a, b} if it is 0.
    @[AlwaysInline]
    def self.swap(swap : UInt64, a : Element, b : Element) : {Element, Element}
      mask = 0_u64 &- swap
      5.times do |i|
        difference = mask & (a[i] ^ b[i])
        a[i] ^= difference
        b[i] ^= difference
      end
      {a, b}
    end

    @[AlwaysInline]
    private def self.wide(a : UInt64, b : UInt64) : UInt128
      a.to_u128! &* b.to_u128!
    end
  end
end
