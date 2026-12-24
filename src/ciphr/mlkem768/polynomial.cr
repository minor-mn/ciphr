require "../digest/keccak"

module Ciphr::MLKEM768
  # The modulus.
  #
  # :nodoc:
  Q = 3329_u32

  # Polynomials of degree 255 modulo Q, or their number-theoretic transforms
  # (FIPS 203, section 4). All coefficients are less than Q.
  #
  # Except for `sample_ntt`, this runs on secret data: there must be no branch,
  # table index, division or overflow-checked operation that depends on a value.
  #
  # An element is a reference: as a `StaticArray`, LLVM would take seconds to
  # compile the copies. The methods whose names say so change their argument.
  #
  # :nodoc:
  module Polynomial
    alias Element = Slice(UInt32)

    SIZE = 256

    alias Vector = StaticArray(Element, 3)

    # 17 ^ BitRev7(i)
    private ZETAS = StaticArray(UInt32, 128).new { |i| power(reverse(i)) }

    # 17 ^ (2 BitRev7(i) + 1)
    private GAMMAS = StaticArray(UInt32, 128).new { |i| power(2 * reverse(i) + 1) }

    # Adds *b* to *a*.
    def self.add!(a : Element, b : Element) : Element
      256.times { |i| a.to_unsafe[i] = subtract_once(a.unsafe_fetch(i) &+ b.unsafe_fetch(i)) }
      a
    end

    # Subtracts *b* from *a*.
    def self.sub!(a : Element, b : Element) : Element
      256.times { |i| a.to_unsafe[i] = subtract_once(a.unsafe_fetch(i) &+ Q &- b.unsafe_fetch(i)) }
      a
    end

    # Transforms *a* (algorithm 9).
    def self.ntt!(a : Element) : Element
      f = a.to_unsafe
      index = 1
      length = 128
      while length >= 2
        start = 0
        while start < 256
          zeta = ZETAS.unsafe_fetch(index)
          index += 1
          length.times do |j|
            low, high = f + start + j, f + start + j + length
            t = reduce(zeta &* high.value)
            high.value = subtract_once(low.value &+ Q &- t)
            low.value = subtract_once(low.value &+ t)
          end
          start += 2 * length
        end
        length >>= 1
      end
      a
    end

    # Transforms *a* back (algorithm 10).
    def self.inverse_ntt!(a : Element) : Element
      f = a.to_unsafe
      index = 127
      length = 2
      while length <= 128
        start = 0
        while start < 256
          zeta = ZETAS.unsafe_fetch(index)
          index -= 1
          length.times do |j|
            low, high = f + start + j, f + start + j + length
            t = low.value
            low.value = subtract_once(t &+ high.value)
            high.value = reduce(zeta &* (high.value &+ Q &- t))
          end
          start += 2 * length
        end
        length <<= 1
      end
      # 3303 = 128^-1
      256.times { |i| f[i] = reduce(f[i] &* 3303) }
      a
    end

    # Returns the sum of the products of the transforms in *a* and *b*
    # (algorithm 11).
    def self.dot(a : Vector, b : Vector) : Element
      result = Element.new(SIZE)
      128.times do |i|
        gamma = GAMMAS.unsafe_fetch(i)
        c0 = c1 = 0_u32
        3.times do |j|
          f, g = a.unsafe_fetch(j).to_unsafe, b.unsafe_fetch(j).to_unsafe
          a0, a1 = f[2 * i], f[2 * i + 1]
          b0, b1 = g[2 * i], g[2 * i + 1]
          c0 &+= a0 &* b0 &+ reduce(a1 &* b1) &* gamma
          c1 &+= a0 &* b1 &+ a1 &* b0
        end
        result.to_unsafe[2 * i] = reduce(c0)
        result.to_unsafe[2 * i + 1] = reduce(c1)
      end
      result
    end

    # Returns a uniformly random transform that depends on the public *seed*
    # (algorithm 7).
    def self.sample_ntt(seed : Bytes, column : Int32, row : Int32) : Element
      sponge = Digest::KeccakSponge.new(168, 24)
      sponge.absorb(seed)
      sponge.absorb(Bytes[column, row])
      sponge.pad(0x1f_u8)

      result = Element.new(SIZE)
      block = uninitialized UInt8[168]
      count = 0
      while count < 256
        sponge.squeeze(block.to_slice)
        0.step(to: 165, by: 3) do |i|
          b0, b1, b2 = block[i].to_u32, block[i + 1].to_u32, block[i + 2].to_u32
          {b0 | (b1 & 15) << 8, b1 >> 4 | b2 << 4}.each do |value|
            if value < Q && count < 256
              result[count] = value
              count += 1
            end
          end
        end
      end
      result
    end

    # Returns small random coefficients that depend on the secret *seed*
    # (algorithm 8, with eta = 2).
    def self.sample_noise(seed : Bytes, index : Int32) : Element
      sponge = Digest::KeccakSponge.new(136, 24)
      sponge.absorb(seed)
      sponge.absorb(Bytes[index])
      bytes = uninitialized UInt8[128]
      sponge.finish(0x1f_u8, bytes.to_slice)

      result = Element.new(SIZE)
      256.times do |i|
        bits = bytes.unsafe_fetch(i >> 1).to_u32! >> (4 * (i & 1))
        x = (bits & 1) &+ (bits >> 1 & 1)
        y = (bits >> 2 & 1) &+ (bits >> 3 & 1)
        result.to_unsafe[i] = subtract_once(x &+ Q &- y)
      end
      result
    end

    # Writes the coefficients with *bits* bits each (algorithm 5).
    def self.encode(a : Element, bits : Int32, dst : Bytes) : Nil
      buffer = 0_u32
      filled = 0
      offset = 0
      256.times do |i|
        buffer |= a.unsafe_fetch(i) << filled
        filled += bits
        while filled >= 8
          dst[offset] = buffer.to_u8!
          offset += 1
          buffer >>= 8
          filled -= 8
        end
      end
    end

    # Reads coefficients with *bits* bits each (algorithm 6). They may be Q or
    # more if *bits* is 12.
    def self.decode(src : Bytes, bits : Int32) : Element
      mask = (1_u32 << bits) - 1
      buffer = 0_u32
      filled = 0
      offset = 0
      Element.new(SIZE) do
        while filled < bits
          buffer |= src[offset].to_u32! << filled
          offset += 1
          filled += 8
        end
        value = buffer & mask
        buffer >>= bits
        filled -= bits
        value
      end
    end

    # Rounds each coefficient x to 2^bits x / Q modulo 2^bits (section 4.2.1).
    def self.compress(a : Element, bits : Int32) : Element
      mask = (1_u32 << bits) - 1
      a.map do |x|
        # A multiplication instead of the division, exact for all x < Q
        numerator = (x << bits) &+ Q // 2
        ((numerator.to_u64! &* 5160670) >> 34).to_u32! & mask
      end
    end

    def self.decompress(a : Element, bits : Int32) : Element
      half = 1_u32 << (bits - 1)
      a.map { |y| (y &* Q &+ half) >> bits }
    end

    # Reduces x < 2^27 (Barrett).
    @[AlwaysInline]
    def self.reduce(x : UInt32) : UInt32
      quotient = ((x.to_u64! &* 20642678) >> 36).to_u32!
      subtract_once(x &- quotient &* Q)
    end

    # Reduces x < 2 Q.
    @[AlwaysInline]
    def self.subtract_once(x : UInt32) : UInt32
      difference = x &- Q
      difference &+ (Q & (0_u32 &- (difference >> 31)))
    end

    private def self.reverse(i : Int32) : Int32
      (0...7).sum { |bit| i.bit(bit) << (6 - bit) }
    end

    private def self.power(exponent : Int32) : UInt32
      result = 1_u32
      exponent.times { result = result * 17 % Q }
      result
    end
  end
end
