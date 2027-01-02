require "../digest/keccak"

# Code shared by ML-DSA-44, ML-DSA-65 and ML-DSA-87 (FIPS 204).
#
# :nodoc:
module Ciphr::MLDSA
  # The modulus, 2^23 - 2^13 + 1.
  Q = 8380417_u32

  # The bits that are dropped from the public key.
  D = 13

  # Polynomials of degree 255 modulo Q, or their number-theoretic transforms
  # (FIPS 204, section 7.5). All coefficients are at least 0 and less than Q: a
  # negative one is Q more.
  #
  # Except for what the comments call public, this runs on secret data: there
  # must be no branch, table index, division or overflow-checked operation that
  # depends on a value.
  #
  # An element is a reference: as a `StaticArray`, LLVM would take seconds to
  # compile the copies. The methods whose names say so change their argument.
  #
  # :nodoc:
  module Polynomial
    alias Element = Slice(UInt32)
    alias Vector = Array(Element)

    SIZE = 256

    private HALF = ((Q - 1) // 2).to_i32

    # 256^-1
    private INVERSE_SIZE = 8347681_u64

    # 1753 ^ BitRev8(i)
    private ZETAS = StaticArray(UInt32, 256).new { |i| power(reverse(i)) }

    private def self.reverse(value : Int32) : Int32
      result = 0
      8.times { |bit| result |= ((value >> bit) & 1) << (7 - bit) }
      result
    end

    # Only for the constants.
    private def self.power(exponent : Int32) : UInt32
      result = 1_u64
      exponent.times { result = result * 1753 % Q }
      result.to_u32
    end

    def self.zero : Element
      Element.new(SIZE, 0_u32)
    end

    # Returns *x* - Q if that is not negative. *x* is less than 2 Q.
    @[AlwaysInline]
    def self.subtract_once(x : UInt32) : UInt32
      t = x &- Q
      t &+ (Q & (0_u32 &- (t >> 31)))
    end

    # Returns *x* modulo Q, for a product of two coefficients. As 2^23 is
    # 2^13 - 1 modulo Q, the upper bits fold into the lower ones.
    @[AlwaysInline]
    def self.reduce(x : UInt64) : UInt32
      x = (x >> 23) &* 8191 &+ (x & 0x7fffff)
      x = (x >> 23) &* 8191 &+ (x & 0x7fffff)
      x = (x >> 23) &* 8191 &+ (x & 0x7fffff)
      subtract_once(x.to_u32!)
    end

    # Returns the coefficient as a number between -(Q - 1) / 2 and (Q - 1) / 2.
    @[AlwaysInline]
    def self.center(x : UInt32) : Int32
      value = x.to_i32!
      value &- (((HALF &- value) >> 31) & Q.to_i32!)
    end

    # Adds *b* to *a*.
    def self.add!(a : Element, b : Element) : Element
      SIZE.times { |i| a.to_unsafe[i] = subtract_once(a.unsafe_fetch(i) &+ b.unsafe_fetch(i)) }
      a
    end

    # Subtracts *b* from *a*.
    def self.sub!(a : Element, b : Element) : Element
      SIZE.times { |i| a.to_unsafe[i] = subtract_once(a.unsafe_fetch(i) &+ Q &- b.unsafe_fetch(i)) }
      a
    end

    # Returns the product of two transforms.
    def self.multiply(a : Element, b : Element) : Element
      result = Element.new(SIZE)
      SIZE.times { |i| result.to_unsafe[i] = reduce(a.unsafe_fetch(i).to_u64! &* b.unsafe_fetch(i)) }
      result
    end

    # Returns the sum of the products of the transforms in *a* and *b*.
    def self.dot(a : Vector, b : Vector) : Element
      result = zero
      a.each_with_index { |element, index| add!(result, multiply(element, b[index])) }
      result
    end

    # Transforms *a* (algorithm 41).
    def self.ntt!(a : Element) : Element
      f = a.to_unsafe
      index = 0
      length = 128
      while length >= 1
        start = 0
        while start < SIZE
          index += 1
          zeta = ZETAS.unsafe_fetch(index).to_u64!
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

    # Transforms *a* back (algorithm 42).
    def self.inverse_ntt!(a : Element) : Element
      f = a.to_unsafe
      index = 256
      length = 1
      while length < SIZE
        start = 0
        while start < SIZE
          index -= 1
          zeta = (Q &- ZETAS.unsafe_fetch(index)).to_u64!
          length.times do |j|
            low, high = f + start + j, f + start + j + length
            t = low.value
            low.value = subtract_once(t &+ high.value)
            high.value = reduce(zeta &* subtract_once(t &+ Q &- high.value))
          end
          start += 2 * length
        end
        length <<= 1
      end
      SIZE.times { |i| f[i] = reduce(INVERSE_SIZE &* f[i]) }
      a
    end

    # Returns a copy of *a*, transformed.
    def self.ntt(a : Element) : Element
      ntt!(a.dup)
    end

    # Returns whether a coefficient is *bound* or more, or -*bound* or less.
    # All are looked at.
    def self.exceeds?(a : Element, bound : Int32) : Bool
      found = 0
      SIZE.times do |i|
        value = center(a.unsafe_fetch(i))
        sign = value >> 31
        magnitude = (value ^ sign) &- sign
        found |= (bound &- 1 &- magnitude) >> 31
      end
      found != 0
    end

    # Returns the upper bits of *x* and the lower D ones as a number between
    # -2^12 and 2^12 (algorithm 35).
    @[AlwaysInline]
    def self.power2round(x : UInt32) : {UInt32, Int32}
      upper = (x &+ (1_u32 << (D - 1)) &- 1) >> D
      {upper, x.to_i32! &- (upper << D).to_i32!}
    end

    # Returns the upper bits of *x* and the rest as a number between -*gamma2*
    # and *gamma2* (algorithm 36), without a division: as the reference
    # implementation of Dilithium does it.
    @[AlwaysInline]
    def self.decompose(x : UInt32, gamma2 : Int32) : {Int32, Int32}
      value = x.to_i32!
      upper = (value &+ 127) >> 7
      if gamma2 == (Q.to_i32! - 1) // 32
        upper = (upper &* 1025 &+ (1 << 21)) >> 22
        upper &= 15
      else
        upper = (upper &* 11275 &+ (1 << 23)) >> 24
        upper ^= ((43 &- upper) >> 31) & upper
      end
      lower = value &- upper &* 2 &* gamma2
      lower &-= ((HALF &- lower) >> 31) & Q.to_i32!
      {upper, lower}
    end

    # Returns the upper bits that a hint makes of *x* (algorithm 40). Public.
    def self.use_hint(hint : Bool, x : UInt32, gamma2 : Int32) : Int32
      upper, lower = decompose(x, gamma2)
      return upper unless hint
      count = (Q.to_i32! - 1) // (2 * gamma2)
      lower > 0 ? (upper + 1) % count : (upper - 1 + count) % count
    end

    # ----- Sampling

    # Returns a transform with uniformly random coefficients from the seed of
    # a public key (algorithm 30). Public.
    def self.sample_ntt(seed : Bytes, column : Int32, row : Int32) : Element
      sponge = Digest::KeccakSponge.new(168, 24)
      sponge.absorb(seed)
      sponge.absorb(Bytes[column, row])
      sponge.pad(0x1f_u8)

      result = Element.new(SIZE)
      block = uninitialized UInt8[168]
      count = 0
      while count < SIZE
        sponge.squeeze(block.to_slice)
        0.step(to: 165, by: 3) do |i|
          value = block[i].to_u32 | block[i + 1].to_u32 << 8 | (block[i + 2].to_u32 & 127) << 16
          if value < Q && count < SIZE
            result[count] = value
            count += 1
          end
        end
      end
      result
    end

    # Returns a polynomial with coefficients between -*eta* and *eta*, for a
    # private key (algorithm 31). What is not taken depends on the seed, as the
    # algorithm has it.
    def self.sample_bounded(seed : Bytes, index : Int32, eta : Int32) : Element
      sponge = Digest::KeccakSponge.new(136, 24)
      sponge.absorb(seed)
      sponge.absorb(Bytes[index & 0xff, index >> 8])
      sponge.pad(0x1f_u8)

      result = Element.new(SIZE)
      block = uninitialized UInt8[136]
      count = 0
      while count < SIZE
        sponge.squeeze(block.to_slice)
        block.each do |byte|
          {byte.to_u32 & 15, byte.to_u32 >> 4}.each do |half|
            next if count == SIZE
            if eta == 2
              next unless half < 15
              # half modulo 5
              half &-= ((205_u32 &* half) >> 10) &* 5
              result.to_unsafe[count] = subtract_once(Q &+ 2 &- half)
            else
              next unless half < 9
              result.to_unsafe[count] = subtract_once(Q &+ 4 &- half)
            end
            count += 1
          end
        end
      end
      result
    end

    # Returns a polynomial with coefficients above -2^*bits* and up to
    # 2^*bits*, which hides the private key in a signature (algorithm 34).
    def self.sample_mask(seed : Bytes, index : Int32, bits : Int32) : Element
      sponge = Digest::KeccakSponge.new(136, 24)
      sponge.absorb(seed)
      sponge.absorb(Bytes[index & 0xff, index >> 8])
      bytes = Bytes.new(32 * (bits + 1))
      sponge.finish(0x1f_u8, bytes)
      unpack(bytes, bits + 1) { |value| subtract_once(Q &+ (1_u32 << bits) &- value) }
    end

    # Returns a polynomial with *tau* coefficients that are 1 or -1, and 0 for
    # the rest, from a part of a signature (algorithm 29). Public.
    def self.sample_in_ball(seed : Bytes, tau : Int32) : Element
      sponge = Digest::KeccakSponge.new(136, 24)
      sponge.absorb(seed)
      sponge.pad(0x1f_u8)
      block = uninitialized UInt8[136]
      sponge.squeeze(block.to_slice)
      signs = IO::ByteFormat::LittleEndian.decode(UInt64, block.to_slice[0, 8])
      position = 8

      result = zero
      (SIZE - tau).upto(SIZE - 1) do |i|
        j = 0
        loop do
          if position == block.size
            sponge.squeeze(block.to_slice)
            position = 0
          end
          j = block[position].to_i
          position += 1
          break if j <= i
        end
        result[i] = result[j]
        result[j] = signs & 1 == 1 ? Q - 1 : 1_u32
        signs >>= 1
      end
      result
    end

    # ----- Encoding

    # Writes the values that the block makes of the coefficients, *bits* each,
    # to *target*, the first in the lowest bits (algorithms 16 and 17).
    def self.pack(a : Element, bits : Int32, target : Bytes, & : UInt32 -> UInt32) : Nil
      buffer = 0_u64
      filled = 0
      position = 0
      SIZE.times do |i|
        buffer |= (yield a.unsafe_fetch(i)).to_u64! << filled
        filled += bits
        while filled >= 8
          target.to_unsafe[position] = buffer.to_u8!
          position += 1
          buffer >>= 8
          filled -= 8
        end
      end
    end

    # Reads what `pack` has written from *source*, and returns the
    # coefficients that the block makes of the values (algorithms 18 and 19).
    def self.unpack(source : Bytes, bits : Int32, & : UInt32 -> UInt32) : Element
      result = Element.new(SIZE)
      mask = (1_u64 << bits) - 1
      buffer = 0_u64
      filled = 0
      position = 0
      SIZE.times do |i|
        while filled < bits
          buffer |= source.to_unsafe[position].to_u64! << filled
          position += 1
          filled += 8
        end
        result.to_unsafe[i] = yield (buffer & mask).to_u32!
        buffer >>= bits
        filled -= bits
      end
      result
    end

    # The bytes that `pack` writes.
    def self.packed_size(bits : Int32) : Int32
      SIZE * bits // 8
    end
  end
end
