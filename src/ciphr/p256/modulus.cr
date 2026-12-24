module Ciphr::P256
  # A 256-bit unsigned integer as four 64-bit limbs, least significant first.
  #
  # :nodoc:
  alias Limbs = StaticArray(UInt64, 4)

  # Plain 256-bit integer helpers.
  #
  # :nodoc:
  module UInt256
    ZERO = Limbs[0_u64, 0_u64, 0_u64, 0_u64]
    ONE  = Limbs[1_u64, 0_u64, 0_u64, 0_u64]

    # Decodes a 32-byte big-endian integer.
    def self.decode(bytes : Bytes) : Limbs
      limbs = uninitialized Limbs
      4.times do |i|
        limbs[3 - i] = IO::ByteFormat::BigEndian.decode(UInt64, bytes[i * 8, 8])
      end
      limbs
    end

    # Compares two integers, returning -1, 0 or 1.
    def self.compare(a : Limbs, b : Limbs) : Int32
      3.downto(0) do |i|
        return a[i] < b[i] ? -1 : 1 unless a[i] == b[i]
      end
      0
    end

    # Returns bit *index* (0 is the least significant) of *a*.
    def self.bit?(a : Limbs, index : Int32) : Bool
      a[index >> 6].bit(index & 63) == 1
    end

    # Returns *a* + *b* mod 2^256 and the carry out.
    def self.add(a : Limbs, b : Limbs) : {Limbs, Bool}
      result = uninitialized Limbs
      carry = false
      4.times do |i|
        sum = a[i] &+ b[i]
        overflow = sum < a[i]
        if carry
          sum &+= 1
          overflow ||= sum == 0
        end
        result[i] = sum
        carry = overflow
      end
      {result, carry}
    end

    # Returns *a* - *b* mod 2^256 and the borrow out.
    def self.sub(a : Limbs, b : Limbs) : {Limbs, Bool}
      result = uninitialized Limbs
      borrow = false
      4.times do |i|
        diff = a[i] &- b[i]
        underflow = a[i] < b[i]
        if borrow
          underflow ||= diff == 0
          diff &-= 1
        end
        result[i] = diff
        borrow = underflow
      end
      {result, borrow}
    end
  end

  # Arithmetic modulo an odd 256-bit modulus m with 2^255 < m.
  #
  # `#mul` is a Montgomery multiplication (R = 2^256), so operands of `#mul`,
  # `#pow` and `#inverse` are in Montgomery form; see `#to_montgomery`.
  # `#add` and `#sub` work in either form.
  #
  # Operations are not constant-time: use them on public data only.
  #
  # :nodoc:
  class Modulus
    # The modulus m.
    getter value : Limbs

    # 1 in Montgomery form (R mod m).
    getter one : Limbs

    # R^2 mod m, used to convert into Montgomery form.
    @r2 : Limbs

    # -m^-1 mod 2^64.
    @n0 : UInt64

    def initialize(@value : Limbs)
      # Newton iteration; m[0] is its own inverse mod 8 and each step doubles
      # the number of correct bits.
      inverse = @value[0]
      5.times { inverse = inverse &* (2_u64 &- @value[0] &* inverse) }
      @n0 = 0_u64 &- inverse

      power = UInt256::ONE
      256.times { power = Modulus.add(power, power, @value) }
      @one = power
      256.times { power = Modulus.add(power, power, @value) }
      @r2 = power
    end

    # Reduces any 256-bit integer. One subtraction is enough since m > 2^255.
    def reduce(a : Limbs) : Limbs
      a, _ = UInt256.sub(a, @value) if UInt256.compare(a, @value) >= 0
      a
    end

    # Returns *a* + *b* mod m. Both operands must be less than m.
    def add(a : Limbs, b : Limbs) : Limbs
      Modulus.add(a, b, @value)
    end

    # Returns *a* - *b* mod m. Both operands must be less than m.
    def sub(a : Limbs, b : Limbs) : Limbs
      diff, borrow = UInt256.sub(a, b)
      diff, _ = UInt256.add(diff, @value) if borrow
      diff
    end

    # Returns the Montgomery product *a* * *b* / R mod m.
    def mul(a : Limbs, b : Limbs) : Limbs
      m = @value
      t = StaticArray(UInt64, 6).new(0_u64)

      4.times do |i|
        carry = 0_u64
        4.times do |j|
          t[j], carry = Modulus.multiply_add(t[j], a[j], b[i], carry)
        end
        sum = t[4] &+ carry
        t[5] = sum < carry ? 1_u64 : 0_u64
        t[4] = sum

        q = t[0] &* @n0
        _, carry = Modulus.multiply_add(t[0], q, m[0], 0_u64)
        1.upto(3) do |j|
          t[j - 1], carry = Modulus.multiply_add(t[j], q, m[j], carry)
        end
        sum = t[4] &+ carry
        t[3] = sum
        t[4] = t[5] &+ (sum < carry ? 1_u64 : 0_u64)
      end

      result = Limbs[t[0], t[1], t[2], t[3]]
      if t[4] != 0 || UInt256.compare(result, m) >= 0
        result, _ = UInt256.sub(result, m)
      end
      result
    end

    # Converts an integer less than m into Montgomery form.
    def to_montgomery(a : Limbs) : Limbs
      mul(a, @r2)
    end

    # Converts out of Montgomery form.
    def from_montgomery(a : Limbs) : Limbs
      mul(a, UInt256::ONE)
    end

    # Returns *a* ^ *exponent* mod m; *a* and the result are in Montgomery
    # form, *exponent* is a plain integer.
    def pow(a : Limbs, exponent : Limbs) : Limbs
      result = @one
      255.downto(0) do |index|
        result = mul(result, result)
        result = mul(result, a) if UInt256.bit?(exponent, index)
      end
      result
    end

    # Returns *a* ^ -1 mod m for a prime m (Fermat); *a* and the result are in
    # Montgomery form.
    def inverse(a : Limbs) : Limbs
      exponent, _ = UInt256.sub(@value, Limbs[2_u64, 0_u64, 0_u64, 0_u64])
      pow(a, exponent)
    end

    protected def self.add(a : Limbs, b : Limbs, modulus : Limbs) : Limbs
      sum, carry = UInt256.add(a, b)
      sum, _ = UInt256.sub(sum, modulus) if carry || UInt256.compare(sum, modulus) >= 0
      sum
    end

    # Returns *t* + *a* * *b* + *carry* as {low, high} 64-bit halves.
    protected def self.multiply_add(t : UInt64, a : UInt64, b : UInt64, carry : UInt64) : {UInt64, UInt64}
      mask = 0xffffffff_u64
      a_low, a_high = a & mask, a >> 32
      b_low, b_high = b & mask, b >> 32

      low_low = a_low &* b_low
      low_high = a_low &* b_high
      high_low = a_high &* b_low
      high_high = a_high &* b_high

      middle = (low_low >> 32) &+ (low_high & mask) &+ (high_low & mask)
      low = (low_low & mask) | (middle << 32)
      high = high_high &+ (low_high >> 32) &+ (high_low >> 32) &+ (middle >> 32)

      low &+= t
      high &+= 1 if low < t
      low &+= carry
      high &+= 1 if low < carry
      {low, high}
    end
  end

  # The field prime p = 2^256 - 2^224 + 2^192 + 2^96 - 1.
  #
  # :nodoc:
  FIELD = Modulus.new(Limbs[
    0xffffffffffffffff_u64, 0x00000000ffffffff_u64,
    0x0000000000000000_u64, 0xffffffff00000001_u64,
  ])

  # The order n of the base point.
  #
  # :nodoc:
  ORDER = Modulus.new(Limbs[
    0xf3b9cac2fc632551_u64, 0xbce6faada7179e84_u64,
    0xffffffffffffffff_u64, 0xffffffff00000000_u64,
  ])
end
