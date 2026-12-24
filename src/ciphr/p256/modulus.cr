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

    # Encodes an integer as 32 bytes big-endian.
    def self.encode(a : Limbs) : Bytes
      bytes = Bytes.new(32)
      4.times { |i| IO::ByteFormat::BigEndian.encode(a[3 - i], bytes[i * 8, 8]) }
      bytes
    end

    # Returns *a* + *b* mod 2^256 and the carry out (0 or 1). Constant-time.
    def self.add(a : Limbs, b : Limbs) : {Limbs, UInt64}
      result = uninitialized Limbs
      carry = 0_u64
      4.times do |i|
        sum = a[i].to_u128! &+ b[i] &+ carry
        result[i] = sum.to_u64!
        carry = (sum >> 64).to_u64!
      end
      {result, carry}
    end

    # Returns *a* - *b* mod 2^256 and the borrow out (0 or 1). Constant-time.
    def self.sub(a : Limbs, b : Limbs) : {Limbs, UInt64}
      result = uninitialized Limbs
      borrow = 0_u64
      4.times do |i|
        difference = a[i].to_u128! &- b[i] &- borrow
        result[i] = difference.to_u64!
        borrow = (difference >> 64).to_u64! & 1
      end
      {result, borrow}
    end

    # Returns *a* if *condition* is 1, *b* if it is 0. Constant-time.
    def self.select(condition : UInt64, a : Limbs, b : Limbs) : Limbs
      mask = 0_u64 &- condition
      result = uninitialized Limbs
      4.times { |i| result[i] = b[i] ^ (mask & (a[i] ^ b[i])) }
      result
    end
  end

  # Arithmetic modulo an odd 256-bit modulus m with 2^255 < m.
  #
  # `#mul` is a Montgomery multiplication (R = 2^256), so operands of `#mul`,
  # `#pow` and `#inverse` are in Montgomery form; see `#to_montgomery`.
  # `#add` and `#sub` work in either form.
  #
  # The operations have no branches or memory accesses that depend on the
  # operands, except on the exponent of `#pow`. The compiler gives no guarantee
  # beyond that.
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
      difference, borrow = UInt256.sub(a, @value)
      UInt256.select(borrow, a, difference)
    end

    # Returns *a* + *b* mod m. Both operands must be less than m.
    def add(a : Limbs, b : Limbs) : Limbs
      Modulus.add(a, b, @value)
    end

    # Returns *a* - *b* mod m. Both operands must be less than m.
    def sub(a : Limbs, b : Limbs) : Limbs
      difference, borrow = UInt256.sub(a, b)
      corrected, _ = UInt256.add(difference, @value)
      UInt256.select(borrow, corrected, difference)
    end

    # Returns the Montgomery product *a* * *b* / R mod m.
    def mul(a : Limbs, b : Limbs) : Limbs
      m = @value
      t = StaticArray(UInt64, 6).new(0_u64)

      4.times do |i|
        # t += a * b[i]
        carry = 0_u64
        4.times do |j|
          sum = a[j].to_u128! &* b[i] &+ t[j] &+ carry
          t[j] = sum.to_u64!
          carry = (sum >> 64).to_u64!
        end
        sum = t[4].to_u128! &+ carry
        t[4] = sum.to_u64!
        t[5] = (sum >> 64).to_u64!

        # t = (t + q * m) / 2^64, where q makes the lowest limb zero
        q = t[0] &* @n0
        sum = q.to_u128! &* m[0] &+ t[0]
        carry = (sum >> 64).to_u64!
        1.upto(3) do |j|
          sum = q.to_u128! &* m[j] &+ t[j] &+ carry
          t[j - 1] = sum.to_u64!
          carry = (sum >> 64).to_u64!
        end
        sum = t[4].to_u128! &+ carry
        t[3] = sum.to_u64!
        t[4] = t[5] &+ (sum >> 64).to_u64!
      end

      Modulus.subtract_once(Limbs[t[0], t[1], t[2], t[3]], t[4], m)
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
    # form, *exponent* is a plain integer. The time depends on *exponent*.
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
      subtract_once(sum, carry, modulus)
    end

    # Returns *carry* * 2^256 + *a*, which must be less than twice the
    # *modulus*, reduced.
    protected def self.subtract_once(a : Limbs, carry : UInt64, modulus : Limbs) : Limbs
      difference, borrow = UInt256.sub(a, modulus)
      # Already reduced if the subtraction borrows more than the carry.
      UInt256.select(borrow & (carry ^ 1), a, difference)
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
