require "./integer"

module Ciphr::Weierstrass
  # Arithmetic modulo an odd modulus m of N 64-bit limbs, with its highest bit
  # set.
  #
  # `#mul` is a Montgomery multiplication (R = 2^(64 * N)), so operands of `#mul`,
  # `#pow` and `#inverse` are in Montgomery form; see `#to_montgomery`.
  # `#add` and `#sub` work in either form.
  #
  # The operations have no branches or memory accesses that depend on the
  # operands, except on the exponent of `#pow`. The compiler gives no guarantee
  # beyond that.
  #
  # :nodoc:
  class Modulus(N)
    # The modulus m.
    getter value : StaticArray(UInt64, N)

    # 1 in Montgomery form (R mod m).
    getter one : StaticArray(UInt64, N)

    # R^2 mod m, used to convert into Montgomery form.
    @r2 : StaticArray(UInt64, N)

    # -m^-1 mod 2^64.
    @n0 : UInt64

    def initialize(@value : StaticArray(UInt64, N))
      # Newton iteration; m[0] is its own inverse mod 8 and each step doubles
      # the number of correct bits.
      inverse = @value[0]
      5.times { inverse = inverse &* (2_u64 &- @value[0] &* inverse) }
      @n0 = 0_u64 &- inverse

      power = integer(1_u64)
      (64 * N).times { power = add(power, power) }
      @one = power
      (64 * N).times { power = add(power, power) }
      @r2 = power
    end

    # Reduces any integer of N limbs. One subtraction is enough since m > R / 2.
    def reduce(a : StaticArray(UInt64, N)) : StaticArray(UInt64, N)
      difference, borrow = Integer.sub(a, @value)
      Integer.select(borrow, a, difference)
    end

    # Returns *a* + *b* mod m. Both operands must be less than m.
    def add(a : StaticArray(UInt64, N), b : StaticArray(UInt64, N)) : StaticArray(UInt64, N)
      sum, carry = Integer.add(a, b)
      subtract_once(sum, carry)
    end

    # Returns *a* - *b* mod m. Both operands must be less than m.
    def sub(a : StaticArray(UInt64, N), b : StaticArray(UInt64, N)) : StaticArray(UInt64, N)
      difference, borrow = Integer.sub(a, b)
      corrected, _ = Integer.add(difference, @value)
      Integer.select(borrow, corrected, difference)
    end

    # Returns the Montgomery product *a* * *b* / R mod m.
    def mul(a : StaticArray(UInt64, N), b : StaticArray(UInt64, N)) : StaticArray(UInt64, N)
      m = @value
      # t with its two highest limbs apart
      t = StaticArray(UInt64, N).new(0_u64)
      high = 0_u64

      N.times do |i|
        # t += a * b[i]
        carry = 0_u64
        N.times do |j|
          sum = a[j].to_u128! &* b[i] &+ t[j] &+ carry
          t[j] = sum.to_u64!
          carry = (sum >> 64).to_u64!
        end
        sum = high.to_u128! &+ carry
        high = sum.to_u64!
        highest = (sum >> 64).to_u64!

        # t = (t + q * m) / 2^64, where q makes the lowest limb zero
        q = t[0] &* @n0
        sum = q.to_u128! &* m[0] &+ t[0]
        carry = (sum >> 64).to_u64!
        1.upto(N - 1) do |j|
          sum = q.to_u128! &* m[j] &+ t[j] &+ carry
          t[j - 1] = sum.to_u64!
          carry = (sum >> 64).to_u64!
        end
        sum = high.to_u128! &+ carry
        t[N - 1] = sum.to_u64!
        high = highest &+ (sum >> 64).to_u64!
      end

      subtract_once(t, high)
    end

    # Converts an integer less than m into Montgomery form.
    def to_montgomery(a : StaticArray(UInt64, N)) : StaticArray(UInt64, N)
      mul(a, @r2)
    end

    # Converts out of Montgomery form.
    def from_montgomery(a : StaticArray(UInt64, N)) : StaticArray(UInt64, N)
      mul(a, integer(1_u64))
    end

    # Returns *a* ^ *exponent* mod m; *a* and the result are in Montgomery
    # form, *exponent* is a plain integer. The time depends on *exponent*.
    def pow(a : StaticArray(UInt64, N), exponent : StaticArray(UInt64, N)) : StaticArray(UInt64, N)
      result = @one
      (64 * N - 1).downto(0) do |index|
        result = mul(result, result)
        result = mul(result, a) if Integer.bit?(exponent, index)
      end
      result
    end

    # Returns *a* ^ -1 mod m for a prime m (Fermat); *a* and the result are in
    # Montgomery form.
    def inverse(a : StaticArray(UInt64, N)) : StaticArray(UInt64, N)
      exponent, _ = Integer.sub(@value, integer(2_u64))
      pow(a, exponent)
    end

    # Returns *carry* * R + *a*, which must be less than twice m, reduced.
    private def subtract_once(a : StaticArray(UInt64, N), carry : UInt64) : StaticArray(UInt64, N)
      difference, borrow = Integer.sub(a, @value)
      # Already reduced if the subtraction borrows more than the carry.
      Integer.select(borrow & (carry ^ 1), a, difference)
    end

    private def integer(value : UInt64) : StaticArray(UInt64, N)
      limbs = StaticArray(UInt64, N).new(0_u64)
      limbs[0] = value
      limbs
    end
  end
end
