module Ciphr::RSA
  # Arithmetic modulo an odd integer n of any size, using Montgomery
  # multiplication. Integers are 64-bit limbs, least significant first.
  #
  # The running time depends on the values: only for public data.
  #
  # :nodoc:
  struct Modulus
    @n : Slice(UInt64)

    # -n^-1 mod 2^64
    @n0 : UInt64

    # R^2 mod n, with R = 2^(64 * limbs)
    @r2 : Slice(UInt64)

    # *n* is big-endian, odd, greater than 1 and has no leading zero byte.
    def initialize(n : Bytes)
      @n = Modulus.decode(n, (n.size + 7) // 8)

      # Each step doubles the number of correct bits.
      inverse = @n[0]
      5.times { inverse &*= 2_u64 &- @n[0] &* inverse }
      @n0 = 0_u64 &- inverse

      @r2 = Slice(UInt64).new(@n.size)
      compute_r2
    end

    # Returns *base*^*exponent* mod n, or `nil` unless *base* < n. The integers
    # are big-endian and as long as n; *exponent* must not be 0.
    def pow?(base : Bytes, exponent : UInt64) : Bytes?
      a = Modulus.decode(base, @n.size)
      return unless less_than_n?(a)

      scratch = Slice(UInt64).new(@n.size + 2)
      mul(a, a, @r2, scratch)
      result = a.dup
      (62 - exponent.leading_zeros_count).downto(0) do |i|
        mul(result, result, result, scratch)
        mul(result, result, a, scratch) if exponent.bit(i) == 1
      end

      # Leave the Montgomery form.
      one = Slice(UInt64).new(@n.size)
      one[0] = 1_u64
      mul(result, result, one, scratch)
      Modulus.encode(result, base.size)
    end

    # Decodes a big-endian integer into *size* limbs.
    protected def self.decode(bytes : Bytes, size : Int32) : Slice(UInt64)
      limbs = Slice(UInt64).new(size)
      bytes.size.times do |i|
        limbs[i // 8] |= bytes[bytes.size - 1 - i].to_u64 << (8 * (i % 8))
      end
      limbs
    end

    # Encodes the low *size* bytes of an integer as big-endian.
    protected def self.encode(limbs : Slice(UInt64), size : Int32) : Bytes
      Bytes.new(size) do |i|
        index = size - 1 - i
        (limbs[index // 8] >> (8 * (index % 8))).to_u8!
      end
    end

    private def compute_r2 : Nil
      # Start from the highest power of two below n and double it up to R.
      bits = 64 * @n.size - @n[-1].leading_zeros_count
      @r2[(bits - 1) // 64] = 1_u64 << ((bits - 1) % 64)
      (64 * @n.size - bits + 1).times { double(@r2) }

      # 2^k * R for the bits of k = 64 * limbs, from the top: a Montgomery
      # squaring doubles k and a doubling adds one.
      scratch = Slice(UInt64).new(@n.size + 2)
      power = 64 * @n.size
      (31 - power.leading_zeros_count).downto(0) do |i|
        mul(@r2, @r2, @r2, scratch)
        double(@r2) if power.bit(i) == 1
      end
    end

    private def less_than_n?(a : Slice(UInt64)) : Bool
      (@n.size - 1).downto(0) do |i|
        return a[i] < @n[i] unless a[i] == @n[i]
      end
      false
    end

    # Subtracts n in place, modulo R.
    private def subtract_n(a : Slice(UInt64)) : Nil
      borrow = 0_u64
      @n.size.times do |i|
        difference = a[i].to_u128! &- @n[i] &- borrow
        a[i] = difference.to_u64!
        borrow = (difference >> 64).to_u64! & 1
      end
    end

    # Sets *a* to 2 * *a* mod n.
    private def double(a : Slice(UInt64)) : Nil
      carry = 0_u64
      @n.size.times do |i|
        limb = a[i]
        a[i] = limb << 1 | carry
        carry = limb >> 63
      end
      subtract_n(a) if carry == 1 || !less_than_n?(a)
    end

    # Sets *result* to *a* * *b* / R mod n. All may be the same memory.
    private def mul(result : Slice(UInt64), a : Slice(UInt64), b : Slice(UInt64), scratch : Slice(UInt64)) : Nil
      size = @n.size
      unless result.size == size && a.size == size && b.size == size && scratch.size == size + 2
        raise IndexError.new
      end

      # The sizes are checked: skip the bounds checks in the loops.
      n, x, y, t = @n.to_unsafe, a.to_unsafe, b.to_unsafe, scratch.to_unsafe
      scratch.fill(0_u64)

      size.times do |i|
        # t += x * y[i]
        carry = 0_u64
        size.times do |j|
          sum = x[j].to_u128! &* y[i] &+ t[j] &+ carry
          t[j] = sum.to_u64!
          carry = (sum >> 64).to_u64!
        end
        sum = t[size].to_u128! &+ carry
        t[size] = sum.to_u64!
        t[size + 1] = (sum >> 64).to_u64!

        # t = (t + m * n) / 2^64, where m makes the lowest limb zero
        m = t[0] &* @n0
        sum = m.to_u128! &* n[0] &+ t[0]
        carry = (sum >> 64).to_u64!
        1.upto(size - 1) do |j|
          sum = m.to_u128! &* n[j] &+ t[j] &+ carry
          t[j - 1] = sum.to_u64!
          carry = (sum >> 64).to_u64!
        end
        sum = t[size].to_u128! &+ carry
        t[size - 1] = sum.to_u64!
        t[size] = t[size + 1] &+ (sum >> 64).to_u64!
      end

      scratch[0, size].copy_to(result)
      subtract_n(result) if scratch[size] != 0 || !less_than_n?(result)
    end
  end
end
