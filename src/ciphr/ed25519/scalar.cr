require "./point"

module Ciphr::Ed25519
  # Integers modulo the order of the base point,
  # L = 2^252 + 27742317777372353535851937790883648493.
  #
  # There are no branches that depend on the values, except in `.canonical?`.
  #
  # :nodoc:
  module Scalar
    private ORDER = Limbs[
      0x5812631a5cf5d3ed_u64, 0x14def9dea2f79cd6_u64,
      0x0000000000000000_u64, 0x1000000000000000_u64,
    ]

    # Decodes 32 bytes, least significant first, without reducing them.
    def self.decode(bytes : Bytes) : Limbs
      Limbs.new { |i| IO::ByteFormat::LittleEndian.decode(UInt64, bytes[8 * i, 8]) }
    end

    def self.encode(value : Limbs) : Bytes
      bytes = Bytes.new(32)
      4.times { |i| IO::ByteFormat::LittleEndian.encode(value[i], bytes[8 * i, 8]) }
      bytes
    end

    # Returns whether *value* < L. Only for public values.
    def self.canonical?(value : Limbs) : Bool
      _, borrow = subtract_order(value)
      borrow == 1
    end

    # Reduces a 64-byte integer, least significant byte first.
    def self.reduce(bytes : Bytes) : Limbs
      reduce(StaticArray(UInt64, 8).new { |i| IO::ByteFormat::LittleEndian.decode(UInt64, bytes[8 * i, 8]) })
    end

    # Returns *a* * *b* + *c* mod L. The result must fit in 512 bits before the
    # reduction, which it does if one of the factors is reduced.
    def self.multiply_add(a : Limbs, b : Limbs, c : Limbs) : Limbs
      result = StaticArray(UInt64, 8).new { |i| i < 4 ? c[i] : 0_u64 }
      4.times do |i|
        carry = 0_u64
        4.times do |j|
          sum = a[i].to_u128! &* b[j] &+ result[i + j] &+ carry
          result[i + j] = sum.to_u64!
          carry = (sum >> 64).to_u64!
        end
        (i + 4).upto(7) do |j|
          sum = result[j].to_u128! &+ carry
          result[j] = sum.to_u64!
          carry = (sum >> 64).to_u64!
        end
      end
      reduce(result)
    end

    # Bit by bit, which is fast enough next to the operations on points.
    private def self.reduce(value : StaticArray(UInt64, 8)) : Limbs
      result = Limbs.new(0_u64)
      511.downto(0) do |index|
        carry = (value[index >> 6] >> (index & 63)) & 1
        4.times do |i|
          limb = result[i]
          result[i] = limb << 1 | carry
          carry = limb >> 63
        end

        difference, borrow = subtract_order(result)
        # All ones if the result was less than the order, else zero
        mask = 0_u64 &- borrow
        4.times { |i| result[i] = (result[i] & mask) | (difference[i] & ~mask) }
      end
      result
    end

    # Returns *value* - L and the borrow, 1 if *value* < L.
    private def self.subtract_order(value : Limbs) : {Limbs, UInt64}
      result = value
      borrow = 0_u64
      4.times do |i|
        difference = value[i].to_u128! &- ORDER[i] &- borrow
        result[i] = difference.to_u64!
        borrow = (difference >> 64).to_u64! & 1
      end
      {result, borrow}
    end
  end
end
