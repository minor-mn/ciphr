require "./point"

module Ciphr::Ed25519
  # Multiples of the base point B, to multiply it by secret scalars.
  #
  # Unlike `Point.multiply_add`, there are no branches or memory accesses that
  # depend on the scalar. The compiler gives no guarantee beyond that.
  #
  # :nodoc:
  class BaseTable
    # Computed on first use, which takes less than a millisecond.
    def self.instance : BaseTable
      @@instance ||= new
    end

    @@instance : BaseTable?

    # j * 16^i * B at index 16 * i + j, for the 64 digits i of a scalar.
    @entries : Array(Point::Prepared)

    def initialize
      @entries = Array(Point::Prepared).new(64 * 16)
      base = Point::BASE
      64.times do
        @entries.concat(base.table)
        4.times { base = base.double }
      end
    end

    # Returns *scalar* * B. The addition is correct for all points, including
    # equal ones and the identity, so there are no special cases.
    def multiply(scalar : Limbs) : Point
      point = Point::IDENTITY
      64.times do |i|
        digit = (scalar[i // 16] >> (4 * (i % 16))) & 15
        point = point.add(lookup(16 * i, digit))
      end
      point
    end

    # Reads all 16 entries from *offset* on and returns the one at *digit*.
    private def lookup(offset : Int32, digit : UInt64) : Point::Prepared
      a = b = c = d = Point::Field::ZERO
      16.times do |j|
        entry = @entries[offset + j]
        # All ones if j == digit, else zero
        mask = 0_u64 &- (((digit ^ j.to_u64!) &- 1) >> 63)
        5.times do |k|
          a[k] |= entry[0][k] & mask
          b[k] |= entry[1][k] & mask
          c[k] |= entry[2][k] & mask
          d[k] |= entry[3][k] & mask
        end
      end
      {a, b, c, d}
    end
  end
end
