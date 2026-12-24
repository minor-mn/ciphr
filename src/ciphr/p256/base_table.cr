require "./point"

module Ciphr::P256
  # Multiples of the base point G, to multiply it by secret scalars.
  #
  # Unlike `Point`, there are no branches or memory accesses that depend on the
  # scalar. The compiler gives no guarantee beyond that.
  #
  # :nodoc:
  class BaseTable
    # A point in homogeneous coordinates (x = X / Z, y = Y / Z), in Montgomery
    # form. Z = 0 is the point at infinity.
    private record Entry, x : Limbs, y : Limbs, z : Limbs do
      # Renes, Costello and Batina, "Complete addition formulas for prime order
      # elliptic curves", algorithm 4 (a = -3). Correct for all points, including
      # equal ones and the point at infinity, so there are no special cases.
      def +(other : Entry) : Entry
        f = FIELD
        xx = f.mul(@x, other.x)
        yy = f.mul(@y, other.y)
        zz = f.mul(@z, other.z)
        xy = f.sub(f.mul(f.add(@x, @y), f.add(other.x, other.y)), f.add(xx, yy))
        yz = f.sub(f.mul(f.add(@y, @z), f.add(other.y, other.z)), f.add(yy, zz))
        xz = f.sub(f.mul(f.add(@x, @z), f.add(other.x, other.z)), f.add(xx, zz))

        zz3 = f.add(f.add(zz, zz), zz)
        t = f.sub(xz, f.mul(Point::B, zz))
        t = f.add(f.add(t, t), t)
        u = f.sub(yy, t)
        v = f.add(yy, t)
        w = f.sub(f.sub(f.mul(Point::B, xz), zz3), xx)
        w = f.add(f.add(w, w), w)
        s = f.sub(f.add(f.add(xx, xx), xx), zz3)

        Entry.new(
          f.sub(f.mul(xy, v), f.mul(yz, w)),
          f.add(f.mul(v, u), f.mul(s, w)),
          f.add(f.mul(yz, u), f.mul(xy, s)))
      end
    end

    # Computed on first use, which takes less than a millisecond.
    def self.instance : BaseTable
      @@instance ||= new
    end

    @@instance : BaseTable?

    # j * 16^i * G at index 16 * i + j, for the 64 digits i of a scalar.
    @entries : Array(Entry)

    def initialize
      infinity = Entry.new(UInt256::ZERO, FIELD.one, UInt256::ZERO)
      base = Entry.new(G.x, G.y, G.z)

      @entries = Array(Entry).new(64 * 16)
      64.times do
        entry = infinity
        16.times do
          @entries << entry
          entry += base
        end
        base = entry
      end
    end

    # Returns the affine coordinates of *scalar* * G as plain integers. The
    # *scalar* must not be a multiple of the order of G.
    def multiply(scalar : Limbs) : {Limbs, Limbs}
      point = @entries[0]
      64.times do |i|
        digit = (scalar[i // 16] >> (4 * (i % 16))) & 15
        point += lookup(16 * i, digit)
      end

      f = FIELD
      z_inverse = f.inverse(point.z)
      {f.from_montgomery(f.mul(point.x, z_inverse)), f.from_montgomery(f.mul(point.y, z_inverse))}
    end

    # Reads all 16 entries from *offset* on and returns the one at *digit*.
    private def lookup(offset : Int32, digit : UInt64) : Entry
      x = y = z = UInt256::ZERO
      16.times do |j|
        entry = @entries[offset + j]
        # All ones if j == digit, else zero
        mask = 0_u64 &- (((digit ^ j.to_u64!) &- 1) >> 63)
        4.times do |k|
          x[k] |= entry.x[k] & mask
          y[k] |= entry.y[k] & mask
          z[k] |= entry.z[k] & mask
        end
      end
      Entry.new(x, y, z)
    end
  end
end
