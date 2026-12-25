require "./point"

module Ciphr::P256
  # A point in homogeneous coordinates (x = X / Z, y = Y / Z), in Montgomery
  # form, to multiply by secret scalars. Z = 0 is the point at infinity.
  #
  # Unlike `Point`, there are no branches or memory accesses that depend on the
  # scalar. The compiler gives no guarantee beyond that.
  #
  # :nodoc:
  record CompletePoint, x : Limbs, y : Limbs, z : Limbs do
    # The point at infinity.
    def self.infinity : CompletePoint
      new(UInt256::ZERO, FIELD.one, UInt256::ZERO)
    end

    # Builds a point from affine coordinates given as plain integers less
    # than p. Does not check that the point is on the curve.
    def self.from_affine(x : Limbs, y : Limbs) : CompletePoint
      new(FIELD.to_montgomery(x), FIELD.to_montgomery(y), FIELD.one)
    end

    # Renes, Costello and Batina, "Complete addition formulas for prime order
    # elliptic curves", algorithm 4 (a = -3). Correct for all points, including
    # equal ones and the point at infinity, so there are no special cases.
    def +(other : CompletePoint) : CompletePoint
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

      CompletePoint.new(
        f.sub(f.mul(xy, v), f.mul(yz, w)),
        f.add(f.mul(v, u), f.mul(s, w)),
        f.add(f.mul(yz, u), f.mul(xy, s)))
    end

    # Returns *scalar* * self.
    def *(scalar : Limbs) : CompletePoint
      # 0 to 15 times self
      multiples = StaticArray(CompletePoint, 16).new(CompletePoint.infinity)
      1.upto(15) { |i| multiples[i] = multiples[i - 1] + self }

      result = CompletePoint.infinity
      63.downto(0) do |i|
        4.times { result += result }
        result += CompletePoint.lookup(multiples.to_slice, CompletePoint.digit(scalar, i))
      end
      result
    end

    # Returns the affine coordinates as plain integers. The point must not be
    # the point at infinity.
    def affine : {Limbs, Limbs}
      f = FIELD
      z_inverse = f.inverse(@z)
      {f.from_montgomery(f.mul(@x, z_inverse)), f.from_montgomery(f.mul(@y, z_inverse))}
    end

    # Returns hexadecimal digit *index* (0 is the least significant) of *scalar*.
    def self.digit(scalar : Limbs, index : Int32) : UInt64
      (scalar[index // 16] >> (4 * (index % 16))) & 15
    end

    # Reads all 16 *points* and returns the one at *digit*.
    def self.lookup(points : Slice(CompletePoint), digit : UInt64) : CompletePoint
      x = y = z = UInt256::ZERO
      16.times do |j|
        point = points[j]
        # All ones if j == digit, else zero
        mask = 0_u64 &- (((digit ^ j.to_u64!) &- 1) >> 63)
        4.times do |k|
          x[k] |= point.x[k] & mask
          y[k] |= point.y[k] & mask
          z[k] |= point.z[k] & mask
        end
      end
      CompletePoint.new(x, y, z)
    end
  end
end
