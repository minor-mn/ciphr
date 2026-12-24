require "./modulus"

module Ciphr::P256
  # A point on the curve y^2 = x^3 - 3x + b in Jacobian coordinates
  # (x = X / Z^2, y = Y / Z^3), with the coordinates in Montgomery form
  # mod p. Z = 0 is the point at infinity.
  #
  # Operations are not constant-time: use them on public data only.
  #
  # :nodoc:
  struct Point
    # The curve coefficient b, in Montgomery form.
    B = FIELD.to_montgomery(Limbs[
      0x3bce3c3e27d2604b_u64, 0x651d06b0cc53b0f6_u64,
      0xb3ebbd55769886bc_u64, 0x5ac635d8aa3a93e7_u64,
    ])

    getter x : Limbs
    getter y : Limbs
    getter z : Limbs

    def initialize(@x : Limbs, @y : Limbs, @z : Limbs)
    end

    # The point at infinity.
    def self.infinity : Point
      new(FIELD.one, FIELD.one, UInt256::ZERO)
    end

    # Builds a point from affine coordinates given as plain integers less
    # than p. Does not check that the point is on the curve.
    def self.from_affine(x : Limbs, y : Limbs) : Point
      new(FIELD.to_montgomery(x), FIELD.to_montgomery(y), FIELD.one)
    end

    # Returns whether plain affine coordinates less than p satisfy the curve
    # equation.
    def self.on_curve?(x : Limbs, y : Limbs) : Bool
      f = FIELD
      x = f.to_montgomery(x)
      y = f.to_montgomery(y)

      right = f.mul(f.mul(x, x), x)
      3.times { right = f.sub(right, x) }
      right = f.add(right, B)

      f.mul(y, y) == right
    end

    def infinity? : Bool
      @z == UInt256::ZERO
    end

    # Returns the affine x coordinate as a plain integer. The point must not
    # be the point at infinity.
    def affine_x : Limbs
      f = FIELD
      z_inverse = f.inverse(@z)
      f.from_montgomery(f.mul(@x, f.mul(z_inverse, z_inverse)))
    end

    # Returns 2 * self (dbl-2001-b, for a = -3).
    def double : Point
      f = FIELD
      delta = f.mul(@z, @z)
      gamma = f.mul(@y, @y)
      beta = f.mul(@x, gamma)

      t = f.mul(f.sub(@x, delta), f.add(@x, delta))
      alpha = f.add(f.add(t, t), t)

      beta2 = f.add(beta, beta)
      beta4 = f.add(beta2, beta2)
      beta8 = f.add(beta4, beta4)
      x3 = f.sub(f.mul(alpha, alpha), beta8)

      y_plus_z = f.add(@y, @z)
      z3 = f.sub(f.sub(f.mul(y_plus_z, y_plus_z), gamma), delta)

      gamma_squared = f.mul(gamma, gamma)
      gamma2 = f.add(gamma_squared, gamma_squared)
      gamma4 = f.add(gamma2, gamma2)
      gamma8 = f.add(gamma4, gamma4)
      y3 = f.sub(f.mul(alpha, f.sub(beta4, x3)), gamma8)

      Point.new(x3, y3, z3)
    end

    # Returns self + *other* (add-2007-bl).
    def +(other : Point) : Point
      return other if infinity?
      return self if other.infinity?

      f = FIELD
      z1z1 = f.mul(@z, @z)
      z2z2 = f.mul(other.z, other.z)
      u1 = f.mul(@x, z2z2)
      u2 = f.mul(other.x, z1z1)
      s1 = f.mul(f.mul(@y, other.z), z2z2)
      s2 = f.mul(f.mul(other.y, @z), z1z1)

      if u1 == u2
        # Same x: either the same point or its negation.
        return s1 == s2 ? double : Point.infinity
      end

      h = f.sub(u2, u1)
      h2 = f.add(h, h)
      i = f.mul(h2, h2)
      j = f.mul(h, i)
      r = f.sub(s2, s1)
      r = f.add(r, r)
      v = f.mul(u1, i)

      x3 = f.sub(f.sub(f.mul(r, r), j), f.add(v, v))

      s1j = f.mul(s1, j)
      y3 = f.sub(f.mul(r, f.sub(v, x3)), f.add(s1j, s1j))

      z_sum = f.add(@z, other.z)
      z3 = f.mul(f.sub(f.sub(f.mul(z_sum, z_sum), z1z1), z2z2), h)

      Point.new(x3, y3, z3)
    end

    # Returns *scalar* * self for a plain integer *scalar*.
    def *(scalar : Limbs) : Point
      result = Point.infinity
      255.downto(0) do |index|
        result = result.double
        result += self if UInt256.bit?(scalar, index)
      end
      result
    end

    # Returns *a* * *p* + *b* * *q* (Shamir's trick) for plain integers *a*
    # and *b*.
    def self.multiply_add(a : Limbs, p : Point, b : Limbs, q : Point) : Point
      sum = p + q
      result = infinity
      255.downto(0) do |index|
        result = result.double
        case {UInt256.bit?(a, index), UInt256.bit?(b, index)}
        when {true, true}  then result += sum
        when {true, false} then result += p
        when {false, true} then result += q
        end
      end
      result
    end
  end

  # The base point G.
  #
  # :nodoc:
  G = Point.from_affine(
    Limbs[
      0xf4a13945d898c296_u64, 0x77037d812deb33a0_u64,
      0xf8bce6e563a440f2_u64, 0x6b17d1f2e12c4247_u64,
    ],
    Limbs[
      0xcbb6406837bf51f5_u64, 0x2bce33576b315ece_u64,
      0x8ee7eb4a7c0f9e16_u64, 0x4fe342e2fe1a7f9b_u64,
    ])
end
