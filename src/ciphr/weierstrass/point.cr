require "./modulus"

module Ciphr::Weierstrass
  # A point on a curve y^2 = x^3 - 3x + b in Jacobian coordinates
  # (x = X / Z^2, y = Y / Z^3), with the coordinates in Montgomery form
  # mod p. Z = 0 is the point at infinity.
  #
  # The including struct has the coordinates `x`, `y` and `z`, and the class
  # methods `field` (the `Modulus` p) and `b` (in Montgomery form).
  #
  # Operations are not constant-time: use them on public data only.
  #
  # :nodoc:
  module Point
    macro included
      extend ClassMethods
    end

    def infinity? : Bool
      @z.all?(&.zero?)
    end

    # Returns the affine x coordinate as a plain integer. The point must not
    # be the point at infinity.
    def affine_x
      f = self.class.field
      z_inverse = f.inverse(@z)
      f.from_montgomery(f.mul(@x, f.mul(z_inverse, z_inverse)))
    end

    # Returns 2 * self (dbl-2001-b, for a = -3).
    def double : self
      f = self.class.field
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

      self.class.new(x3, y3, z3)
    end

    # Returns self + *other* (add-2007-bl).
    def +(other : self) : self
      return other if infinity?
      return self if other.infinity?

      f = self.class.field
      z1z1 = f.mul(@z, @z)
      z2z2 = f.mul(other.z, other.z)
      u1 = f.mul(@x, z2z2)
      u2 = f.mul(other.x, z1z1)
      s1 = f.mul(f.mul(@y, other.z), z2z2)
      s2 = f.mul(f.mul(other.y, @z), z1z1)

      if u1 == u2
        # Same x: either the same point or its negation.
        return s1 == s2 ? double : self.class.infinity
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

      self.class.new(x3, y3, z3)
    end

    # Returns *scalar* * self for a plain integer *scalar*.
    def *(scalar) : self
      result = self.class.infinity
      (64 * scalar.size - 1).downto(0) do |index|
        result = result.double
        result += self if Integer.bit?(scalar, index)
      end
      result
    end

    # :nodoc:
    module ClassMethods
      # The point at infinity.
      def infinity
        new(field.one, field.one, field.sub(field.one, field.one))
      end

      # Builds a point from affine coordinates given as plain integers less
      # than p. Does not check that the point is on the curve.
      def from_affine(x, y)
        new(field.to_montgomery(x), field.to_montgomery(y), field.one)
      end

      # Returns whether plain affine coordinates less than p satisfy the curve
      # equation.
      def on_curve?(x, y) : Bool
        f = field
        x = f.to_montgomery(x)
        y = f.to_montgomery(y)

        right = f.mul(f.mul(x, x), x)
        3.times { right = f.sub(right, x) }
        right = f.add(right, b)

        f.mul(y, y) == right
      end

      # Returns *a* * *p* + *b* * *q* (Shamir's trick) for plain integers *a*
      # and *b*.
      def multiply_add(a, p, b, q)
        sum = p + q
        result = infinity
        (64 * a.size - 1).downto(0) do |index|
          result = result.double
          case {Integer.bit?(a, index), Integer.bit?(b, index)}
          when {true, true}  then result += sum
          when {true, false} then result += p
          when {false, true} then result += q
          end
        end
        result
      end
    end
  end
end
