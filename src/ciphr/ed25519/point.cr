require "../x25519/field"

module Ciphr::Ed25519
  # A 256-bit unsigned integer as four 64-bit limbs, least significant first.
  #
  # :nodoc:
  alias Limbs = StaticArray(UInt64, 4)

  # A point on edwards25519, -x^2 + y^2 = 1 + d x^2 y^2, in extended
  # coordinates: x = X / Z, y = Y / Z, x y = T / Z.
  #
  # `.decode?` and `.multiply_add` take a time that depends on the values: only
  # for public data.
  #
  # :nodoc:
  struct Point
    alias Field = X25519::Field

    # A point prepared for `Point#add`: {Y + X, Y - X, 2 Z, 2 d T}.
    alias Prepared = {Field::Element, Field::Element, Field::Element, Field::Element}

    private D = Field::Element[
      0x34dca135978a3_u64, 0x1a8283b156ebd_u64, 0x5e7a26001c029_u64,
      0x739c663a03cbb_u64, 0x52036cee2b6ff_u64,
    ]

    private D2 = Field::Element[
      0x69b9426b2f159_u64, 0x35050762add7a_u64, 0x3cf44c0038052_u64,
      0x6738cc7407977_u64, 0x2406d9dc56dff_u64,
    ]

    # A square root of -1.
    private ROOT = Field::Element[
      0x61b274a0ea0b0_u64, 0x0d5a5fc8f189d_u64, 0x7ef5e9cbd0c60_u64,
      0x78595a6804c9e_u64, 0x2b8324804fc1d_u64,
    ]

    IDENTITY = new(Field::ZERO, Field::ONE, Field::ONE, Field::ZERO)

    # The base point, the one with y = 4/5.
    BASE = decode?(Bytes.new(32, 0x66_u8).tap { |bytes| bytes[0] = 0x58 }).not_nil!

    # The multiples 0 to 15 of the base point.
    private BASE_TABLE = BASE.table

    # Limbs are at most those of a product, see `X25519::Field`.
    protected getter x : Field::Element
    protected getter y : Field::Element
    protected getter z : Field::Element
    protected getter t : Field::Element

    protected def initialize(@x, @y, @z, @t)
    end

    # Decodes a point (RFC 8032, section 5.1.3), or returns `nil` if *bytes*
    # is not the encoding of one.
    def self.decode?(bytes : Bytes) : Point?
      y = Field.decode(bytes)
      sign = bytes[31] >> 7

      # Only y < p is valid.
      canonical = Field.encode(y)
      canonical[31] |= sign << 7
      return unless canonical == bytes

      # x^2 = u / v
      y2 = Field.square(y)
      u = Field.mul(Field.sub(y2, Field::ONE), Field::ONE)
      v = Field.add(Field.mul(D, y2), Field::ONE)

      # x = u v^3 (u v^7)^((p - 5) / 8) is a root of u / v or of -u / v.
      v3 = Field.mul(Field.square(v), v)
      v7 = Field.mul(Field.square(v3), v)
      x = Field.mul(Field.mul(u, v3), Field.root_power(Field.mul(u, v7)))

      vx2 = Field.encode(Field.mul(v, Field.square(x)))
      unless vx2 == Field.encode(u)
        return unless vx2 == Field.encode(negate(u))
        x = Field.mul(x, ROOT)
      end

      encoded = Field.encode(x)
      if (encoded[0] & 1) != sign
        return if encoded.all?(&.zero?)
        x = negate(x)
      end

      new(x, y, Field::ONE, Field.mul(x, y))
    end

    # Returns *a* times the base point plus *b* times *point*.
    def self.multiply_add(a : Limbs, b : Limbs, point : Point) : Point
      table = point.table
      result = IDENTITY
      63.downto(0) do |i|
        4.times { result = result.double } unless i == 63
        shift = 4 * (i & 15)
        digit_a = (a[i >> 4] >> shift) & 15
        digit_b = (b[i >> 4] >> shift) & 15
        result = result.add(BASE_TABLE[digit_a]) unless digit_a == 0
        result = result.add(table[digit_b]) unless digit_b == 0
      end
      result
    end

    # Returns -*a*, reduced like a product.
    protected def self.negate(a : Field::Element) : Field::Element
      Field.mul(Field.sub(Field::ZERO, a), Field::ONE)
    end

    # Encodes the point as 32 bytes (RFC 8032, section 5.1.2).
    def encode : Bytes
      inverse = Field.invert(@z)
      bytes = Field.encode(Field.mul(@y, inverse))
      bytes[31] |= (Field.encode(Field.mul(@x, inverse))[0] & 1) << 7
      bytes
    end

    def negate : Point
      Point.new(Point.negate(@x), @y, @z, Point.negate(@t))
    end

    def add(other : Prepared) : Point
      sum, difference, z2, t2 = other
      a = Field.mul(Field.sub(@y, @x), difference)
      b = Field.mul(Field.add(@y, @x), sum)
      c = Field.mul(@t, t2)
      d = Field.mul(@z, z2)
      combine(Field.sub(b, a), Field.sub(d, c), Field.add(d, c), Field.add(b, a))
    end

    def double : Point
      a = Field.square(@x)
      b = Field.square(@y)
      z2 = Field.square(@z)
      xy = Field.mul(@x, @y)

      # RFC 8032, section 5.1.4, with E = -2 X Y
      g = Field.sub(a, b)
      combine(
        Field.sub(Field.sub(Field::ZERO, xy), xy),
        Field.add(Field.add(z2, z2), g),
        g,
        Field.add(a, b),
      )
    end

    # Returns the multiples 0 to 15 of the point.
    def table : StaticArray(Prepared, 16)
      prepared = prepare
      multiple = IDENTITY
      StaticArray(Prepared, 16).new do |i|
        multiple = multiple.add(prepared) unless i == 0
        multiple.prepare
      end
    end

    protected def prepare : Prepared
      {Field.add(@y, @x), Field.sub(@y, @x), Field.add(@z, @z), Field.mul(@t, D2)}
    end

    private def combine(e, f, g, h) : Point
      Point.new(Field.mul(e, f), Field.mul(g, h), Field.mul(f, g), Field.mul(e, h))
    end
  end
end
