require "./modulus"
require "../weierstrass/point"

module Ciphr::P256
  # A point on the curve, see `Weierstrass::Point`.
  #
  # Operations are not constant-time: use them on public data only.
  #
  # :nodoc:
  struct Point
    include Weierstrass::Point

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

    def self.field : Weierstrass::Modulus(4)
      FIELD
    end

    def self.b : Limbs
      B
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
