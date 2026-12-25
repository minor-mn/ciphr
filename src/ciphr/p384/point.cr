require "./modulus"
require "../weierstrass/point"

module Ciphr::P384
  # A point on the curve, see `Weierstrass::Point`.
  #
  # Operations are not constant-time: use them on public data only.
  #
  # :nodoc:
  struct Point
    include Weierstrass::Point

    # The curve coefficient b, in Montgomery form.
    B = FIELD.to_montgomery(Limbs[
      0x2a85c8edd3ec2aef_u64, 0xc656398d8a2ed19d_u64,
      0x0314088f5013875a_u64, 0x181d9c6efe814112_u64,
      0x988e056be3f82d19_u64, 0xb3312fa7e23ee7e4_u64,
    ])

    getter x : Limbs
    getter y : Limbs
    getter z : Limbs

    def initialize(@x : Limbs, @y : Limbs, @z : Limbs)
    end

    def self.field : Weierstrass::Modulus(6)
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
      0x3a545e3872760ab7_u64, 0x5502f25dbf55296c_u64,
      0x59f741e082542a38_u64, 0x6e1d3b628ba79b98_u64,
      0x8eb1c71ef320ad74_u64, 0xaa87ca22be8b0537_u64,
    ],
    Limbs[
      0x7a431d7c90ea0e5f_u64, 0x0a60b1ce1d7e819d_u64,
      0xe9da3113b5f0b8c0_u64, 0xf8f41dbd289a147c_u64,
      0x5d9e98bf9292dc29_u64, 0x3617de4a96262c6f_u64,
    ])
end
