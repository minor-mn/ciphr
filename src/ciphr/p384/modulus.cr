require "../weierstrass/modulus"

module Ciphr::P384
  # A 384-bit unsigned integer as six 64-bit limbs, least significant first.
  #
  # :nodoc:
  alias Limbs = StaticArray(UInt64, 6)

  # Plain 384-bit integer helpers.
  #
  # :nodoc:
  module UInt384
    extend Weierstrass::Integer

    ZERO = Limbs[0_u64, 0_u64, 0_u64, 0_u64, 0_u64, 0_u64]
    ONE  = Limbs[1_u64, 0_u64, 0_u64, 0_u64, 0_u64, 0_u64]

    # Decodes a 48-byte big-endian integer.
    def self.decode(bytes : Bytes) : Limbs
      decode(bytes, ZERO)
    end
  end

  # The field prime p = 2^384 - 2^128 - 2^96 + 2^32 - 1.
  #
  # :nodoc:
  FIELD = Weierstrass::Modulus(6).new(Limbs[
    0x00000000ffffffff_u64, 0xffffffff00000000_u64,
    0xfffffffffffffffe_u64, 0xffffffffffffffff_u64,
    0xffffffffffffffff_u64, 0xffffffffffffffff_u64,
  ])

  # The order n of the base point.
  #
  # :nodoc:
  ORDER = Weierstrass::Modulus(6).new(Limbs[
    0xecec196accc52973_u64, 0x581a0db248b0a77a_u64,
    0xc7634d81f4372ddf_u64, 0xffffffffffffffff_u64,
    0xffffffffffffffff_u64, 0xffffffffffffffff_u64,
  ])
end
