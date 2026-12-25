require "../weierstrass/modulus"

module Ciphr::P256
  # A 256-bit unsigned integer as four 64-bit limbs, least significant first.
  #
  # :nodoc:
  alias Limbs = StaticArray(UInt64, 4)

  # Plain 256-bit integer helpers.
  #
  # :nodoc:
  module UInt256
    extend Weierstrass::Integer

    ZERO = Limbs[0_u64, 0_u64, 0_u64, 0_u64]
    ONE  = Limbs[1_u64, 0_u64, 0_u64, 0_u64]

    # Decodes a 32-byte big-endian integer.
    def self.decode(bytes : Bytes) : Limbs
      decode(bytes, ZERO)
    end
  end

  # The field prime p = 2^256 - 2^224 + 2^192 + 2^96 - 1.
  #
  # :nodoc:
  FIELD = Weierstrass::Modulus(4).new(Limbs[
    0xffffffffffffffff_u64, 0x00000000ffffffff_u64,
    0x0000000000000000_u64, 0xffffffff00000001_u64,
  ])

  # The order n of the base point.
  #
  # :nodoc:
  ORDER = Weierstrass::Modulus(4).new(Limbs[
    0xf3b9cac2fc632551_u64, 0xbce6faada7179e84_u64,
    0xffffffffffffffff_u64, 0xffffffff00000000_u64,
  ])
end
