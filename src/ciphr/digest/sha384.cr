require "./sha512"

module Ciphr::Digest
  # SHA-384 (FIPS 180-4): SHA-512 with another initial state and a shorter output.
  class SHA384 < SHA512
    private H0 = StaticArray[
      0xcbbb9d5dc1059ed8_u64, 0x629a292a367cd507_u64,
      0x9159015a3070dd17_u64, 0x152fecd8f70e5939_u64,
      0x67332667ffc00b31_u64, 0x8eb44a8768581511_u64,
      0xdb0c2e0d64f98fa7_u64, 0x47b5481dbefa4fa4_u64,
    ]

    def initialize
      super
      @h = H0
    end

    def digest_size : Int32
      48
    end

    private def reset_state : Nil
      @h = H0
    end
  end
end
