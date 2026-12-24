require "./keccak"

module Ciphr::Digest
  # SHA3-256 (FIPS 202).
  class SHA3_256 < KeccakDigest
    extend ::Digest::ClassMethods

    def initialize
      super(136, 0x06_u8, 32, 24)
    end
  end

  # SHA3-512 (FIPS 202).
  class SHA3_512 < KeccakDigest
    extend ::Digest::ClassMethods

    def initialize
      super(72, 0x06_u8, 64, 24)
    end
  end

  # The extendable-output function SHAKE128 (FIPS 202).
  #
  # ```
  # Ciphr::Digest::SHAKE128.new(digest_size: 100).update("abc").final
  # ```
  class SHAKE128 < KeccakDigest
    extend ::Digest::ClassMethods

    def initialize(*, digest_size : Int32 = 32)
      super(168, 0x1f_u8, digest_size, 24)
    end
  end

  # The extendable-output function SHAKE256 (FIPS 202).
  class SHAKE256 < KeccakDigest
    extend ::Digest::ClassMethods

    def initialize(*, digest_size : Int32 = 64)
      super(136, 0x1f_u8, digest_size, 24)
    end
  end
end
