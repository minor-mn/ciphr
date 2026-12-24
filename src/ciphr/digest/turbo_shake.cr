require "./keccak"

module Ciphr::Digest
  # Common implementation of the TurboSHAKE extendable-output functions
  # (RFC 9861).
  abstract class TurboSHAKE < KeccakDigest
    protected def initialize(rate : Int32, domain : UInt8, digest_size : Int32)
      unless 0x01 <= domain <= 0x7f
        raise ArgumentError.new("domain must be in 0x01..0x7f")
      end
      super(rate, domain, digest_size, 12)
    end
  end

  # TurboSHAKE128 (RFC 9861), 128-bit security.
  #
  # ```
  # Ciphr::Digest::TurboSHAKE128.hexdigest("abc") # 32-byte output
  # Ciphr::Digest::TurboSHAKE128.new(domain: 0x01, digest_size: 100).update("abc").final
  # ```
  class TurboSHAKE128 < TurboSHAKE
    extend ::Digest::ClassMethods

    # *domain* is the domain separation byte D, in 0x01..0x7f.
    def initialize(*, domain : UInt8 = 0x1f_u8, digest_size : Int32 = 32)
      super(168, domain, digest_size)
    end
  end

  # TurboSHAKE256 (RFC 9861), 256-bit security.
  class TurboSHAKE256 < TurboSHAKE
    extend ::Digest::ClassMethods

    # *domain* is the domain separation byte D, in 0x01..0x7f.
    def initialize(*, domain : UInt8 = 0x1f_u8, digest_size : Int32 = 64)
      super(136, domain, digest_size)
    end
  end
end
