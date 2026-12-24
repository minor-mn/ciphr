require "digest/digest"

module Ciphr::Digest
  # Sponge over the 12-round Keccak-p[1600] permutation, shared by TurboSHAKE
  # and KangarooTwelve.
  #
  # This is a mutable struct without heap state: copying it copies the hash
  # state.
  #
  # :nodoc:
  struct TurboSponge
    # The last 12 round constants of Keccak-f[1600].
    private ROUND_CONSTANTS = StaticArray[
      0x000000008000808b_u64, 0x800000000000008b_u64, 0x8000000000008089_u64,
      0x8000000000008003_u64, 0x8000000000008002_u64, 0x8000000000000080_u64,
      0x000000000000800a_u64, 0x800000008000000a_u64, 0x8000000080008081_u64,
      0x8000000000008080_u64, 0x0000000080000001_u64, 0x8000000080008008_u64,
    ]

    @state = StaticArray(UInt64, 25).new(0_u64)
    @position = 0

    # *rate* is the block size in bytes, a multiple of 8.
    def initialize(@rate : Int32)
    end

    def absorb(data : Bytes) : Nil
      until data.empty?
        if @position & 7 == 0 && data.size >= 8
          @state[@position >> 3] ^= IO::ByteFormat::LittleEndian.decode(UInt64, data[0, 8])
          @position += 8
          data += 8
        else
          xor_byte(@position, data[0])
          @position += 1
          data += 1
        end

        if @position == @rate
          permute
          @position = 0
        end
      end
    end

    # Appends the *domain* separation byte, pads, and fills *dst* with output.
    # The sponge must not be used afterwards.
    def finish(domain : UInt8, dst : Bytes) : Nil
      xor_byte(@position, domain)
      xor_byte(@rate - 1, 0x80_u8)

      until dst.empty?
        permute
        count = Math.min(@rate, dst.size)
        count.times do |i|
          dst[i] = (@state[i >> 3] >> ((i & 7) * 8)).to_u8!
        end
        dst += count
      end
    end

    private def xor_byte(index : Int32, byte : UInt8) : Nil
      @state[index >> 3] ^= byte.to_u64 << ((index & 7) * 8)
    end

    # Keccak-p[1600, 12].
    private def permute : Nil
      a = @state

      ROUND_CONSTANTS.each do |round_constant|
        # Theta
        {% for x in 0..4 %}
          c{{ x }} = a[{{ x }}] ^ a[{{ x + 5 }}] ^ a[{{ x + 10 }}] ^ a[{{ x + 15 }}] ^ a[{{ x + 20 }}]
        {% end %}
        {% for x in 0..4 %}
          d = c{{ (x + 4) % 5 }} ^ c{{ (x + 1) % 5 }}.rotate_left(1)
          {% for y in 0..4 %}
            a[{{ x + 5 * y }}] ^= d
          {% end %}
        {% end %}

        # Rho and pi: {destination lane, rotation} along the pi cycle
        t = a[1]
        {% for step in [
                         {10, 1}, {7, 3}, {11, 6}, {17, 10}, {18, 15}, {3, 21},
                         {5, 28}, {16, 36}, {8, 45}, {21, 55}, {24, 2}, {4, 14},
                         {15, 27}, {23, 41}, {19, 56}, {13, 8}, {12, 25}, {2, 43},
                         {20, 62}, {14, 18}, {22, 39}, {9, 61}, {6, 20}, {1, 44},
                       ] %}
          u = a[{{ step[0] }}]
          a[{{ step[0] }}] = t.rotate_left({{ step[1] }})
          t = u
        {% end %}

        # Chi
        {% for y in 0..4 %}
          {% for x in 0..4 %}
            b{{ x }} = a[{{ x + 5 * y }}]
          {% end %}
          {% for x in 0..4 %}
            a[{{ x + 5 * y }}] = b{{ x }} ^ (~b{{ (x + 1) % 5 }} & b{{ (x + 2) % 5 }})
          {% end %}
        {% end %}

        # Iota
        a[0] ^= round_constant
      end

      @state = a
    end
  end

  # Common implementation of the TurboSHAKE extendable-output functions
  # (RFC 9861).
  abstract class TurboSHAKE < ::Digest
    # Output size in bytes.
    getter digest_size : Int32

    @sponge : TurboSponge

    protected def initialize(@rate : Int32, @domain : UInt8, @digest_size : Int32)
      unless 0x01 <= @domain <= 0x7f
        raise ArgumentError.new("domain must be in 0x01..0x7f")
      end
      raise ArgumentError.new("digest_size must be positive") unless @digest_size > 0

      @sponge = TurboSponge.new(@rate)
    end

    def update_impl(data : Bytes) : Nil
      @sponge.absorb(data)
    end

    def final_impl(dst : Bytes) : Nil
      @sponge.finish(@domain, dst)
    end

    def reset_impl : Nil
      @sponge = TurboSponge.new(@rate)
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
