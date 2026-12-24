require "digest/digest"

module Ciphr::Digest
  # Sponge over the Keccak-p[1600] permutation, shared by SHA-3 and SHAKE (24
  # rounds), and by TurboSHAKE and KangarooTwelve (12 rounds).
  #
  # This is a mutable struct without heap state: copying it copies the hash
  # state.
  #
  # :nodoc:
  struct KeccakSponge
    # Fewer than 24 rounds use the last constants.
    private ROUND_CONSTANTS = StaticArray[
      0x0000000000000001_u64, 0x0000000000008082_u64, 0x800000000000808a_u64,
      0x8000000080008000_u64, 0x000000000000808b_u64, 0x0000000080000001_u64,
      0x8000000080008081_u64, 0x8000000000008009_u64, 0x000000000000008a_u64,
      0x0000000000000088_u64, 0x0000000080008009_u64, 0x000000008000000a_u64,
      0x000000008000808b_u64, 0x800000000000008b_u64, 0x8000000000008089_u64,
      0x8000000000008003_u64, 0x8000000000008002_u64, 0x8000000000000080_u64,
      0x000000000000800a_u64, 0x800000008000000a_u64, 0x8000000080008081_u64,
      0x8000000000008080_u64, 0x0000000080000001_u64, 0x8000000080008008_u64,
    ]

    @state = StaticArray(UInt64, 25).new(0_u64)
    @position = 0

    # *rate* is the block size in bytes, a multiple of 8.
    def initialize(@rate : Int32, @rounds : Int32 = 12)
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
      pad(domain)
      squeeze(dst)
    end

    # Appends the *domain* separation byte and pads. Only `#squeeze` may follow.
    def pad(domain : UInt8) : Nil
      xor_byte(@position, domain)
      xor_byte(@rate - 1, 0x80_u8)
    end

    # Fills *dst* with the next output. Unless it is the last call, the size must
    # be a multiple of the rate.
    def squeeze(dst : Bytes) : Nil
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

    # Keccak-p[1600, @rounds].
    private def permute : Nil
      a = @state

      (24 - @rounds).upto(23) do |round|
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
        a[0] ^= ROUND_CONSTANTS.unsafe_fetch(round)
      end

      @state = a
    end
  end

  # Common implementation of the hashes that are one call of the sponge.
  #
  # :nodoc:
  abstract class KeccakDigest < ::Digest
    # Output size in bytes.
    getter digest_size : Int32

    @sponge : KeccakSponge

    protected def initialize(@rate : Int32, @domain : UInt8, @digest_size : Int32, @rounds : Int32)
      raise ArgumentError.new("digest_size must be positive") unless @digest_size > 0
      @sponge = KeccakSponge.new(@rate, @rounds)
    end

    def update_impl(data : Bytes) : Nil
      @sponge.absorb(data)
    end

    def final_impl(dst : Bytes) : Nil
      @sponge.finish(@domain, dst)
    end

    def reset_impl : Nil
      @sponge = KeccakSponge.new(@rate, @rounds)
    end
  end
end
