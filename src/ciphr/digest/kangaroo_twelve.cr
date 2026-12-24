require "./turbo_shake"

module Ciphr::Digest
  # Common implementation of the KangarooTwelve extendable-output functions
  # (RFC 9861): tree hashing over TurboSHAKE. Leaves are hashed sequentially.
  abstract class KangarooTwelve < ::Digest
    private CHUNK_SIZE = 8192

    private SINGLE_NODE       = 0x07_u8
    private INTERMEDIATE_NODE = 0x0b_u8
    private FINAL_NODE        = 0x06_u8

    # Output size in bytes.
    getter digest_size : Int32

    @customization : Bytes

    # The final node, which starts with the first chunk.
    @node : KeccakSponge

    # The leaf for the current chunk, once past the first chunk.
    @leaf : KeccakSponge

    # Number of leaves started, i.e. the index of the current chunk.
    @leaves = 0_u64

    # Bytes absorbed into the current chunk.
    @filled = 0

    protected def initialize(@rate : Int32, @chaining_size : Int32, customization : String | Bytes, @digest_size : Int32)
      raise ArgumentError.new("digest_size must be positive") unless @digest_size > 0

      @customization = customization.to_slice.dup
      @node = KeccakSponge.new(@rate)
      @leaf = KeccakSponge.new(@rate)
    end

    def update_impl(data : Bytes) : Nil
      until data.empty?
        # Only move on when there is more input: an input of exactly one chunk
        # has no leaves.
        next_chunk if @filled == CHUNK_SIZE

        count = Math.min(CHUNK_SIZE - @filled, data.size)
        if @leaves == 0
          @node.absorb(data[0, count])
        else
          @leaf.absorb(data[0, count])
        end
        @filled += count
        data += count
      end
    end

    def final_impl(dst : Bytes) : Nil
      update_impl(@customization)
      update_impl(length_encode(@customization.size.to_u64))

      if @leaves == 0
        @node.finish(SINGLE_NODE, dst)
      else
        finish_leaf
        @node.absorb(length_encode(@leaves))
        @node.absorb(Bytes[0xff, 0xff])
        @node.finish(FINAL_NODE, dst)
      end
    end

    def reset_impl : Nil
      @node = KeccakSponge.new(@rate)
      @leaves = 0_u64
      @filled = 0
    end

    private def next_chunk : Nil
      if @leaves == 0
        @node.absorb(Bytes[0x03, 0, 0, 0, 0, 0, 0, 0])
      else
        finish_leaf
      end
      @leaf = KeccakSponge.new(@rate)
      @leaves += 1
      @filled = 0
    end

    # Absorbs the chaining value of the current leaf into the final node.
    private def finish_leaf : Nil
      buffer = uninitialized UInt8[64]
      chaining_value = buffer.to_slice[0, @chaining_size]
      @leaf.finish(INTERMEDIATE_NODE, chaining_value)
      @node.absorb(chaining_value)
    end

    # Encodes *value* as minimal big-endian bytes followed by their count.
    private def length_encode(value : UInt64) : Bytes
      size = (64 - value.leading_zeros_count + 7) // 8
      encoded = Bytes.new(size + 1)
      size.times { |i| encoded[i] = (value >> (8 * (size - 1 - i))).to_u8! }
      encoded[size] = size.to_u8
      encoded
    end
  end

  # KT128 (RFC 9861): KangarooTwelve over TurboSHAKE128, 128-bit security.
  #
  # ```
  # Ciphr::Digest::KT128.hexdigest("abc") # 32-byte output
  # Ciphr::Digest::KT128.new(customization: "my app", digest_size: 100).update("abc").final
  # ```
  class KT128 < KangarooTwelve
    extend ::Digest::ClassMethods

    def initialize(*, customization : String | Bytes = "", digest_size : Int32 = 32)
      super(168, 32, customization, digest_size)
    end
  end

  # KT256 (RFC 9861): KangarooTwelve over TurboSHAKE256, 256-bit security.
  class KT256 < KangarooTwelve
    extend ::Digest::ClassMethods

    def initialize(*, customization : String | Bytes = "", digest_size : Int32 = 64)
      super(136, 64, customization, digest_size)
    end
  end
end
