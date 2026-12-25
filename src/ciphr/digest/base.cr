require "digest/digest"

module Ciphr::Digest
  # Common block buffering and padding for Merkle–Damgård hash functions
  # (MD5, SHA-1, SHA-2).
  abstract class Base < ::Digest
    @buffer : Bytes
    @buffered = 0
    @length = 0_u64

    def initialize(block_size : Int32)
      @buffer = Bytes.new(block_size)
    end

    # Returns an independent copy of the digest in its current state.
    def dup
      copy = super
      copy.buffer = @buffer.dup
      copy
    end

    # Makes `#dup` work if only the abstract type is known.
    macro inherited
      # :nodoc:
      def dup
        super
      end
    end

    protected def buffer=(@buffer : Bytes)
    end

    # Size in bytes of the blocks the compression function consumes.
    # This is the block size HMAC needs.
    def block_size : Int32
      @buffer.size
    end

    # Compresses one block of exactly `block_size` bytes into the state.
    private abstract def process_block(block : Bytes) : Nil

    # Restores the initial hash state.
    private abstract def reset_state : Nil

    def update_impl(data : Bytes) : Nil
      @length &+= data.size

      if @buffered > 0
        count = Math.min(block_size - @buffered, data.size)
        data[0, count].copy_to(@buffer + @buffered)
        @buffered += count
        data += count
        return if @buffered < block_size
        process_block(@buffer)
        @buffered = 0
      end

      while data.size >= block_size
        process_block(data[0, block_size])
        data += block_size
      end

      unless data.empty?
        data.copy_to(@buffer)
        @buffered = data.size
      end
    end

    def reset_impl : Nil
      @buffered = 0
      @length = 0_u64
      reset_state
    end

    # Appends the padding: 0x80, zeros, then the message length in bits as a
    # *length_size*-byte integer in the given byte *format*.
    private def pad(length_size : Int32, format : IO::ByteFormat) : Nil
      length = @length
      size = block_size - @buffered
      size += block_size if size < 1 + length_size

      padding = Bytes.new(size)
      padding[0] = 0x80
      format.encode(length << 3, padding[size - 8, 8])
      # Only big-endian hashes (SHA-384/512) use a length wider than 64 bits.
      format.encode(length >> 61, padding[size - 16, 8]) if length_size == 16

      update_impl(padding)
    end
  end
end
