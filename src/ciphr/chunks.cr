# Input splitting for the STREAM construction, shared by the AEADs.
#
# :nodoc:
module Ciphr::Chunks
  # Yields each *size*-byte chunk of *input* with its nonce: zeros, the chunk
  # index as a 64-bit big-endian integer, and 0x01 for the last chunk or 0x00.
  #
  # The last chunk may be shorter; an empty input is a single empty chunk. The
  # yielded slices are reused.
  def self.each(input : IO, size : Int32, nonce_size : Int32, & : Bytes, Bytes ->) : Nil
    current = Bytes.new(size)
    following = Bytes.new(size)
    nonce = Bytes.new(nonce_size)
    index = 0_u64

    count = read(input, current)
    loop do
      # Read ahead to tell whether this is the last chunk.
      following_count = count == size ? read(input, following) : 0
      last = following_count == 0

      IO::ByteFormat::BigEndian.encode(index, nonce[nonce_size - 9, 8])
      nonce[nonce_size - 1] = last ? 1_u8 : 0_u8
      yield current[0, count], nonce
      break if last

      current, following = following, current
      count = following_count
      index += 1
    end
  end

  # Encodes a length as a 64-bit big-endian integer.
  def self.be64(value : Int32) : Bytes
    bytes = Bytes.new(8)
    IO::ByteFormat::BigEndian.encode(value.to_u64, bytes)
    bytes
  end

  # Fills *buffer* as far as possible and returns the number of bytes read.
  private def self.read(input : IO, buffer : Bytes) : Int32
    count = 0
    while count < buffer.size
      read = input.read(buffer + count)
      break if read == 0
      count += read
    end
    count
  end
end
