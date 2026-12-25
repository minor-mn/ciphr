# Code shared by the curves P-256 and P-384.
#
# :nodoc:
module Ciphr::Weierstrass
  # Unsigned integers as N 64-bit limbs, least significant first.
  #
  # :nodoc:
  module Integer
    extend self

    # Decodes a big-endian integer as long as *limbs* and returns it.
    def decode(bytes : Bytes, limbs : StaticArray(UInt64, N)) : StaticArray(UInt64, N) forall N
      N.times do |i|
        limbs[N - 1 - i] = IO::ByteFormat::BigEndian.decode(UInt64, bytes[i * 8, 8])
      end
      limbs
    end

    # Encodes an integer as big-endian, 8 bytes per limb.
    def encode(a : StaticArray(UInt64, N)) : Bytes forall N
      bytes = Bytes.new(8 * N)
      N.times { |i| IO::ByteFormat::BigEndian.encode(a[N - 1 - i], bytes[i * 8, 8]) }
      bytes
    end

    # Compares two integers, returning -1, 0 or 1.
    def compare(a : StaticArray(UInt64, N), b : StaticArray(UInt64, N)) : Int32 forall N
      (N - 1).downto(0) do |i|
        return a[i] < b[i] ? -1 : 1 unless a[i] == b[i]
      end
      0
    end

    # Returns bit *index* (0 is the least significant) of *a*.
    def bit?(a : StaticArray(UInt64, N), index : Int32) : Bool forall N
      a[index >> 6].bit(index & 63) == 1
    end

    # Returns the sum modulo 2^(64 * N) and the carry out (0 or 1).
    # Constant-time.
    def add(a : StaticArray(UInt64, N), b : StaticArray(UInt64, N)) : {StaticArray(UInt64, N), UInt64} forall N
      result = uninitialized StaticArray(UInt64, N)
      carry = 0_u64
      N.times do |i|
        sum = a[i].to_u128! &+ b[i] &+ carry
        result[i] = sum.to_u64!
        carry = (sum >> 64).to_u64!
      end
      {result, carry}
    end

    # Returns the difference modulo 2^(64 * N) and the borrow out (0 or 1).
    # Constant-time.
    def sub(a : StaticArray(UInt64, N), b : StaticArray(UInt64, N)) : {StaticArray(UInt64, N), UInt64} forall N
      result = uninitialized StaticArray(UInt64, N)
      borrow = 0_u64
      N.times do |i|
        difference = a[i].to_u128! &- b[i] &- borrow
        result[i] = difference.to_u64!
        borrow = (difference >> 64).to_u64! & 1
      end
      {result, borrow}
    end

    # Returns *a* if *condition* is 1, *b* if it is 0. Constant-time.
    def select(condition : UInt64, a : StaticArray(UInt64, N), b : StaticArray(UInt64, N)) : StaticArray(UInt64, N) forall N
      mask = 0_u64 &- condition
      result = uninitialized StaticArray(UInt64, N)
      N.times { |i| result[i] = b[i] ^ (mask & (a[i] ^ b[i])) }
      result
    end
  end
end
