require "random/secure"
require "./field"

# X25519 key agreement (RFC 7748).
module Ciphr::X25519
  # Size in bytes of private keys, public keys and shared secrets.
  KEY_SIZE = 32

  # Raised when a peer's public key is malformed or of low order.
  class InvalidPublicKey < Exception
  end

  # An X25519 private key.
  #
  # The computation has no secret-dependent branches or memory accesses in the
  # source code. The compiler gives no guarantee beyond that.
  #
  # ```
  # key = Ciphr::X25519::PrivateKey.generate
  # key.public_key                     # => 32 bytes, to send to the peer
  # key.shared_secret(peer_public_key) # => 32 bytes, the same on both sides
  # ```
  class PrivateKey
    private BASE_POINT = Bytes.new(KEY_SIZE).tap { |bytes| bytes[0] = 9 }

    # (486662 - 2) / 4
    private A24 = Field::Element[121665_u64, 0_u64, 0_u64, 0_u64, 0_u64]

    @key : Bytes

    # The public key that belongs to this key.
    getter public_key : Bytes { multiply(BASE_POINT) }

    # Generates a random private key.
    def self.generate : PrivateKey
      new(Random::Secure.random_bytes(KEY_SIZE))
    end

    # Loads a private key from 32 random bytes.
    def initialize(key : Bytes)
      raise ArgumentError.new("key must be #{KEY_SIZE} bytes") unless key.size == KEY_SIZE
      @key = key.dup
    end

    # Returns the secret shared with the owner of *peer_public_key*.
    #
    # It is not uniformly random: derive keys from it with a hash instead of
    # using it as a key.
    #
    # Raises `InvalidPublicKey` if *peer_public_key* is not 32 bytes, or if it
    # is a low-order point, which makes the shared secret all zeros.
    def shared_secret(peer_public_key : Bytes) : Bytes
      unless peer_public_key.size == KEY_SIZE
        raise InvalidPublicKey.new("public key must be #{KEY_SIZE} bytes")
      end

      secret = multiply(peer_public_key)
      # Look at all bytes before branching, to not leak how many are zero.
      if secret.reduce(0_u8) { |bits, byte| bits | byte } == 0
        raise InvalidPublicKey.new("public key is a low-order point")
      end
      secret
    end

    # Returns the 32 bytes of the private key, to store it.
    def to_slice : Bytes
      @key.dup
    end

    # Does not reveal the key.
    def inspect(io : IO) : Nil
      to_s(io)
    end

    # The function X25519(k, u) of RFC 7748: a Montgomery ladder.
    private def multiply(u : Bytes) : Bytes
      k = @key.dup
      k[0] &= 248
      k[31] &= 127
      k[31] |= 64

      x1 = Field.decode(u)
      x2, z2 = Field::ONE, Field::ZERO
      x3, z3 = x1, Field::ONE
      swap = 0_u64

      254.downto(0) do |t|
        bit = ((k[t >> 3] >> (t & 7)) & 1).to_u64!
        swap ^= bit
        x2, x3 = Field.swap(swap, x2, x3)
        z2, z3 = Field.swap(swap, z2, z3)
        swap = bit

        a = Field.add(x2, z2)
        b = Field.sub(x2, z2)
        da = Field.mul(Field.sub(x3, z3), a)
        cb = Field.mul(Field.add(x3, z3), b)
        x3 = Field.square(Field.add(da, cb))
        z3 = Field.mul(x1, Field.square(Field.sub(da, cb)))

        aa = Field.square(a)
        bb = Field.square(b)
        e = Field.sub(aa, bb)
        x2 = Field.mul(aa, bb)
        z2 = Field.mul(e, Field.add(aa, Field.mul(A24, e)))
      end

      x2, _ = Field.swap(swap, x2, x3)
      z2, _ = Field.swap(swap, z2, z3)
      Field.encode(Field.mul(x2, Field.invert(z2)))
    end
  end
end
