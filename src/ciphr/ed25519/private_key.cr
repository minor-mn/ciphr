require "random/secure"
require "./base_table"
require "./public_key"

module Ciphr::Ed25519
  # Raised when a private key has the wrong size.
  class InvalidPrivateKey < Exception
  end

  # An Ed25519 private key.
  #
  # ```
  # key = Ciphr::Ed25519::PrivateKey.generate
  # signature = key.sign(message)             # => 64 bytes
  # key.public_key.verify(message, signature) # => true
  # ```
  struct PrivateKey
    # Size in bytes of a private key.
    KEY_SIZE = 32

    getter public_key : PublicKey

    @seed : Bytes
    @scalar : Limbs
    @prefix : Bytes

    # Creates a random key.
    def self.generate : PrivateKey
      new(Random::Secure.random_bytes(KEY_SIZE))
    end

    # Loads a private key from its 32 bytes, the seed of RFC 8032.
    def initialize(seed : Bytes)
      raise InvalidPrivateKey.new("private key must be #{KEY_SIZE} bytes") unless seed.size == KEY_SIZE
      @seed = seed.dup

      hash = Digest::SHA512.digest(seed)
      hash[0] &= 248
      hash[31] = (hash[31] & 127) | 64
      @scalar = Scalar.decode(hash[0, 32])
      @prefix = hash[32, 32]
      @public_key = PublicKey.new(BaseTable.instance.multiply(@scalar).encode)
    end

    # Returns the 64-byte signature of *message*. It is always the same for the
    # same message.
    def sign(message : Bytes) : Bytes
      nonce = Scalar.reduce(Digest::SHA512.new.update(@prefix).update(message).final)
      r = BaseTable.instance.multiply(nonce).encode
      k = Scalar.reduce(Digest::SHA512.new.update(r).update(@public_key.to_slice).update(message).final)

      signature = Bytes.new(PublicKey::SIGNATURE_SIZE)
      r.copy_to(signature)
      Scalar.encode(Scalar.multiply_add(k, @scalar, nonce)).copy_to(signature + 32)
      signature
    end

    # :ditto:
    def sign(message) : Bytes
      sign(message.to_slice)
    end

    # Returns the 32 secret bytes of the key.
    def to_slice : Bytes
      @seed.dup
    end

    # Hides the key.
    def inspect(io : IO) : Nil
      io << "#<" << self.class << '>'
    end

    # :ditto:
    def to_s(io : IO) : Nil
      inspect(io)
    end
  end
end
