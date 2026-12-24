require "./public_key"

module Ciphr::MLKEM768
  # An ML-KEM-768 private key, which FIPS 203 calls decapsulation key.
  #
  # The computation has no secret-dependent branches or memory accesses in the
  # source code. The compiler gives no guarantee beyond that.
  #
  # ```
  # key = Ciphr::MLKEM768::PrivateKey.generate
  # key.public_key.to_slice     # => 1184 bytes, to send to the peer
  # key.decapsulate(ciphertext) # => 32 bytes, the secret of the peer
  # ```
  class PrivateKey
    # Size in bytes of the seed.
    SEED_SIZE = 64

    # The public key that belongs to this key.
    getter public_key : PublicKey

    @seed : Bytes
    @s : PublicKey::Vector

    # Generates a random private key.
    def self.generate : PrivateKey
      new(Random::Secure.random_bytes(SEED_SIZE))
    end

    # Loads a private key from its seed of 64 random bytes (d || z).
    def initialize(seed : Bytes)
      raise ArgumentError.new("seed must be #{SEED_SIZE} bytes") unless seed.size == SEED_SIZE
      @seed = seed.dup

      # K-PKE.KeyGen (algorithm 13)
      derived = Digest::SHA3_512.new.update(seed[0, 32]).update(Bytes[3]).final
      rho, sigma = derived[0, 32], derived[32, 32]
      s = PublicKey::Vector.new { |i| Polynomial.ntt!(Polynomial.sample_noise(sigma, i)) }

      bytes = Bytes.new(PUBLIC_KEY_SIZE)
      3.times do |row|
        a = PublicKey::Vector.new { |column| Polynomial.sample_ntt(rho, column, row) }
        e = Polynomial.ntt!(Polynomial.sample_noise(sigma, 3 + row))
        Polynomial.encode(Polynomial.add!(Polynomial.dot(a, s), e), 12, bytes[384 * row, 384])
      end
      rho.copy_to(bytes + 1152)

      @s = s
      @public_key = PublicKey.new(bytes)
    end

    # Returns the shared secret for a *ciphertext* from
    # `PublicKey#encapsulate`.
    #
    # A modified ciphertext of the right size gives an unrelated secret instead
    # of an error, as FIPS 203 requires. Raises `ArgumentError` for another size.
    def decapsulate(ciphertext : Bytes) : Bytes
      unless ciphertext.size == CIPHERTEXT_SIZE
        raise ArgumentError.new("ciphertext must be #{CIPHERTEXT_SIZE} bytes")
      end

      message = decrypt(ciphertext)
      secret, randomness = @public_key.derive(message)
      rejection = Bytes.new(SHARED_SECRET_SIZE)
      Digest::SHAKE256.new(digest_size: SHARED_SECRET_SIZE)
        .update(@seed[32, 32]).update(ciphertext).final(rejection)

      # 0 if the encryption gives the same ciphertext
      difference = 0_u32
      @public_key.encrypt(message, randomness).each_with_index do |byte, i|
        difference |= byte ^ ciphertext.unsafe_fetch(i)
      end
      keep = ((difference &- 1) >> 8).to_u8!
      secret.map_with_index { |byte, i| (byte & keep) | (rejection[i] & ~keep) }
    end

    # Returns the seed, to store the key.
    def to_slice : Bytes
      @seed.dup
    end

    # Does not reveal the key.
    def inspect(io : IO) : Nil
      to_s(io)
    end

    # K-PKE.Decrypt (algorithm 15).
    private def decrypt(ciphertext : Bytes) : Bytes
      u = PublicKey::Vector.new do |i|
        Polynomial.ntt!(Polynomial.decompress(Polynomial.decode(ciphertext[320 * i, 320], 10), 10))
      end
      v = Polynomial.decompress(Polynomial.decode(ciphertext[960, 128], 4), 4)
      w = Polynomial.sub!(v, Polynomial.inverse_ntt!(Polynomial.dot(@s, u)))

      message = Bytes.new(32)
      Polynomial.encode(Polynomial.compress(w, 1), 1, message)
      message
    end
  end
end
