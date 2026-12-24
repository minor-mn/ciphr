require "random/secure"
require "../digest/sha3"
require "./polynomial"

# ML-KEM-768 (FIPS 203), a key encapsulation mechanism that is expected to
# withstand quantum computers.
module Ciphr::MLKEM768
  # Sizes in bytes.
  PUBLIC_KEY_SIZE    = 1184
  CIPHERTEXT_SIZE    = 1088
  SHARED_SECRET_SIZE =   32

  # Raised when a public key is malformed.
  class InvalidPublicKey < Exception
  end

  # An ML-KEM-768 public key, which FIPS 203 calls encapsulation key.
  #
  # ```
  # key = Ciphr::MLKEM768::PublicKey.new(bytes) # raises InvalidPublicKey
  # ciphertext, secret = key.encapsulate        # send the ciphertext
  # ```
  class PublicKey
    alias Vector = StaticArray(Polynomial::Element, 3)

    # Bits per coefficient in the two parts of the ciphertext.
    private DU = 10
    private DV =  4

    @bytes : Bytes
    @hash : Bytes
    @t : Vector

    # The matrix A, by columns.
    @columns : StaticArray(Vector, 3)

    # Loads a key from its 1184 bytes.
    #
    # Raises `InvalidPublicKey` for another size and for coefficients that are
    # not reduced.
    def initialize(bytes : Bytes)
      unless bytes.size == PUBLIC_KEY_SIZE
        raise InvalidPublicKey.new("public key must be #{PUBLIC_KEY_SIZE} bytes")
      end

      @bytes = bytes.dup
      @hash = Digest::SHA3_256.digest(@bytes)
      @t = Vector.new { |i| Polynomial.decode(@bytes[384 * i, 384], 12) }
      unless @t.all?(&.all? { |coefficient| coefficient < Q })
        raise InvalidPublicKey.new("coefficient out of range")
      end
      seed = @bytes[1152, 32]
      @columns = StaticArray(Vector, 3).new do |column|
        Vector.new { |row| Polynomial.sample_ntt(seed, column, row) }
      end
    end

    # Creates a random shared secret. Returns the ciphertext for the owner of the
    # private key (1088 bytes) and the secret (32 bytes).
    def encapsulate : {Bytes, Bytes}
      encapsulate(Random::Secure.random_bytes(32))
    end

    # With given randomness, only for tests.
    #
    # :nodoc:
    def encapsulate(message : Bytes) : {Bytes, Bytes}
      secret, randomness = derive(message)
      {encrypt(message, randomness), secret}
    end

    # Returns the 1184 bytes of the key.
    def to_slice : Bytes
      @bytes.dup
    end

    def_equals_and_hash @bytes

    # Returns the shared secret and the randomness for a message.
    protected def derive(message : Bytes) : {Bytes, Bytes}
      derived = Digest::SHA3_512.new.update(message).update(@hash).final
      {derived[0, 32], derived[32, 32]}
    end

    # K-PKE.Encrypt (algorithm 14).
    protected def encrypt(message : Bytes, randomness : Bytes) : Bytes
      y = Vector.new { |i| Polynomial.ntt(Polynomial.sample_noise(randomness, i)) }

      ciphertext = Bytes.new(CIPHERTEXT_SIZE)
      3.times do |i|
        u = Polynomial.inverse_ntt(Polynomial.dot(@columns[i], y))
        u = Polynomial.add(u, Polynomial.sample_noise(randomness, 3 + i))
        Polynomial.encode(Polynomial.compress(u, DU), DU, ciphertext[320 * i, 320])
      end

      v = Polynomial.inverse_ntt(Polynomial.dot(@t, y))
      v = Polynomial.add(v, Polynomial.sample_noise(randomness, 6))
      v = Polynomial.add(v, Polynomial.decompress(Polynomial.decode(message, 1), 1))
      Polynomial.encode(Polynomial.compress(v, DV), DV, ciphertext[960, 128])
      ciphertext
    end
  end
end
