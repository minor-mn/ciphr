require "./polynomial"

module Ciphr::MLDSA
  # What differs between ML-DSA-44, ML-DSA-65 and ML-DSA-87 (FIPS 204, table
  # 1). *rows* and *columns* are k and l, *challenge_size* is lambda / 4, and
  # the coefficients of a mask are up to 2^*gamma1_bits*.
  #
  # :nodoc:
  record Parameters, name : String, rows : Int32, columns : Int32, eta : Int32, tau : Int32,
    challenge_size : Int32, gamma1_bits : Int32, gamma2 : Int32, omega : Int32 do
    def beta : Int32
      tau * eta
    end

    def gamma1 : Int32
      1 << gamma1_bits
    end

    # The bits of a coefficient of a private key, of a signature, and of what
    # a signature commits to.
    def eta_bits : Int32
      eta == 2 ? 3 : 4
    end

    def z_bits : Int32
      gamma1_bits + 1
    end

    def w1_bits : Int32
      gamma2 == (Q.to_i32 - 1) // 32 ? 4 : 6
    end

    def public_key_size : Int32
      SEED_SIZE + rows * Polynomial.packed_size(T1_BITS)
    end

    def signature_size : Int32
      challenge_size + columns * Polynomial.packed_size(z_bits) + omega + rows
    end
  end

  # :nodoc:
  SEED_SIZE = 32

  # The bits of a coefficient of a public key.
  #
  # :nodoc:
  T1_BITS = 10

  # :nodoc:
  MLDSA44 = Parameters.new("ML-DSA-44", rows: 4, columns: 4, eta: 2, tau: 39, challenge_size: 32,
    gamma1_bits: 17, gamma2: (Q.to_i32 - 1) // 88, omega: 80)

  # :nodoc:
  MLDSA65 = Parameters.new("ML-DSA-65", rows: 6, columns: 5, eta: 4, tau: 49, challenge_size: 48,
    gamma1_bits: 19, gamma2: (Q.to_i32 - 1) // 32, omega: 55)

  # :nodoc:
  MLDSA87 = Parameters.new("ML-DSA-87", rows: 8, columns: 7, eta: 2, tau: 60, challenge_size: 64,
    gamma1_bits: 19, gamma2: (Q.to_i32 - 1) // 32, omega: 75)

  # Returns the first *size* bytes of SHAKE256 of the *parts* (the function H
  # of FIPS 204).
  #
  # :nodoc:
  def self.hash(size : Int32, *parts : Bytes) : Bytes
    sponge = Digest::KeccakSponge.new(136, 24)
    parts.each { |part| sponge.absorb(part) }
    result = Bytes.new(size)
    sponge.finish(0x1f_u8, result)
    result
  end

  # Returns what is signed for a *message* and a *context* (algorithm 2,
  # step 10), after the hash of the public key.
  #
  # :nodoc:
  def self.representative(public_key_hash : Bytes, message : Bytes, context : Bytes) : Bytes
    raise ArgumentError.new("the context must be at most 255 bytes") if context.size > 255
    hash(64, public_key_hash, Bytes[0, context.size], context, message)
  end

  # Returns the matrix of a public key from its seed (algorithm 32), as
  # transforms.
  #
  # :nodoc:
  def self.expand_matrix(parameters : Parameters, seed : Bytes) : Array(Polynomial::Vector)
    Array.new(parameters.rows) do |row|
      Array.new(parameters.columns) { |column| Polynomial.sample_ntt(seed, column, row) }
    end
  end

  # Returns the encoding of the upper bits that a signature commits to
  # (algorithm 28).
  #
  # :nodoc:
  def self.encode_w1(parameters : Parameters, w1 : Polynomial::Vector) : Bytes
    size = Polynomial.packed_size(parameters.w1_bits)
    bytes = Bytes.new(parameters.rows * size)
    w1.each_with_index { |element, row| Polynomial.pack(element, parameters.w1_bits, bytes[row * size, size]) { |value| value } }
    bytes
  end
end
