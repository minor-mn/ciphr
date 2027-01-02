require "./parameters"

module Ciphr::MLDSA
  # Raised when a public key is malformed.
  class InvalidPublicKey < Exception
  end

  # A public key of ML-DSA, see `MLDSA65::PublicKey`.
  abstract class PublicKey
    private alias Element = Polynomial::Element

    @parameters : Parameters
    @bytes : Bytes
    @hash : Bytes
    @matrix : Array(Polynomial::Vector)
    # The transforms of the polynomials of the key, times 2^D
    @t1 : Polynomial::Vector

    # :nodoc:
    def initialize(@parameters : Parameters, bytes : Bytes)
      unless bytes.size == @parameters.public_key_size
        raise InvalidPublicKey.new("public key must be #{@parameters.public_key_size} bytes")
      end
      @bytes = bytes.dup
      @hash = MLDSA.hash(64, @bytes)
      @matrix = MLDSA.expand_matrix(@parameters, @bytes[0, SEED_SIZE])
      size = Polynomial.packed_size(T1_BITS)
      @t1 = Array.new(@parameters.rows) do |row|
        Polynomial.ntt!(Polynomial.unpack(@bytes[SEED_SIZE + row * size, size], T1_BITS) { |value| value << D })
      end
    end

    # Returns whether *signature* is one of `PrivateKey#sign` for *message*
    # and *context*. Returns `false` for a malformed signature.
    #
    # Raises `ArgumentError` if the *context* is longer than 255 bytes.
    def verify(message : Bytes, signature : Bytes, context : Bytes = Bytes.empty) : Bool
      parameters = @parameters
      mu = MLDSA.representative(@hash, message, context)
      return false unless signature.size == parameters.signature_size

      # sigDecode (algorithm 27)
      challenge = signature[0, parameters.challenge_size]
      size = Polynomial.packed_size(parameters.z_bits)
      gamma1 = parameters.gamma1.to_u32
      z = Array.new(parameters.columns) do |column|
        Polynomial.unpack(signature[parameters.challenge_size + column * size, size], parameters.z_bits) do |value|
          Polynomial.subtract_once(Q &+ gamma1 &- value)
        end
      end
      hints = unpack_hints(signature + (parameters.challenge_size + parameters.columns * size))
      return false if hints.empty?
      return false if z.any? { |element| Polynomial.exceeds?(element, parameters.gamma1 - parameters.beta) }

      # Algorithm 8
      c = Polynomial.ntt!(Polynomial.sample_in_ball(challenge, parameters.tau))
      z.each { |element| Polynomial.ntt!(element) }
      w1 = Array.new(parameters.rows) do |row|
        w = Polynomial.dot(@matrix[row], z)
        Polynomial.inverse_ntt!(Polynomial.sub!(w, Polynomial.multiply(c, @t1[row])))
        row_hints = hints[row]
        Element.new(Polynomial::SIZE) { |i| Polynomial.use_hint(row_hints[i], w[i], parameters.gamma2).to_u32 }
      end
      MLDSA.hash(parameters.challenge_size, mu, MLDSA.encode_w1(parameters, w1)) == challenge
    end

    # :ditto:
    def verify(message, signature : Bytes, context = Bytes.empty) : Bool
      verify(message.to_slice, signature, context.to_slice)
    end

    # Returns the bytes of the key, to send or store it.
    def to_slice : Bytes
      @bytes.dup
    end

    def ==(other : PublicKey) : Bool
      @parameters.name == other.@parameters.name && @bytes == other.@bytes
    end

    def_hash @bytes

    # :nodoc:
    def hash_of_key : Bytes
      @hash
    end

    # :nodoc:
    def matrix : Array(Polynomial::Vector)
      @matrix
    end

    # Returns for each polynomial where its hints are, or nothing if they are
    # malformed (algorithm 21). There is one encoding only for a set of hints.
    private def unpack_hints(bytes : Bytes) : Array(Slice(Bool))
      omega = @parameters.omega
      none = [] of Slice(Bool)
      hints = Array.new(@parameters.rows) { Slice(Bool).new(Polynomial::SIZE, false) }
      index = 0
      @parameters.rows.times do |row|
        stop = bytes[omega + row].to_i
        return none if stop < index || stop > omega
        first = index
        while index < stop
          return none if index > first && bytes[index - 1] >= bytes[index]
          hints[row][bytes[index]] = true
          index += 1
        end
      end
      return none if bytes[index...omega].any? { |byte| byte != 0 }
      hints
    end
  end
end
