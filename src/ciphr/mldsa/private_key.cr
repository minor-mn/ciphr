require "random/secure"
require "./public_key"

module Ciphr::MLDSA
  # A private key of ML-DSA, see `MLDSA65::PrivateKey`.
  #
  # The computation has no branches or memory accesses that depend on the key
  # in the source code, but for how often a signature is tried, which is as
  # FIPS 204 has it. The compiler gives no guarantee beyond that.
  abstract class PrivateKey
    private alias Element = Polynomial::Element

    # Size in bytes of the seed.
    SEED_SIZE = MLDSA::SEED_SIZE

    @parameters : Parameters
    @seed : Bytes
    # For the randomness of signatures
    @secret : Bytes
    # Transforms
    @s1 : Polynomial::Vector
    @s2 : Polynomial::Vector
    @t0 : Polynomial::Vector
    @public_bytes : Bytes

    # :nodoc:
    def initialize(@parameters : Parameters, seed : Bytes)
      raise ArgumentError.new("seed must be #{SEED_SIZE} bytes") unless seed.size == SEED_SIZE
      @seed = seed.dup
      parameters = @parameters

      # ML-DSA.KeyGen_internal (algorithm 6)
      derived = MLDSA.hash(128, @seed, Bytes[parameters.rows, parameters.columns])
      rho, sigma, @secret = derived[0, 32], derived[32, 64], derived[96, 32]
      matrix = MLDSA.expand_matrix(parameters, rho)
      @s1 = Array.new(parameters.columns) { |index| Polynomial.sample_bounded(sigma, index, parameters.eta) }
      @s2 = Array.new(parameters.rows) { |index| Polynomial.sample_bounded(sigma, parameters.columns + index, parameters.eta) }
      @s1.each { |element| Polynomial.ntt!(element) }

      size = Polynomial.packed_size(T1_BITS)
      @public_bytes = Bytes.new(parameters.public_key_size)
      rho.copy_to(@public_bytes)
      @t0 = Array.new(parameters.rows) do |row|
        t = Polynomial.add!(Polynomial.inverse_ntt!(Polynomial.dot(matrix[row], @s1)), @s2[row])
        t0 = Element.new(Polynomial::SIZE)
        Polynomial.pack(t, T1_BITS, @public_bytes[SEED_SIZE + row * size, size]) do |value|
          upper, _ = Polynomial.power2round(value)
          upper
        end
        Polynomial::SIZE.times do |i|
          _, lower = Polynomial.power2round(t.unsafe_fetch(i))
          # Q more if it is negative
          t0.to_unsafe[i] = (lower &+ ((lower >> 31) & Q.to_i32!)).to_u32!
        end
        Polynomial.ntt!(t0)
      end
      @s2.each { |element| Polynomial.ntt!(element) }
    end

    # Returns the seed, to store the key.
    def to_slice : Bytes
      @seed.dup
    end

    # Does not reveal the key.
    def inspect(io : IO) : Nil
      to_s(io)
    end

    # Returns the signature of *message*. With a *context*, a signature is
    # only valid for that one: it tells what the signature is for.
    #
    # A message gets another signature each time, unless *deterministic*.
    # Then nothing is needed that is random, but a fault during the
    # computation tells more about the key.
    #
    # Raises `ArgumentError` if the *context* is longer than 255 bytes.
    def sign(message : Bytes, context : Bytes = Bytes.empty, *, deterministic : Bool = false) : Bytes
      public_key = self.public_key
      mu = MLDSA.representative(public_key.hash_of_key, message, context)
      random = deterministic ? Bytes.new(32) : Random::Secure.random_bytes(32)
      sign(public_key.matrix, mu, random)
    end

    # :ditto:
    def sign(message, context = Bytes.empty, *, deterministic : Bool = false) : Bytes
      sign(message.to_slice, context.to_slice, deterministic: deterministic)
    end

    # The public key of the subclass.
    abstract def public_key : PublicKey

    # ML-DSA.Sign_internal (algorithm 7), from step 7.
    private def sign(matrix : Array(Polynomial::Vector), mu : Bytes, random : Bytes) : Bytes
      parameters = @parameters
      gamma2 = parameters.gamma2
      seed = MLDSA.hash(64, @secret, random, mu)
      counter = 0

      loop do
        y = Array.new(parameters.columns) { |index| Polynomial.sample_mask(seed, counter + index, parameters.gamma1_bits) }
        counter += parameters.columns
        y_transform = y.map { |element| Polynomial.ntt(element) }
        w = Array.new(parameters.rows) { |row| Polynomial.inverse_ntt!(Polynomial.dot(matrix[row], y_transform)) }
        w1 = w.map do |element|
          Element.new(Polynomial::SIZE) { |i| Polynomial.decompose(element.unsafe_fetch(i), gamma2)[0].to_u32! }
        end
        challenge = MLDSA.hash(parameters.challenge_size, mu, MLDSA.encode_w1(parameters, w1))
        c = Polynomial.ntt!(Polynomial.sample_in_ball(challenge, parameters.tau))

        # What would tell about the key is not given away: another try.
        z = y
        rejected = false
        z.each_with_index do |element, index|
          Polynomial.add!(element, Polynomial.inverse_ntt!(Polynomial.multiply(c, @s1[index])))
          rejected |= Polynomial.exceeds?(element, parameters.gamma1 - parameters.beta)
        end
        next if rejected

        # w - c s2
        rest = w
        rest.each_with_index do |element, row|
          Polynomial.sub!(element, Polynomial.inverse_ntt!(Polynomial.multiply(c, @s2[row])))
          rejected |= low_bits_exceed?(element, gamma2 - parameters.beta)
        end
        next if rejected

        hints = Array(Slice(Bool)).new(parameters.rows)
        count = 0
        rest.each_with_index do |element, row|
          ct0 = Polynomial.inverse_ntt!(Polynomial.multiply(c, @t0[row]))
          rejected |= Polynomial.exceeds?(ct0, gamma2)
          # Whether adding c t0 changes the upper bits (algorithm 39)
          sum = Polynomial.add!(ct0, element)
          row_hints = Slice(Bool).new(Polynomial::SIZE) do |i|
            Polynomial.decompose(sum.unsafe_fetch(i), gamma2)[0] != Polynomial.decompose(element.unsafe_fetch(i), gamma2)[0]
          end
          count += row_hints.count(true)
          hints << row_hints
        end
        next if rejected || count > parameters.omega

        return encode(challenge, z, hints)
      end
    end

    # Whether the lower bits of a coefficient are *bound* or more, or -*bound*
    # or less. All are looked at.
    private def low_bits_exceed?(a : Element, bound : Int32) : Bool
      found = 0
      Polynomial::SIZE.times do |i|
        _, lower = Polynomial.decompose(a.unsafe_fetch(i), @parameters.gamma2)
        sign = lower >> 31
        magnitude = (lower ^ sign) &- sign
        found |= (bound &- 1 &- magnitude) >> 31
      end
      found != 0
    end

    # sigEncode (algorithm 26)
    private def encode(challenge : Bytes, z : Polynomial::Vector, hints : Array(Slice(Bool))) : Bytes
      parameters = @parameters
      signature = Bytes.new(parameters.signature_size)
      challenge.copy_to(signature)
      size = Polynomial.packed_size(parameters.z_bits)
      gamma1 = parameters.gamma1.to_u32
      z.each_with_index do |element, column|
        Polynomial.pack(element, parameters.z_bits, signature[parameters.challenge_size + column * size, size]) do |value|
          Polynomial.subtract_once(Q &+ gamma1 &- value)
        end
      end

      # Algorithm 20
      packed = signature + (parameters.challenge_size + parameters.columns * size)
      index = 0
      hints.each_with_index do |row_hints, row|
        row_hints.each_with_index do |hint, i|
          next unless hint
          packed[index] = i.to_u8
          index += 1
        end
        packed[parameters.omega + row] = index.to_u8
      end
      signature
    end
  end
end
