require "./private_key"

module Ciphr
  {% for set in [{44, "2", 1312, 2420}, {65, "3", 1952, 3309}, {87, "5", 2592, 4627}] %}
    {% number = set[0] %}
    # ML-DSA-{{ number }} (FIPS 204), signatures that are expected to withstand
    # quantum computers, of the security category {{ set[1].id }}.
    module MLDSA{{ number }}
      # Sizes in bytes.
      PUBLIC_KEY_SIZE = {{ set[2] }}
      SIGNATURE_SIZE  = {{ set[3] }}

      # An ML-DSA-{{ number }} public key.
      #
      # ```
      # key = Ciphr::MLDSA{{ number }}::PublicKey.new(bytes) # raises Ciphr::MLDSA::InvalidPublicKey
      # key.verify(message, signature)                # => true or false
      # ```
      class PublicKey < MLDSA::PublicKey
        # Loads a public key from its {{ set[2] }} bytes.
        #
        # Raises `MLDSA::InvalidPublicKey` for another size.
        def initialize(bytes : Bytes)
          super(MLDSA::MLDSA{{ number }}, bytes)
        end
      end

      # An ML-DSA-{{ number }} private key.
      #
      # ```
      # key = Ciphr::MLDSA{{ number }}::PrivateKey.generate
      # signature = key.sign(message)             # => {{ set[3] }} bytes
      # key.public_key.verify(message, signature) # => true
      # ```
      class PrivateKey < MLDSA::PrivateKey
        # The public key that belongs to this key.
        getter public_key : PublicKey { PublicKey.new(@public_bytes) }

        # Generates a random private key.
        def self.generate : PrivateKey
          new(Random::Secure.random_bytes(SEED_SIZE))
        end

        # Loads a private key from its seed of 32 random bytes.
        def initialize(seed : Bytes)
          super(MLDSA::MLDSA{{ number }}, seed)
        end
      end
    end
  {% end %}
end
