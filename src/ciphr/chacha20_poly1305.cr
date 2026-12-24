require "crypto/subtle"
require "./authentication_error"
require "./chacha20_poly1305/*"

# Authenticated encryption with ChaCha20 and Poly1305 (AEAD_CHACHA20_POLY1305,
# RFC 8439).
#
# A nonce must never be used twice with the same key: that reveals the XOR of
# the plaintexts and allows forgeries. The nonce is short, so prefer a counter
# over random nonces unless the key encrypts few messages.
#
# ```
# box = Ciphr::ChaCha20Poly1305.new(key)
# ciphertext, tag = box.encrypt(nonce, plaintext, aad)
# box.decrypt(nonce, ciphertext, tag, aad) # raises AuthenticationError if invalid
# ```
class Ciphr::ChaCha20Poly1305
  KEY_SIZE   = 32
  NONCE_SIZE = 12
  TAG_SIZE   = 16

  @key : Bytes

  # *key* must be 32 uniformly random bytes, not a password.
  def initialize(key : Bytes)
    raise ArgumentError.new("key must be #{KEY_SIZE} bytes") unless key.size == KEY_SIZE
    @key = key.dup
  end

  # Encrypts *plaintext* and returns the ciphertext and its 16-byte tag.
  #
  # *aad* is authenticated but not encrypted, and is needed to decrypt.
  def encrypt(nonce : Bytes, plaintext, aad = Bytes.empty) : {Bytes, Bytes}
    cipher = cipher(nonce)
    plaintext = plaintext.to_slice
    ciphertext = Bytes.new(plaintext.size)
    cipher.xor(1_u32, plaintext, ciphertext)
    {ciphertext, authenticate(cipher, ciphertext, aad.to_slice)}
  end

  # Verifies *tag* and returns the decrypted plaintext.
  #
  # Raises `AuthenticationError` without decrypting if the tag is invalid.
  def decrypt(nonce : Bytes, ciphertext : Bytes, tag : Bytes, aad = Bytes.empty) : Bytes
    cipher = cipher(nonce)
    expected = authenticate(cipher, ciphertext, aad.to_slice)
    unless tag.size == TAG_SIZE && Crypto::Subtle.constant_time_compare(expected, tag)
      raise AuthenticationError.new("authentication failed")
    end

    plaintext = Bytes.new(ciphertext.size)
    cipher.xor(1_u32, ciphertext, plaintext)
    plaintext
  end

  # Does not reveal the key.
  def inspect(io : IO) : Nil
    to_s(io)
  end

  private def cipher(nonce : Bytes) : ChaCha20
    raise ArgumentError.new("nonce must be #{NONCE_SIZE} bytes") unless nonce.size == NONCE_SIZE
    ChaCha20.new(@key, nonce)
  end

  private def authenticate(cipher : ChaCha20, ciphertext : Bytes, aad : Bytes) : Bytes
    # Block 0 of the key stream is the one-time key.
    one_time_key = Bytes.new(32)
    cipher.block(0_u32, one_time_key)

    poly1305 = Poly1305.new(one_time_key)
    poly1305.update(aad)
    poly1305.update(ciphertext)
    poly1305.process(aad.size.to_u64, ciphertext.size.to_u64)

    tag = Bytes.new(TAG_SIZE)
    poly1305.final(tag)
    tag
  end
end
