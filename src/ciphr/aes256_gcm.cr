require "./aes_gcm"

# Authenticated encryption with AES-256 in Galois/Counter Mode (NIST SP
# 800-38D), with 96-bit nonces and 128-bit tags.
#
# Needs a CPU with AES and carry-less multiplication instructions, see
# `.supported?`. There is no fallback in software.
#
# A nonce must never be used twice with the same key: that reveals the XOR of
# the plaintexts and allows forgeries. The nonce is short, so prefer a counter
# over random nonces unless the key encrypts few messages.
#
# ```
# box = Ciphr::AES256GCM.new(key)
# ciphertext, tag = box.encrypt(nonce, plaintext, aad)
# box.decrypt(nonce, ciphertext, tag, aad) # raises AuthenticationError if invalid
# ```
class Ciphr::AES256GCM < Ciphr::AESGCM
  KEY_SIZE = 32

  # *key* must be 32 uniformly random bytes, not a password.
  #
  # Raises `NotImplementedError` unless `.supported?`.
  def initialize(key : Bytes)
    super(key, KEY_SIZE)
  end
end
