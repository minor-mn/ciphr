require "crypto/subtle"
require "./authentication_error"
require "./chunks"
require "./hkdf"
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
#
# ### Streams
#
# `#encrypt_stream` is not part of RFC 8439. It splits the plaintext into chunks,
# each encrypted with its own nonce (the STREAM construction), under a key that
# is bound to the stream's nonce, associated data and chunk size. `be64` is a
# 64-bit big-endian integer:
#
# ```text
# K_stream = HKDF-SHA256(key: K, salt: N, info: info, length: 32)
# info     = "ciphr ChaCha20Poly1305 stream" || be64(|AAD|) || AAD || be64(chunk_size)
# N_i      = 3 zero bytes || be64(i) || (0x01 for the last chunk, else 0x00)
# output   = C_0 || tag_0 || C_1 || tag_1 || ...
# ```
#
# Every chunk but the last holds exactly `chunk_size` bytes of plaintext and has
# no associated data of its own. The last one is empty only if the whole
# plaintext is.
class Ciphr::ChaCha20Poly1305
  KEY_SIZE   = 32
  NONCE_SIZE = 12
  TAG_SIZE   = 16

  # Nonce size for streams. Unlike `NONCE_SIZE`, it is large enough for random
  # nonces.
  STREAM_NONCE_SIZE = 24

  # Default plaintext size of the chunks in a stream.
  CHUNK_SIZE = 64 * 1024

  private STREAM_INFO = "ciphr ChaCha20Poly1305 stream"

  @key : Bytes

  # *key* must be 32 uniformly random bytes, not a password.
  def initialize(key : Bytes)
    raise ArgumentError.new("key must be #{KEY_SIZE} bytes") unless key.size == KEY_SIZE
    @key = key.dup
  end

  # Returns *size* bytes of the key stream of ChaCha20 alone (RFC 8439, section
  # 2.4) for *key* and the 12 bytes of *nonce*, from the block *counter* on.
  #
  # This is not for data: nothing is authenticated. QUIC protects the headers
  # of its packets with it (RFC 9001, section 5.4.4).
  def self.key_stream(key : Bytes, nonce : Bytes, counter : UInt32, size : Int32) : Bytes
    raise ArgumentError.new("key must be #{KEY_SIZE} bytes") unless key.size == KEY_SIZE
    raise ArgumentError.new("nonce must be #{NONCE_SIZE} bytes") unless nonce.size == NONCE_SIZE
    stream = Bytes.new(size)
    ChaCha20.new(key, nonce).xor(counter, stream, stream)
    stream
  end

  # Encrypts *plaintext* and returns the ciphertext and its 16-byte tag.
  #
  # *aad* is authenticated but not encrypted, and is needed to decrypt.
  def encrypt(nonce : Bytes, plaintext : Bytes, aad : Bytes = Bytes.empty) : {Bytes, Bytes}
    ciphertext = Bytes.new(plaintext.size)
    {ciphertext, seal(nonce, plaintext, aad, ciphertext)}
  end

  # :ditto:
  def encrypt(nonce : Bytes, plaintext, aad = Bytes.empty) : {Bytes, Bytes}
    encrypt(nonce, plaintext.to_slice, aad.to_slice)
  end

  # Verifies *tag* and returns the decrypted plaintext.
  #
  # Raises `AuthenticationError` without decrypting if the tag is invalid.
  def decrypt(nonce : Bytes, ciphertext : Bytes, tag : Bytes, aad : Bytes = Bytes.empty) : Bytes
    plaintext = Bytes.new(ciphertext.size)
    open(nonce, ciphertext, tag, aad, plaintext)
    plaintext
  end

  # :ditto:
  def decrypt(nonce : Bytes, ciphertext : Bytes, tag : Bytes, aad = Bytes.empty) : Bytes
    decrypt(nonce, ciphertext, tag, aad.to_slice)
  end

  # Encrypts everything from *input* to *output* in chunks, using constant
  # memory. *nonce* must be 24 bytes and may be random. It is not written to
  # *output*.
  #
  # *chunk_size* is needed to decrypt, like *nonce* and *aad*.
  def encrypt_stream(nonce : Bytes, input : IO, output : IO, aad = Bytes.empty, *, chunk_size : Int32 = CHUNK_SIZE) : Nil
    encrypt_chunks(nonce, input, output, aad.to_slice, chunk_size)
  end

  private def encrypt_chunks(nonce : Bytes, input : IO, output : IO, aad : Bytes, chunk_size : Int32) : Nil
    box = stream_box(nonce, aad, chunk_size)
    ciphertext = Bytes.new(chunk_size)

    Chunks.each(input, chunk_size, NONCE_SIZE) do |chunk, chunk_nonce|
      tag = box.seal(chunk_nonce, chunk, Bytes.empty, ciphertext[0, chunk.size])
      output.write(ciphertext[0, chunk.size])
      output.write(tag)
    end
  end

  # Decrypts everything from *input*, written by `#encrypt_stream`, to *output*
  # in chunks, using constant memory.
  #
  # Only authenticated plaintext is written, but earlier chunks have already
  # been written when a later one turns out to be modified or missing: on
  # `AuthenticationError`, discard the output.
  def decrypt_stream(nonce : Bytes, input : IO, output : IO, aad = Bytes.empty, *, chunk_size : Int32 = CHUNK_SIZE) : Nil
    decrypt_chunks(nonce, input, output, aad.to_slice, chunk_size)
  end

  private def decrypt_chunks(nonce : Bytes, input : IO, output : IO, aad : Bytes, chunk_size : Int32) : Nil
    box = stream_box(nonce, aad, chunk_size)
    plaintext = Bytes.new(chunk_size)

    Chunks.each(input, chunk_size + TAG_SIZE, NONCE_SIZE) do |chunk, chunk_nonce|
      size = chunk.size - TAG_SIZE
      raise AuthenticationError.new("stream is truncated") if size < 0

      box.open(chunk_nonce, chunk[0, size], chunk[size, TAG_SIZE], Bytes.empty, plaintext[0, size])
      output.write(plaintext[0, size])
    end
  end

  # Does not reveal the key.
  def inspect(io : IO) : Nil
    to_s(io)
  end

  # Encrypts into *ciphertext* and returns the tag.
  protected def seal(nonce : Bytes, plaintext : Bytes, aad : Bytes, ciphertext : Bytes) : Bytes
    cipher = cipher(nonce)
    cipher.xor(1_u32, plaintext, ciphertext)
    authenticate(cipher, ciphertext, aad)
  end

  # Verifies *tag*, then decrypts into *plaintext*.
  protected def open(nonce : Bytes, ciphertext : Bytes, tag : Bytes, aad : Bytes, plaintext : Bytes) : Nil
    cipher = cipher(nonce)
    expected = authenticate(cipher, ciphertext, aad)
    unless tag.size == TAG_SIZE && Crypto::Subtle.constant_time_compare(expected, tag)
      raise AuthenticationError.new("authentication failed")
    end
    cipher.xor(1_u32, ciphertext, plaintext)
  end

  # Returns an instance with the key for one stream.
  private def stream_box(nonce : Bytes, aad : Bytes, chunk_size : Int32) : ChaCha20Poly1305
    unless nonce.size == STREAM_NONCE_SIZE
      raise ArgumentError.new("stream nonce must be #{STREAM_NONCE_SIZE} bytes")
    end
    unless 0 < chunk_size <= Int32::MAX - TAG_SIZE
      raise ArgumentError.new("chunk_size is out of range")
    end

    info = IO::Memory.new
    info << STREAM_INFO
    info.write(Chunks.be64(aad.size))
    info.write(aad)
    info.write(Chunks.be64(chunk_size))
    ChaCha20Poly1305.new(HKDF.derive(Algorithm::SHA256, @key, KEY_SIZE, salt: nonce, info: info.to_slice))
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
