require "crypto/subtle"
require "./authentication_error"
require "./digest/turbo_shake"
require "./twofish"

module Ciphr
  # Authenticated encryption with Twofish-256-CTR and TurboSHAKE256
  # (encrypt-then-MAC).
  #
  # A nonce must never be used twice with the same key; random nonces
  # (`Random::Secure.random_bytes(24)`) are fine.
  #
  # ```
  # box = Ciphr::TwofishTurboSHAKE.new(key)
  # ciphertext, tag = box.encrypt(nonce, plaintext, aad)
  # box.decrypt(nonce, ciphertext, tag, aad) # raises AuthenticationError if invalid
  # ```
  #
  # ### Construction
  #
  # `be64` is a 64-bit big-endian integer and `T(M, D, L)` is TurboSHAKE256.
  #
  # ```text
  # K_enc || K_mac = T(K || N, 0x01, 64)
  # C              = Twofish-CTR(K_enc, P), with a 128-bit big-endian counter from 0
  # tag            = T(K_mac || N || be64(|AAD|) || AAD || be64(|C|) || C, 0x02, 32)
  # ```
  #
  # Streams are split into chunks, each encrypted as above with its own nonce
  # (the STREAM construction), under a key that is bound to the stream's nonce,
  # associated data and chunk size:
  #
  # ```text
  # K_stream = T(K || N || be64(|AAD|) || AAD || be64(chunk_size), 0x03, 32)
  # N_i      = 15 zero bytes || be64(i) || (0x01 for the last chunk, else 0x00)
  # output   = C_0 || tag_0 || C_1 || tag_1 || ...
  # ```
  #
  # Every chunk but the last holds exactly `chunk_size` bytes of plaintext. The
  # last one is empty only if the whole plaintext is.
  class TwofishTurboSHAKE
    KEY_SIZE   = 32
    NONCE_SIZE = 24
    TAG_SIZE   = 32

    # Default plaintext size of the chunks in a stream.
    CHUNK_SIZE = 64 * 1024

    private KDF_DOMAIN    = 0x01_u8
    private MAC_DOMAIN    = 0x02_u8
    private STREAM_DOMAIN = 0x03_u8

    @key : Bytes

    # *key* must be 32 uniformly random bytes, not a password.
    def initialize(key : Bytes)
      raise ArgumentError.new("key must be #{KEY_SIZE} bytes") unless key.size == KEY_SIZE
      @key = key.dup
    end

    # Encrypts *plaintext* and returns the ciphertext and its 32-byte tag.
    #
    # *aad* is authenticated but not encrypted, and is needed to decrypt.
    def encrypt(nonce : Bytes, plaintext, aad = Bytes.empty) : {Bytes, Bytes}
      check_nonce(nonce)
      plaintext = plaintext.to_slice
      ciphertext = Bytes.new(plaintext.size)
      tag = Bytes.new(TAG_SIZE)
      seal(nonce, plaintext, aad.to_slice, ciphertext, tag)
      {ciphertext, tag}
    end

    # Verifies *tag* and returns the decrypted plaintext.
    #
    # Raises `AuthenticationError` without decrypting if the tag is invalid.
    def decrypt(nonce : Bytes, ciphertext : Bytes, tag : Bytes, aad = Bytes.empty) : Bytes
      check_nonce(nonce)
      plaintext = Bytes.new(ciphertext.size)
      open(nonce, ciphertext, tag, aad.to_slice, plaintext)
      plaintext
    end

    # Encrypts everything from *input* to *output* in chunks, using constant
    # memory. The nonce is not written to *output*.
    #
    # *chunk_size* is needed to decrypt, like *nonce* and *aad*.
    def encrypt_stream(nonce : Bytes, input : IO, output : IO, aad = Bytes.empty, *, chunk_size : Int32 = CHUNK_SIZE) : Nil
      box = stream_box(nonce, aad.to_slice, chunk_size)
      ciphertext = Bytes.new(chunk_size)
      tag = Bytes.new(TAG_SIZE)

      each_chunk(input, chunk_size) do |chunk, chunk_nonce|
        box.seal(chunk_nonce, chunk, Bytes.empty, ciphertext[0, chunk.size], tag)
        output.write(ciphertext[0, chunk.size])
        output.write(tag)
      end
    end

    # Decrypts everything from *input*, written by `#encrypt_stream`, to
    # *output* in chunks, using constant memory.
    #
    # Only authenticated plaintext is written, but earlier chunks have already
    # been written when a later one turns out to be modified or missing: on
    # `AuthenticationError`, discard the output.
    def decrypt_stream(nonce : Bytes, input : IO, output : IO, aad = Bytes.empty, *, chunk_size : Int32 = CHUNK_SIZE) : Nil
      box = stream_box(nonce, aad.to_slice, chunk_size)
      plaintext = Bytes.new(chunk_size)

      each_chunk(input, chunk_size + TAG_SIZE) do |chunk, chunk_nonce|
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

    # Encrypts into *ciphertext* and *tag*.
    protected def seal(nonce : Bytes, plaintext : Bytes, aad : Bytes, ciphertext : Bytes, tag : Bytes) : Nil
      encryption_key, mac_key = derive_keys(nonce)
      cipher = uninitialized TwofishCipher
      cipher.setup(encryption_key)
      cipher.ctr(plaintext, ciphertext)
      authenticate(mac_key, nonce, aad, ciphertext, tag)
    end

    # Verifies *tag*, then decrypts into *plaintext*.
    protected def open(nonce : Bytes, ciphertext : Bytes, tag : Bytes, aad : Bytes, plaintext : Bytes) : Nil
      encryption_key, mac_key = derive_keys(nonce)
      expected = Bytes.new(TAG_SIZE)
      authenticate(mac_key, nonce, aad, ciphertext, expected)

      unless tag.size == TAG_SIZE && Crypto::Subtle.constant_time_compare(expected, tag)
        raise AuthenticationError.new("authentication failed")
      end
      cipher = uninitialized TwofishCipher
      cipher.setup(encryption_key)
      cipher.ctr(ciphertext, plaintext)
    end

    private def derive_keys(nonce : Bytes) : {Bytes, Bytes}
      keys = Digest::TurboSHAKE256.new(domain: KDF_DOMAIN, digest_size: 64)
        .update(@key).update(nonce).final
      {keys[0, 32], keys[32, 32]}
    end

    private def authenticate(mac_key : Bytes, nonce : Bytes, aad : Bytes, ciphertext : Bytes, tag : Bytes) : Nil
      Digest::TurboSHAKE256.new(domain: MAC_DOMAIN, digest_size: TAG_SIZE)
        .update(mac_key).update(nonce)
        .update(be64(aad.size)).update(aad)
        .update(be64(ciphertext.size)).update(ciphertext)
        .final(tag)
    end

    # Returns an instance with the key for one stream.
    private def stream_box(nonce : Bytes, aad : Bytes, chunk_size : Int32) : TwofishTurboSHAKE
      check_nonce(nonce)
      unless 0 < chunk_size <= Int32::MAX - TAG_SIZE
        raise ArgumentError.new("chunk_size is out of range")
      end

      TwofishTurboSHAKE.new(
        Digest::TurboSHAKE256.new(domain: STREAM_DOMAIN, digest_size: KEY_SIZE)
          .update(@key).update(nonce)
          .update(be64(aad.size)).update(aad)
          .update(be64(chunk_size))
          .final)
    end

    # Yields each *size*-byte chunk of *input* with its nonce. The last chunk
    # may be shorter; an empty input is a single empty chunk.
    private def each_chunk(input : IO, size : Int32, & : Bytes, Bytes ->) : Nil
      current = Bytes.new(size)
      following = Bytes.new(size)
      nonce = Bytes.new(NONCE_SIZE)
      index = 0_u64

      count = read_chunk(input, current)
      loop do
        # Read ahead to tell whether this is the last chunk.
        following_count = count == size ? read_chunk(input, following) : 0
        last = following_count == 0

        IO::ByteFormat::BigEndian.encode(index, nonce[15, 8])
        nonce[23] = last ? 1_u8 : 0_u8
        yield current[0, count], nonce
        break if last

        current, following = following, current
        count = following_count
        index += 1
      end
    end

    # Fills *buffer* as far as possible and returns the number of bytes read.
    private def read_chunk(input : IO, buffer : Bytes) : Int32
      count = 0
      while count < buffer.size
        read = input.read(buffer + count)
        break if read == 0
        count += read
      end
      count
    end

    private def check_nonce(nonce : Bytes) : Nil
      raise ArgumentError.new("nonce must be #{NONCE_SIZE} bytes") unless nonce.size == NONCE_SIZE
    end

    private def be64(value : Int32) : Bytes
      bytes = Bytes.new(8)
      IO::ByteFormat::BigEndian.encode(value.to_u64, bytes)
      bytes
    end
  end
end
