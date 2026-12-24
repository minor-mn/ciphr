require "crypto/subtle"
require "./authentication_error"
require "./chacha20_poly1305/*"

# The SSH cipher `chacha20-poly1305@openssh.com`.
#
# It encrypts the 4-byte length of a packet with a key of its own, so that the
# receiver can decrypt it before the rest arrives. The sequence number of the
# packet is the nonce: it must never repeat with the same key.
#
# ```
# box = Ciphr::OpenSSHChaCha20Poly1305.new(key)
# data = box.encrypt(sequence, packet) # packet starts with its length
#
# length = box.decrypt_length(sequence, data[0, 4])
# box.decrypt(sequence, data[0, 4 + length], tag) # => the packet after its length
# ```
class Ciphr::OpenSSHChaCha20Poly1305
  KEY_SIZE = 64
  TAG_SIZE = 16

  private LENGTH_SIZE = 4

  @key : Bytes
  @length_key : Bytes

  # *key* must be 64 uniformly random bytes.
  def initialize(key : Bytes)
    raise ArgumentError.new("key must be #{KEY_SIZE} bytes") unless key.size == KEY_SIZE
    @key = key[0, 32].dup
    @length_key = key[32, 32].dup
  end

  # Encrypts a *packet*, which starts with its 4-byte length. Returns it with
  # the 16-byte tag appended.
  def encrypt(sequence : UInt32, packet : Bytes) : Bytes
    raise ArgumentError.new("packet is too short") if packet.size < LENGTH_SIZE
    result = Bytes.new(packet.size + TAG_SIZE)
    data = result[0, packet.size]

    cipher(@length_key, sequence).xor(0_u32, packet[0, LENGTH_SIZE], data)
    cipher = cipher(@key, sequence)
    cipher.xor(1_u32, packet + LENGTH_SIZE, data + LENGTH_SIZE)
    authenticate(cipher, data, result + packet.size)
    result
  end

  # Decrypts the length of a packet. It is not authenticated yet: only use it to
  # receive the packet, and limit it.
  def decrypt_length(sequence : UInt32, encrypted_length : Bytes) : UInt32
    length = Bytes.new(LENGTH_SIZE)
    cipher(@length_key, sequence).xor(0_u32, encrypted_length[0, LENGTH_SIZE], length)
    IO::ByteFormat::BigEndian.decode(UInt32, length)
  end

  # Verifies *tag* and decrypts *data*, which starts with the encrypted length.
  # Returns what follows the length.
  #
  # Raises `AuthenticationError` without decrypting if the tag is invalid.
  def decrypt(sequence : UInt32, data : Bytes, tag : Bytes) : Bytes
    cipher = cipher(@key, sequence)
    expected = Bytes.new(TAG_SIZE)
    authenticate(cipher, data, expected)
    unless data.size >= LENGTH_SIZE && tag.size == TAG_SIZE && Crypto::Subtle.constant_time_compare(expected, tag)
      raise AuthenticationError.new("authentication failed")
    end

    data += LENGTH_SIZE
    result = Bytes.new(data.size)
    cipher.xor(1_u32, data, result)
    result
  end

  # Does not reveal the key.
  def inspect(io : IO) : Nil
    to_s(io)
  end

  # The original ChaCha20 has a 64-bit counter and a 64-bit nonce. Its upper
  # counter word, always 0 here, is the first word of the nonce of RFC 8439.
  private def cipher(key : Bytes, sequence : UInt32) : ChaCha20Poly1305::ChaCha20
    nonce = StaticArray(UInt8, 12).new(0_u8)
    IO::ByteFormat::BigEndian.encode(sequence, nonce.to_slice[8, 4])
    ChaCha20Poly1305::ChaCha20.new(key, nonce.to_slice)
  end

  private def authenticate(cipher : ChaCha20Poly1305::ChaCha20, data : Bytes, tag : Bytes) : Nil
    one_time_key = uninitialized UInt8[32]
    cipher.block(0_u32, one_time_key.to_slice)
    poly1305 = ChaCha20Poly1305::Poly1305.new(one_time_key.to_slice)
    poly1305.update_last(data)
    poly1305.final(tag)
  end
end
