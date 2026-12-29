require "./hmac"

# Derives keys from a secret with the HMAC-based key derivation function (HKDF,
# RFC 5869).
#
# The secret must be hard to guess, like the result of a key agreement. It is not
# suitable for passwords.
#
# ```
# Ciphr::HKDF.derive(:sha256, secret, 32, salt: salt, info: "my app v1") # => Bytes
#
# # Several keys from one secret
# key = Ciphr::HKDF.extract(:sha256, salt, secret)
# Ciphr::HKDF.expand(:sha256, key, "client", 32)
# Ciphr::HKDF.expand(:sha256, key, "server", 32)
# ```
module Ciphr::HKDF
  # Extracts and expands in one step. Returns *size* bytes.
  def self.derive(algorithm : Algorithm, secret, size : Int, *, salt = Bytes.empty, info = Bytes.empty) : Bytes
    expand(algorithm, extract(algorithm, salt, secret), info, size)
  end

  # Returns a pseudorandom key for `.expand`, as long as the hash. *salt* is
  # optional: pass `Bytes.empty` without one.
  def self.extract(algorithm : Algorithm, salt, secret) : Bytes
    HMAC.digest(algorithm, salt, secret)
  end

  # Returns *size* bytes, at most 255 times the size of the hash. Each *info*
  # gives an independent result.
  def self.expand(algorithm : Algorithm, key : Bytes, info : Bytes, size : Int) : Bytes
    hash = algorithm.new_digest
    unless 0 <= size <= 255 * hash.digest_size
      raise ArgumentError.new("size must be 0 to #{255 * hash.digest_size}")
    end

    result = Bytes.new(size)
    rest = result
    block = Bytes.empty
    counter = 0_u8
    until rest.empty?
      counter += 1
      input = IO::Memory.new
      input.write(block)
      input.write(info)
      input.write_byte(counter)
      block = HMAC.digest(hash, key, input.to_slice)
      count = Math.min(block.size, rest.size)
      block[0, count].copy_to(rest)
      rest += count
    end
    result
  end

  # :ditto:
  def self.expand(algorithm : Algorithm, key, info, size : Int) : Bytes
    expand(algorithm, key.to_slice, info.to_slice, size)
  end
end
