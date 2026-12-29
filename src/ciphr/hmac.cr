require "./algorithm"

# Computes Hash-based Message Authentication Codes (HMAC, RFC 2104).
#
# ```
# Ciphr::HMAC.hexdigest(Ciphr::Algorithm::SHA256, "key", "data")
# Ciphr::HMAC.digest(Ciphr::Digest::SHA1.new, "key", "data")
# Ciphr::HMAC.digest(some_digest, 64, "key", "data") # any ::Digest + block size
# ```
module Ciphr::HMAC
  # Returns the HMAC of *data* using the secret *key*.
  def self.digest(algorithm : Algorithm, key, data) : Bytes
    digest(algorithm.new_digest, key, data)
  end

  # :ditto:
  #
  # *hash* is reset before use and left in a finished state.
  def self.digest(hash : Digest::Base, key, data) : Bytes
    digest(hash, hash.block_size, key, data)
  end

  # :ditto:
  #
  # Works with any `::Digest` implementation. *block_size* is the input block
  # size of *hash* in bytes (64 for MD5, SHA-1 and SHA-256, 128 for SHA-384 and
  # SHA-512).
  def self.digest(hash : ::Digest, block_size : Int32, key : Bytes, data : Bytes) : Bytes
    hash.reset
    block = Bytes.new(block_size)
    if key.size > block_size
      hash.update(key).final(block[0, hash.digest_size])
      hash.reset
    else
      key.copy_to(block)
    end

    block.map! { |byte| byte ^ 0x36_u8 }
    inner = hash.update(block).update(data).final
    hash.reset

    block.map! { |byte| byte ^ (0x36_u8 ^ 0x5c_u8) }
    hash.update(block).update(inner).final
  end

  # :ditto:
  def self.digest(hash : ::Digest, block_size : Int32, key, data) : Bytes
    digest(hash, block_size, key.to_slice, data.to_slice)
  end

  # Returns the HMAC of *data* using the secret *key* as a hexadecimal string.
  def self.hexdigest(algorithm : Algorithm, key, data) : String
    digest(algorithm, key, data).hexstring
  end

  # :ditto:
  def self.hexdigest(hash : Digest::Base, key, data) : String
    digest(hash, key, data).hexstring
  end

  # :ditto:
  def self.hexdigest(hash : ::Digest, block_size : Int32, key, data) : String
    digest(hash, block_size, key, data).hexstring
  end
end
