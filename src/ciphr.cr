require "./ciphr/digest/*"
require "./ciphr/aes128_gcm"
require "./ciphr/aes256_gcm"
require "./ciphr/algorithm"
require "./ciphr/ed25519/*"
require "./ciphr/hkdf"
require "./ciphr/hmac"
require "./ciphr/mldsa/*"
require "./ciphr/mlkem768/*"
require "./ciphr/openssh_chacha20_poly1305"
require "./ciphr/p256/*"
require "./ciphr/p384/*"
require "./ciphr/chacha20_poly1305"
require "./ciphr/twofish_turbo_shake"
require "./ciphr/rsa/*"
require "./ciphr/x25519/*"

module Ciphr
  # Read from shard.yml at compile time.
  VERSION = {{ read_file("#{__DIR__}/../shard.yml").lines.find(&.starts_with?("version:")).split(":")[1].strip }}
end
