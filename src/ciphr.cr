require "./ciphr/digest/*"
require "./ciphr/algorithm"
require "./ciphr/hmac"
require "./ciphr/p256/*"
require "./ciphr/twofish_turbo_shake"

module Ciphr
  # Read from shard.yml at compile time.
  VERSION = {{ read_file("#{__DIR__}/../shard.yml").lines.find(&.starts_with?("version:")).split(":")[1].strip }}
end
