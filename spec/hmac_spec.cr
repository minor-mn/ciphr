require "./spec_helper"
# LibCrypto-backed reference implementation.
require "openssl/hmac"
require "digest/sha256"

private def bytes(size)
  Bytes.new(size) { |i| (i * 197 + 3).to_u8! }
end

describe Ciphr::HMAC do
  it "matches RFC 2202 / RFC 4231 test case 1" do
    key = Bytes.new(20, 0x0b_u8)
    Ciphr::HMAC.hexdigest(:sha1, key, "Hi There").should eq(
      "b617318655057264e28bc0b6fb378c8ef146be00")
    Ciphr::HMAC.hexdigest(:sha256, key, "Hi There").should eq(
      "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7")
    Ciphr::HMAC.hexdigest(:sha512, key, "Hi There").should eq(
      "87aa7cdea5ef619d4ff0b4241a1d6cb02379f4e2ce4ec2787ad0b30545e17cde" \
      "daa833b7d6b8a702038b274eaea3f4e4be9d914eeb61f1702e696c203a126854")
    Ciphr::HMAC.hexdigest(:md5, Bytes.new(16, 0x0b_u8), "Hi There").should eq(
      "9294727a3638bb1c13f48ef8158bfc9d")
  end

  it "matches RFC 4231 test case 2" do
    Ciphr::HMAC.hexdigest(:sha256, "Jefe", "what do ya want for nothing?").should eq(
      "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843")
  end

  {% for name in %w(MD5 SHA1 SHA256 SHA384 SHA512) %}
    it "{{ name.id }} matches LibCrypto for key sizes below, at and above the block size" do
      [0, 1, 20, 63, 64, 65, 127, 128, 129, 300].each do |key_size|
        [0, 1, 55, 64, 111, 128, 1000].each do |data_size|
          key = bytes(key_size)
          data = bytes(data_size)
          Ciphr::HMAC.digest(Ciphr::Algorithm::{{ name.id }}, key, data).should eq(
            OpenSSL::HMAC.digest(OpenSSL::Algorithm::{{ name.id }}, key, data))
        end
      end
    end
  {% end %}

  it "accepts a digest instance" do
    Ciphr::HMAC.hexdigest(Ciphr::Digest::SHA256.new, "key", "data").should eq(
      OpenSSL::HMAC.hexdigest(:sha256, "key", "data"))
  end

  it "accepts any ::Digest with an explicit block size" do
    Ciphr::HMAC.hexdigest(::Digest::SHA256.new, 64, "key", "data").should eq(
      OpenSSL::HMAC.hexdigest(:sha256, "key", "data"))
  end
end
