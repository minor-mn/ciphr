require "./spec_helper"
# The standard library digests are backed by LibCrypto; used as the reference.
require "digest/md5"
require "digest/sha1"
require "digest/sha256"
require "digest/sha512"
require "openssl/digest"

private def bytes(size)
  Bytes.new(size) { |i| (i * 131 + 7).to_u8! }
end

describe Ciphr::Digest do
  it "hashes known vectors" do
    Ciphr::Digest::MD5.hexdigest("abc").should eq("900150983cd24fb0d6963f7d28e17f72")
    Ciphr::Digest::SHA1.hexdigest("abc").should eq("a9993e364706816aba3e25717850c26c9cd0d89d")
    Ciphr::Digest::SHA256.hexdigest("abc").should eq(
      "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")
    Ciphr::Digest::SHA512.hexdigest("abc").should eq(
      "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a" \
      "2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f")
    Ciphr::Digest::SHA256.hexdigest("").should eq(
      "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855")
  end

  it "can duplicate the digest of any algorithm" do
    Ciphr::Algorithm.each do |algorithm|
      digest = algorithm.new_digest.update("ab")
      copy = digest.dup
      digest.update("other")
      copy.class.should eq(digest.class)
      copy.update("c").final.should eq(algorithm.new_digest.update("abc").final)
      digest.final.should eq(algorithm.new_digest.update("abother").final)
    end
  end

  it "SHA384 matches LibCrypto" do
    0.upto(300) do |size|
      data = bytes(size)
      Ciphr::Digest::SHA384.digest(data).should eq(OpenSSL::Digest.new("SHA384").update(data).final)
    end
  end

  it "SHA384 can be reused after reset and duplicated mid-stream" do
    expected = "cb00753f45a35e8bb5a03d699ac65007272c32ab0eded1631a8b605a43ff5bed" \
               "8086072ba1e7cc2358baeca134c825a7"
    digest = Ciphr::Digest::SHA384.new
    digest.update("something else").final
    digest.reset
    digest.update("ab")
    copy = digest.dup
    digest.update("other")
    copy.update("c").final.hexstring.should eq(expected)
    digest.reset.update("abc").final.hexstring.should eq(expected)
  end

  {% for name in %w(MD5 SHA1 SHA256 SHA512) %}
    it "{{ name.id }} matches LibCrypto for every length around block boundaries" do
      0.upto(300) do |size|
        data = bytes(size)
        Ciphr::Digest::{{ name.id }}.digest(data).should eq(::Digest::{{ name.id }}.digest(data))
      end
    end

    it "{{ name.id }} matches LibCrypto when fed in uneven chunks" do
      data = bytes(5000)
      digest = Ciphr::Digest::{{ name.id }}.new
      offset = 0
      step = 1
      while offset < data.size
        count = Math.min(step, data.size - offset)
        digest.update(data[offset, count])
        offset += count
        step = step * 3 % 211 + 1
      end
      digest.final.should eq(::Digest::{{ name.id }}.digest(data))
    end

    it "{{ name.id }} can be reused after reset" do
      digest = Ciphr::Digest::{{ name.id }}.new
      digest.update("something else").final
      digest.reset
      digest.update("abc").final.should eq(::Digest::{{ name.id }}.digest("abc"))
    end

    it "{{ name.id }} can be duplicated mid-stream" do
      digest = Ciphr::Digest::{{ name.id }}.new.update("ab")
      copy = digest.dup
      copy.update("c")
      digest.update("other")
      copy.final.should eq(::Digest::{{ name.id }}.digest("abc"))
    end
  {% end %}
end
