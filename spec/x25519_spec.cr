require "./spec_helper"

private def x25519(k : String, u : String)
  Ciphr::X25519::PrivateKey.new(k.hexbytes).shared_secret(u.hexbytes).hexstring
end

describe Ciphr::X25519::PrivateKey do
  it "matches the RFC 7748 section 5.2 vectors" do
    x25519("a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4",
      "e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c")
      .should eq("c3da55379de9c6908e94ea4df28d084f32eccf03491c71f754b4075577a28552")
    # This u has its top bit set, which must be ignored.
    x25519("4b66e9d4d1b4673c5ad22691957d6af5c11b6421e0ea01d42ca4169e7918ba0d",
      "e5210f12786811d3f4b7959d0538ae2c31dbe7106fc03c3efc4cd549c715a493")
      .should eq("95cbde9476e8907d7aade45cb4b873f88b595a68799fa152e6f8f7647aac7957")
  end

  it "matches the RFC 7748 iterated vectors" do
    k = u = "0900000000000000000000000000000000000000000000000000000000000000"
    1000.times do |i|
      k, u = x25519(k, u), k
      k.should eq("422c8e7a6227d7bca1350b3e2bb7279f7897b87bb6854b783c60e80311ae3079") if i == 0
    end
    k.should eq("684cf59ba83309552800ef566f2f4d3c1c3887c49360e3875f2eb94d99532c51")
  end

  it "matches the RFC 7748 section 6.1 Diffie-Hellman vectors" do
    alice = Ciphr::X25519::PrivateKey.new("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a".hexbytes)
    bob = Ciphr::X25519::PrivateKey.new("5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb".hexbytes)

    alice.public_key.hexstring.should eq("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a")
    bob.public_key.hexstring.should eq("de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f")

    secret = "4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742"
    alice.shared_secret(bob.public_key).hexstring.should eq(secret)
    bob.shared_secret(alice.public_key).hexstring.should eq(secret)
  end

  it "generates keys that agree" do
    a = Ciphr::X25519::PrivateKey.generate
    b = Ciphr::X25519::PrivateKey.generate
    a.public_key.should_not eq(b.public_key)
    a.shared_secret(b.public_key).should eq(b.shared_secret(a.public_key))
  end

  it "reduces public keys that are not below p" do
    key = Ciphr::X25519::PrivateKey.generate
    # p + 9 is the base point.
    base = "f6ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"
    key.shared_secret(base.hexbytes).should eq(key.public_key)
  end

  it "rejects low-order points" do
    low_order = [
      "0000000000000000000000000000000000000000000000000000000000000000", # 0
      "0100000000000000000000000000000000000000000000000000000000000000", # 1
      "e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800", # order 8
      "5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f1157", # order 8
      "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f", # p - 1
      "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f", # p
      "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f", # p + 1
    ]
    key = Ciphr::X25519::PrivateKey.generate
    low_order.each do |point|
      expect_raises(Ciphr::X25519::InvalidPublicKey, "low-order") { key.shared_secret(point.hexbytes) }

      # The same point with the ignored top bit set.
      bytes = point.hexbytes
      bytes[31] |= 0x80
      expect_raises(Ciphr::X25519::InvalidPublicKey, "low-order") { key.shared_secret(bytes) }
    end
  end

  it "rejects keys of the wrong size" do
    [0, 31, 33].each do |size|
      expect_raises(ArgumentError, "32 bytes") { Ciphr::X25519::PrivateKey.new(Bytes.new(size)) }
      expect_raises(Ciphr::X25519::InvalidPublicKey, "32 bytes") do
        Ciphr::X25519::PrivateKey.generate.shared_secret(Bytes.new(size, 9_u8))
      end
    end
  end

  it "exports the key but does not show it in inspect" do
    bytes = Bytes.new(32) { |i| (i + 100).to_u8 }
    key = Ciphr::X25519::PrivateKey.new(bytes)
    key.to_slice.should eq(bytes)
    key.inspect.should eq(key.to_s)
    key.pretty_inspect.should eq(key.to_s)
  end
end
