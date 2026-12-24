require "./spec_helper"
require "big"

# RFC 8032, section 7.1: tests 1 to 3
private VECTORS = {
  {
    "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a", "",
    "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b",
  },
  {
    "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c", "72",
    "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00",
  },
  {
    "fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025", "af82",
    "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a",
  },
}

private ED25519_ORDER = BigInt.new("7237005577332262213973186563042994240857116359379907606001950938285454250989")

private def ed25519_key
  Ciphr::Ed25519::PublicKey.new(VECTORS[2][0].hexbytes)
end

describe Ciphr::Ed25519::PublicKey do
  it "verifies the signatures of RFC 8032" do
    VECTORS.each do |key, message, signature|
      Ciphr::Ed25519::PublicKey.new(key.hexbytes).verify(message.hexbytes, signature.hexbytes).should be_true
    end
  end

  it "rejects a modified message or signature" do
    _, message, signature = VECTORS[2]
    ed25519_key.verify("other", signature.hexbytes).should be_false
    64.times do |i|
      modified = signature.hexbytes
      modified[i] ^= 1
      ed25519_key.verify(message.hexbytes, modified).should be_false
    end
  end

  it "rejects signatures of the wrong size" do
    _, message, signature = VECTORS[2]
    ed25519_key.verify(message.hexbytes, signature.hexbytes[0, 63]).should be_false
    ed25519_key.verify(message.hexbytes, Bytes.empty).should be_false
  end

  it "rejects s + L, which would make signatures malleable" do
    _, message, signature = VECTORS[2]
    bytes = signature.hexbytes
    s = BigInt.new(bytes[32, 32].to_a.reverse.to_unsafe.to_slice(32).hexstring, 16) + ED25519_ORDER
    s.to_s(16).rjust(64, '0').hexbytes.reverse!.copy_to(bytes[32, 32])
    ed25519_key.verify(message.hexbytes, bytes).should be_false
  end

  it "rejects invalid public keys" do
    # Wrong size
    expect_raises(Ciphr::Ed25519::InvalidPublicKey) { Ciphr::Ed25519::PublicKey.new(Bytes.new(31)) }

    not_on_curve = Bytes.new(32)
    not_on_curve[0] = 2
    Ciphr::Ed25519::PublicKey.new?(not_on_curve).should be_nil

    # y = p + 1, which stands for 1
    Ciphr::Ed25519::PublicKey.new?(("ee" + "ff" * 30 + "7f").hexbytes).should be_nil

    # x = 0 with the sign bit set
    Ciphr::Ed25519::PublicKey.new?(("01" + "00" * 30 + "80").hexbytes).should be_nil
  end

  it "compares keys by value" do
    ed25519_key.should eq ed25519_key
    ed25519_key.should_not eq Ciphr::Ed25519::PublicKey.new(VECTORS[0][0].hexbytes)
    ed25519_key.to_slice.should eq VECTORS[2][0].hexbytes
  end
end
