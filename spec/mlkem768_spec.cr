require "./spec_helper"

private def mlkem_key
  Ciphr::MLKEM768::PrivateKey.new(Bytes.new(64, &.to_u8))
end

describe Ciphr::MLKEM768 do
  it "matches OpenSSL" do
    key = mlkem_key
    Ciphr::Digest::SHA256.hexdigest(key.public_key.to_slice).should eq "0b7934c83125c788995e2ba6bd761e33046b3e40571be53e023309a29f398cc9"

    ciphertext, secret = key.public_key.encapsulate(Bytes.new(32) { |i| (100 + i).to_u8 })
    Ciphr::Digest::SHA256.hexdigest(ciphertext).should eq "57fe559432dbb3c5547c73f155820622f7efdd532e4330360a36ebf7d2ddec55"
    secret.hexstring.should eq "c5a74110c158acbaf9c01deb86fa6cc10c14533feda54bec1fdd000d61f07e4e"
    key.decapsulate(ciphertext).should eq secret

    # Implicit rejection
    ciphertext[0] ^= 1
    key.decapsulate(ciphertext).hexstring.should eq "bb28c25ed3222c13ce49d65f663f1c9f148565a664747e142f1abe06f33f4826"
  end

  it "agrees on random secrets" do
    secrets = Array.new(20) do
      key = Ciphr::MLKEM768::PrivateKey.generate
      ciphertext, secret = Ciphr::MLKEM768::PublicKey.new(key.public_key.to_slice).encapsulate
      ciphertext.size.should eq 1088
      Ciphr::MLKEM768::PrivateKey.new(key.to_slice).decapsulate(ciphertext).should eq secret
      secret
    end
    secrets.uniq.size.should eq 20
  end

  it "rejects malformed input" do
    bytes = mlkem_key.public_key.to_slice
    expect_raises(Ciphr::MLKEM768::InvalidPublicKey) { Ciphr::MLKEM768::PublicKey.new(bytes[0, 1183]) }
    # A coefficient of 3329
    bytes[0] = 0x01
    bytes[1] = (bytes[1] & 0xf0) | 0x0d
    expect_raises(Ciphr::MLKEM768::InvalidPublicKey) { Ciphr::MLKEM768::PublicKey.new(bytes) }

    expect_raises(ArgumentError) { mlkem_key.decapsulate(Bytes.new(1087)) }
    expect_raises(ArgumentError) { Ciphr::MLKEM768::PrivateKey.new(Bytes.new(63)) }
  end

  it "does not reveal the key" do
    mlkem_key.inspect.should_not contain "@seed"
  end
end
