require "./spec_helper"

private N_HEX = "ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551"

# RFC 6979 appendix A.2.5 key.
private KEY = Ciphr::P256::PrivateKey.new(
  "c9afa9d845ba75166b5c215767b1d6934e50c3db36e89b127b8a622b120f6721".hexbytes)

describe Ciphr::P256::PrivateKey do
  it "matches the RFC 6979 A.2.5 public key and SHA-256 signatures" do
    KEY.public_key.x.hexstring.should eq("60fed4ba255a9d31c961eb74c6356d68c049b8923b61fa6ce669622e60f29fb6")
    KEY.public_key.y.hexstring.should eq("7903fe1008b8bc99a41ae9e95628bc64f2f1b20c2d7e9f5177a3c294d4462299")
    KEY.sign("sample").hexstring.should eq(
      "efd48b2aacb6a8fd1140dd9cd45e81d69d2c877b56aaf991c34d0ea84eaf3716" \
      "f7cb1c942d657c41d436c7a1b6e29f65f3e900dbb9aff4064dc4ab2f843acda8")
    KEY.sign("test".to_slice).hexstring.should eq(
      "f1abb023518351cd71d881567b1ea663ed3efcf6c5132b354f28d3b0b7d38367" \
      "019f4113742a2b14bd25926b49c649155f267e60d3814b4c0cc84250e46f0083")
  end

  it "signs with generated keys" do
    10.times do |i|
      key = Ciphr::P256::PrivateKey.generate
      message = "message #{i}"
      signature = key.sign(message)
      key.public_key.verify(message, signature).should be_true
      key.public_key.verify("another", signature).should be_false
      KEY.public_key.verify(message, signature).should be_false
    end
  end

  it "accepts the smallest and the largest key" do
    one = Ciphr::P256::PrivateKey.new(("00" * 31 + "01").hexbytes)
    one.public_key.x.hexstring.should eq("6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296")
    one.public_key.y.hexstring.should eq("4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5")

    # (n - 1) * G = -G
    last = Ciphr::P256::PrivateKey.new((N_HEX[0..-3] + "50").hexbytes)
    last.public_key.x.should eq(one.public_key.x)
    last.public_key.y.should_not eq(one.public_key.y)

    [one, last].each { |key| key.public_key.verify("sample", key.sign("sample")).should be_true }
  end

  it "rejects invalid keys" do
    [0, 31, 33].each do |size|
      expect_raises(Ciphr::P256::InvalidPrivateKey, "32 bytes") { Ciphr::P256::PrivateKey.new(Bytes.new(size, 1_u8)) }
    end
    ["00" * 32, N_HEX, "ff" * 32].each do |key|
      expect_raises(Ciphr::P256::InvalidPrivateKey, "range") { Ciphr::P256::PrivateKey.new(key.hexbytes) }
    end
  end

  describe "#shared_secret" do
    it "matches the NIST CAVP vector" do
      key = Ciphr::P256::PrivateKey.new("7d7dc5f71eb29ddaf80d6214632eeae03d9058af1fb6d22ed80badb62bc1a534".hexbytes)
      peer = Ciphr::P256::PublicKey.new(
        "700c48f77f56584c5cc632ca65640db91b6bacce3a4df6b42ce7cc838833d287".hexbytes,
        "db71e509e3fd9b060ddb20ba5c51dcc5948d46fbf640dfe0441782cab85fa4ac".hexbytes)
      key.shared_secret(peer).hexstring.should eq("46fc62106420ff012e54a434fbdd2d25ccc5852060561e68040dd7778997bd7b")
    end

    # Computed with OpenSSL.
    it "keeps leading zeros" do
      key = Ciphr::P256::PrivateKey.new("38fd4808980942553e6a4334a6b97654fd42a761b1970b2394419e67d63951c5".hexbytes)
      peer = Ciphr::P256::PublicKey.new(
        "247b9a2f07b2152a7f2fab7327c4404d099e44f0c42dea0c19884626fb416fd9".hexbytes,
        "b3602c534541ee26a686a704a8c2511335b15f0ed5d0460a14b0426f6eb6c405".hexbytes)
      key.shared_secret(peer).hexstring.should eq("004a289f5911a6d4f0ffea6e9d47be6b3f449025eff771eb93b2eaee730c9448")
    end

    it "agrees between generated keys" do
      a = Ciphr::P256::PrivateKey.generate
      b = Ciphr::P256::PrivateKey.generate
      a.shared_secret(b.public_key).should eq(b.shared_secret(a.public_key))
      a.shared_secret(KEY.public_key).should_not eq(b.shared_secret(KEY.public_key))
    end

    it "works with the smallest and the largest key" do
      [("00" * 31 + "01"), N_HEX[0..-3] + "50"].each do |bytes|
        key = Ciphr::P256::PrivateKey.new(bytes.hexbytes)
        key.shared_secret(KEY.public_key).should eq(KEY.public_key.x)
        KEY.shared_secret(key.public_key).should eq(KEY.public_key.x)
        key.shared_secret(key.public_key).should eq(Ciphr::P256::UInt256.encode(Ciphr::P256::G.affine_x))
      end
    end
  end

  it "stores and loads keys" do
    key = Ciphr::P256::PrivateKey.generate
    loaded = Ciphr::P256::PrivateKey.new(key.to_slice)
    loaded.to_slice.should eq(key.to_slice)
    loaded.public_key.x.should eq(key.public_key.x)
  end

  it "does not show the key in inspect" do
    KEY.inspect.should eq(KEY.to_s)
    KEY.pretty_inspect.should eq(KEY.to_s)
  end
end

describe Ciphr::P256::BaseTable do
  it "agrees with Point" do
    random = Random.new(1)
    20.times do
      scalar = Ciphr::P256::ORDER.reduce(Ciphr::P256::UInt256.decode(random.random_bytes(32)))
      x, _ = Ciphr::P256::BaseTable.instance.multiply(scalar)
      x.should eq((Ciphr::P256::G * scalar).affine_x)
    end
  end
end
