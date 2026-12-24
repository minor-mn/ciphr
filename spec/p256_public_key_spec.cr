require "./spec_helper"

private P_HEX = "ffffffff00000001000000000000000000000000ffffffffffffffffffffffff"

# The base point G, then keys generated with `openssl ecparam -name prime256v1 -genkey`.
private VALID_KEYS = [
  {"6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296",
   "4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5"},
  {"a44efb36462486487d4559e396a33fa5bff2112936e1db61952c7ad0ec970426",
   "8961c860cd04f20a8e4bb027081865dfe5f2cd74f006e890f587b190215ff9c7"},
  {"a1ff642507ed48c3ef0bf5ad51bf4648fff0f93971a4956e4867282de5d74c91",
   "618b3a976c279a51aaaef00621d923c15a44f0963b92b54185813e2fb1f0d8af"},
  {"53a3d33f0c4ae0fc48042fe830b4edb96cbb02c585cbade423f70d64c3c9d847",
   "b78224c34a2b6d05026e0667ae0683640bd6f32f4c2e40347c90d59d560b4690"},
]

private def key(x : String, y : String)
  Ciphr::P256::PublicKey.new(x.hexbytes, y.hexbytes)
end

private def zero
  "00" * 32
end

describe Ciphr::P256::PublicKey do
  it "accepts valid points" do
    VALID_KEYS.each do |(x, y)|
      public_key = key(x, y)
      public_key.x.should eq(x.hexbytes)
      public_key.y.should eq(y.hexbytes)
    end
  end

  it "accepts the negated point (x, p - y)" do
    # p - Gy
    key(VALID_KEYS[0][0], "b01cbd1c01e58065711814b583f061e9d431cca994cea1313449bf97c840ae0a")
  end

  it "copies the coordinates" do
    x = VALID_KEYS[0][0].hexbytes
    public_key = Ciphr::P256::PublicKey.new(x, VALID_KEYS[0][1].hexbytes)
    x[0] ^= 0xff
    public_key.x.should eq(VALID_KEYS[0][0].hexbytes)
  end

  it "rejects the point at infinity" do
    expect_raises(Ciphr::P256::InvalidPublicKey, "point at infinity") { key(zero, zero) }
  end

  it "rejects coordinates out of range" do
    x, y = VALID_KEYS[0]
    max = "ff" * 32
    p_plus_5 = "ffffffff00000001000000000000000000000001000000000000000000000004"
    [
      {zero, y}, {x, zero}, {P_HEX, y}, {x, P_HEX},
      {p_plus_5, y}, {x, p_plus_5}, {max, y}, {x, max},
    ].each do |(bad_x, bad_y)|
      expect_raises(Ciphr::P256::InvalidPublicKey, "coordinate out of range") { key(bad_x, bad_y) }
    end
  end

  it "rejects points that are not on the curve" do
    VALID_KEYS.each do |(x, y)|
      bytes = y.hexbytes
      bytes[31] ^= 1
      expect_raises(Ciphr::P256::InvalidPublicKey, "not on the curve") do
        Ciphr::P256::PublicKey.new(x.hexbytes, bytes)
      end
      expect_raises(Ciphr::P256::InvalidPublicKey, "not on the curve") { key(y, x) }
    end
  end

  it "rejects coordinates of the wrong size" do
    x, y = VALID_KEYS[0]
    expect_raises(Ciphr::P256::InvalidPublicKey, "32 bytes") { key(x[2..], y) }
    expect_raises(Ciphr::P256::InvalidPublicKey, "32 bytes") { key(x, y + "00") }
  end

  it "returns nil from new? for invalid keys" do
    x, y = VALID_KEYS[0]
    Ciphr::P256::PublicKey.new?(x.hexbytes, y.hexbytes).should_not be_nil
    Ciphr::P256::PublicKey.new?(y.hexbytes, x.hexbytes).should be_nil
  end
end
