require "./spec_helper"

describe "SHA-3 and SHAKE" do
  it "matches the examples of FIPS 202" do
    Ciphr::Digest::SHA3_256.hexdigest("").should eq "a7ffc6f8bf1ed76651c14756a061d662f580ff4de43b49fa82d80a4b80f8434a"
    Ciphr::Digest::SHA3_256.hexdigest("abc").should eq "3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532"
    Ciphr::Digest::SHA3_512.hexdigest("abc").should eq "b751850b1a57168a5693cd924b6b096e08f621827444f70d884f5d0240d2712e10e116e9192af3c91a7ec57647e3934057340b4cf408d5a56592f8274eec53f0"
    Ciphr::Digest::SHAKE128.hexdigest("").should eq "7f9c2ba4e88f827d616045507605853ed73b8093f6efbc88eb1a6eacfa66ef26"
    Ciphr::Digest::SHAKE256.new(digest_size: 32).final.hexstring.should eq "46b9dd2b0ba88d13233b3feb743eeb243fcd52ea62b81b82b50c27646ed5762f"
  end

  it "accepts input in parts and gives output of any size" do
    data = Bytes.new(1000) { |i| i.to_u8! }
    whole = Ciphr::Digest::SHAKE128.new(digest_size: 500).update(data).final
    parts = Ciphr::Digest::SHAKE128.new(digest_size: 500).update(data[0, 333]).update(data + 333).final
    parts.should eq whole
    Ciphr::Digest::SHAKE128.digest(data).should eq whole[0, 32]
  end
end
