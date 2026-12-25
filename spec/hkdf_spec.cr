require "./spec_helper"

private IKM  = "0b" * 22
private SALT = "000102030405060708090a0b0c"
private INFO = "f0f1f2f3f4f5f6f7f8f9"

describe Ciphr::HKDF do
  it "matches RFC 5869 test case 1" do
    key = Ciphr::HKDF.extract(:sha256, SALT.hexbytes, IKM.hexbytes)
    key.hexstring.should eq("077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5")
    Ciphr::HKDF.expand(:sha256, key, INFO.hexbytes, 42).hexstring.should eq(
      "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865")
  end

  it "matches RFC 5869 test case 3, without salt and info" do
    Ciphr::HKDF.derive(:sha256, IKM.hexbytes, 42).hexstring.should eq(
      "8da4e775a563c18f715f802a063c5a31b8a11f5c5ee1879ec3454e5f3c738d2d9d201395faa4b61a96c8")
  end

  it "matches OpenSSL with SHA-384 and several blocks" do
    Ciphr::HKDF.derive(:sha384, IKM.hexbytes, 100, salt: SALT.hexbytes, info: INFO.hexbytes).hexstring.should eq(
      "9b5097a86038b805309076a44b3a9f38063e25b516dcbf369f394cfab43685f748b6457763e4f0204fc5d95d1da3e625" \
      "87b22eb8943d0fab6bb631a2fe9df1a68c6ce5d56116a52005b3f122b88b39b7251fcd6c44d3ef25f20ed96802bf1b2c1d98bf74")
  end

  it "checks the size" do
    Ciphr::HKDF.derive(:sha256, "secret", 0).should be_empty
    longest = Ciphr::HKDF.derive(:sha256, "secret", 255 * 32)
    longest[0, 50].should eq(Ciphr::HKDF.derive(:sha256, "secret", 50))
    expect_raises(ArgumentError) { Ciphr::HKDF.derive(:sha256, "secret", 255 * 32 + 1) }
    expect_raises(ArgumentError) { Ciphr::HKDF.derive(:sha256, "secret", -1) }
  end
end
