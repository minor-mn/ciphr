require "./spec_helper"

private N_HEX = "ffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf581a0db248b0a77aecec196accc52973"

# RFC 6979 appendix A.2.6 key.
private KEY = Ciphr::P384::PrivateKey.new(
  "6b9d3dad2e1b8c1c05b19875b6659f4de23c3b667bf297ba9aa47740787137d896d5724e4c70a825f872c9ea60d2edf5".hexbytes)

# Keys, their shared secret and a signature from OpenSSL.
private OPENSSL_A = Ciphr::P384::PrivateKey.new(
  "826106c53c0feeb781c299726be4f2463168b527cd8e1046baa81ba251be5e45175084e17b6e700017e4307feda03165".hexbytes)
private OPENSSL_B = Ciphr::P384::PrivateKey.new(
  "45a9ba711f1638b6397473f6dbbd7d77dc347ed57a12109c39c57a0927a7161af75e38fa007fbae469ea6f061f408f4b".hexbytes)

describe Ciphr::P384::PrivateKey do
  it "matches the RFC 6979 A.2.6 public key and SHA-384 signatures" do
    KEY.public_key.x.hexstring.should eq("ec3a4e415b4e19a4568618029f427fa5da9a8bc4ae92e02e06aae5286b300c64def8f0ea9055866064a254515480bc13")
    KEY.public_key.y.hexstring.should eq("8015d9b72d7d57244ea8ef9ac0c621896708a59367f9dfb9f54ca84b3f1c9db1288b231c3ae0d4fe7344fd2533264720")
    KEY.sign("sample").hexstring.should eq(
      "94edbb92a5ecb8aad4736e56c691916b3f88140666ce9fa73d64c4ea95ad133c81a648152e44acf96e36dd1e80fabe46" \
      "99ef4aeb15f178cea1fe40db2603138f130e740a19624526203b6351d0a3a94fa329c145786e679e7b82c71a38628ac8")
    KEY.sign("test".to_slice).hexstring.should eq(
      "8203b63d3c853e8d77227fb377bcf7b7b772e97892a80f36ab775d509d7a5feb0542a7f0812998da8f1dd3ca3cf023db" \
      "ddd0760448d42d8a43af45af836fce4de8be06b485e9b61b827c2f13173923e06a739f040649a667bf3b828246baa5a5")
  end

  it "has the public keys that OpenSSL has, and verifies its signature" do
    OPENSSL_A.public_key.x.hexstring.should eq("8674c8a3a5de8fe3c8329403589ea037570daf3911a6722f1db81e6f87189b1073d3b4b6b621ef77fa65084ccc931da6")
    OPENSSL_A.public_key.y.hexstring.should eq("5b345f4418b07bdb3e081273021dc567c5cec4e8d88876d0beefcfccdd370784ad68975f2d7e66a487b5eeaf3269fce7")
    OPENSSL_B.public_key.x.hexstring.should eq("d84835b8c27dca74c5b6cf56b34dfe07fd7b2679e31123e7d2811b6bfcf73d01fd1373fa94d002ea1fbfe2fd75fd7719")
    OPENSSL_B.public_key.y.hexstring.should eq("e4f7b709b4235eb6f5c2ead1a99c33a541cbce072c6251c4836c3062e502f78f2f67423ae3fabc4c1040daf4429a9e9c")
    signature = ("4bd9150f91736209fc32f625dbc00bb57d202420196e75cd74974ed58138838ad308f9c77b880923d401417377c64eee" \
                 "242af5d0f8a1fdeaca742a5cea10a240a7c2a2c4d570e1334e52aacdde104aff85b5d265eba5bee7ba122b83ea38c0a7").hexbytes
    OPENSSL_A.public_key.verify("interop message", signature).should be_true
    OPENSSL_B.public_key.verify("interop message", signature).should be_false
  end

  it "signs with generated keys" do
    5.times do |i|
      key = Ciphr::P384::PrivateKey.generate
      message = "message #{i}"
      signature = key.sign(message)
      signature.size.should eq(96)
      key.public_key.verify(message, signature).should be_true
      key.public_key.verify("another", signature).should be_false
      KEY.public_key.verify(message, signature).should be_false
      key.sign(message).should eq(signature)
    end
  end

  it "accepts the smallest and the largest key" do
    one = Ciphr::P384::PrivateKey.new(("00" * 47 + "01").hexbytes)
    one.public_key.x.hexstring.should eq("aa87ca22be8b05378eb1c71ef320ad746e1d3b628ba79b9859f741e082542a385502f25dbf55296c3a545e3872760ab7")
    one.public_key.y.hexstring.should eq("3617de4a96262c6f5d9e98bf9292dc29f8f41dbd289a147ce9da3113b5f0b8c00a60b1ce1d7e819d7a431d7c90ea0e5f")

    # (n - 1) * G = -G
    last = Ciphr::P384::PrivateKey.new((N_HEX[0..-3] + "72").hexbytes)
    last.public_key.x.should eq(one.public_key.x)
    last.public_key.y.should_not eq(one.public_key.y)

    [one, last].each { |key| key.public_key.verify("sample", key.sign("sample")).should be_true }
  end

  it "rejects invalid keys" do
    [0, 32, 47, 49].each do |size|
      expect_raises(Ciphr::P384::InvalidPrivateKey, "48 bytes") { Ciphr::P384::PrivateKey.new(Bytes.new(size, 1_u8)) }
    end
    ["00" * 48, N_HEX, "ff" * 48].each do |key|
      expect_raises(Ciphr::P384::InvalidPrivateKey, "range") { Ciphr::P384::PrivateKey.new(key.hexbytes) }
    end
  end

  it "stores and hides the key" do
    bytes = KEY.to_slice
    Ciphr::P384::PrivateKey.new(bytes).public_key.should eq(KEY.public_key)
    KEY.inspect.should_not contain("6b9d")
    KEY.to_s.should_not contain("6b9d")
  end

  describe "#shared_secret" do
    it "matches OpenSSL" do
      secret = "9ba3046f315157aeeaa8b87be69964dc3a500f8606c68a748582bff76ead4af57659f4dc6583f2cec5353c8d4b1986b0"
      OPENSSL_A.shared_secret(OPENSSL_B.public_key).hexstring.should eq(secret)
      OPENSSL_B.shared_secret(OPENSSL_A.public_key).hexstring.should eq(secret)
    end

    it "agrees between generated keys" do
      a = Ciphr::P384::PrivateKey.generate
      b = Ciphr::P384::PrivateKey.generate
      a.shared_secret(b.public_key).should eq(b.shared_secret(a.public_key))
      a.shared_secret(b.public_key).size.should eq(48)
      a.shared_secret(KEY.public_key).should_not eq(b.shared_secret(KEY.public_key))
    end

    it "works with the smallest and the largest key" do
      peer = KEY.public_key
      one = Ciphr::P384::PrivateKey.new(("00" * 47 + "01").hexbytes)
      last = Ciphr::P384::PrivateKey.new((N_HEX[0..-3] + "72").hexbytes)
      one.shared_secret(peer).should eq(peer.x)
      last.shared_secret(peer).should eq(peer.x)
    end
  end
end
