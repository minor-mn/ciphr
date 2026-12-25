require "./spec_helper"

private P_HEX = "fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffeffffffff0000000000000000ffffffff"
private N_HEX = "ffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf581a0db248b0a77aecec196accc52973"

# The key and signatures of RFC 6979, appendix A.2.6.
private X = "ec3a4e415b4e19a4568618029f427fa5da9a8bc4ae92e02e06aae5286b300c64def8f0ea9055866064a254515480bc13"
private Y = "8015d9b72d7d57244ea8ef9ac0c621896708a59367f9dfb9f54ca84b3f1c9db1288b231c3ae0d4fe7344fd2533264720"

private RFC_SIGNATURES = {
  {"sample", Ciphr::Algorithm::SHA256} => "21b13d1e013c7fa1392d03c5f99af8b30c570c6f98d4ea8e354b63a21d3daa33bde1e888e63355d92fa2b3c36d8fb2cd" \
                                          "f3aa443fb107745bf4bd77cb3891674632068a10ca67e3d45db2266fa7d1feebefdc63eccd1ac42ec0cb8668a4fa0ab0",
  {"sample", Ciphr::Algorithm::SHA384} => "94edbb92a5ecb8aad4736e56c691916b3f88140666ce9fa73d64c4ea95ad133c81a648152e44acf96e36dd1e80fabe46" \
                                          "99ef4aeb15f178cea1fe40db2603138f130e740a19624526203b6351d0a3a94fa329c145786e679e7b82c71a38628ac8",
  {"sample", Ciphr::Algorithm::SHA512} => "ed0959d5880ab2d869ae7f6c2915c6d60f96507f9cb3e047c0046861da4a799cfe30f35cc900056d7c99cd7882433709" \
                                          "512c8cceee3890a84058ce1e22dbc2198f42323ce8aca9135329f03c068e5112dc7cc3ef3446defceb01a45c2667fdd5",
  {"test", Ciphr::Algorithm::SHA256} => "6d6defac9ab64dabafe36c6bf510352a4cc27001263638e5b16d9bb51d451559f918eedaf2293be5b475cc8f0188636b" \
                                        "2d46f3becbcc523d5f1a1256bf0c9b024d879ba9e838144c8ba6baeb4b53b47d51ab373f9845c0514eefb14024787265",
  {"test", Ciphr::Algorithm::SHA384} => "8203b63d3c853e8d77227fb377bcf7b7b772e97892a80f36ab775d509d7a5feb0542a7f0812998da8f1dd3ca3cf023db" \
                                        "ddd0760448d42d8a43af45af836fce4de8be06b485e9b61b827c2f13173923e06a739f040649a667bf3b828246baa5a5",
  {"test", Ciphr::Algorithm::SHA512} => "a0d5d090c9980faf3c2ce57b7ae951d31977dd11c775d314af55f76c676447d06fb6495cd21b4b6e340fc236584fb277" \
                                        "976984e59b4c77b0e8e4460dca3d9f20e07b9bb1f63beefaf576f6b2e8b224634a2092cd3792e0159ad9cee37659c736",
}

# {x, y, message (hex), algorithm, signature}, signed with `openssl dgst -sign`.
private OPENSSL_VECTORS = [
  {"87c67d0367894187a352d6a3d5daf1e8ece561084fc0a5c8bcb7ce475f941047c43511845063417f5c476f78c315e065",
   "6a6dc9bbf2708e4929d7c067e83317f2212a7927e0682b84e07486a5b8fc6217c87b3c666254257166ef9500ce827a77",
   "457c769f39d8644199c0e5bdbcfbc85b37ce91cbde1fc1b0ea6b44f130436dd729fe69bd9e8ceba6", Ciphr::Algorithm::SHA256,
   "b2e70ead1b0b75a49eb0f935c3704124ac9010e07c97fa0e2f791b8b7be19f84c08b54b7b3c9edcdf85ad8b34ef38e36" \
   "9e884b3f78d95721b93adaf0f61888d7e9db902c24a3b2fcacef56087f14f1e32bab8ef9648542f69879bf7fb1f3ec3a"},
  {"5afab677cb482c3fd25145a447eedfd96a87497f838e8dd0f7a424989e18e9b8279a7f4593b44bedb2ff2e684a47cee0",
   "cede92521218d2fccc815e34018a0982eabfc3809cb5392a78bc294e49bff333b8b68ff275428652ef18f42d6248a7ce",
   "a07d1dec25b1b087efe26c07ff0d21d7db0b33777738a5c674d37ff136eac13f553223a63841460d", Ciphr::Algorithm::SHA384,
   "927fb2bef032cc0c6167237406141c616b3df8250e179ca0b91b4e4f6c1c30eabe2b7516b3849655cf0f1a0b49d7d4ca" \
   "1920897c30ba9f4f79073ab7efe214179060849927d3346d5bcc657e96b6e58d5dd0a4c48bc11b0853adbf8349e76b20"},
  {"0da97fca0e7b0b39f4e64bb1d6ff9f5c98a0ee3627b4c9ef9893f447a55693ac95aa8ba142c00fce2c257199a809e381",
   "b26c125949cad585d2059c2ec727aba4e719931127b7342c3401acefa0153e5fe81e0ebb1a227db96d3001b97911fcf7",
   "3b6aa1e68d682728f610fb1c7fd92d5fa2e81478007152dea8651f3fce59796168e9338b87fe1a1a", Ciphr::Algorithm::SHA512,
   "f3d8f1f5da585036f692c59b09f603ff6595b7c8d21d004daa715fd941d300e166dfc30428e0aed70d80af422d5a7d7a" \
   "a16ba183981bf86b0ed48f7dd98a355f341ad7c256def1f282ebf1cb8ec7e1980b38398ba913b93d103eb58f1e1c1915"},
]

# {x, y, signature of "sample"}, computed for rare cases
private SPECIAL = {
  "the base point as the key" => {"aa87ca22be8b05378eb1c71ef320ad746e1d3b628ba79b9859f741e082542a385502f25dbf55296c3a545e3872760ab7",
                                  "3617de4a96262c6f5d9e98bf9292dc29f8f41dbd289a147ce9da3113b5f0b8c00a60b1ce1d7e819d7a431d7c90ea0e5f",
                                  "54b5983ba30e46c17271d99afe2d86fbbe7a975964cba523682723f47e8fcfe60e1e98d0d0e37000ec084a6ade61875a" \
                                  "da3bbaf2b833559782fea9c883db613d09155f4de38037e09ddd683a5edd8c686e0a507257856c9ea26ebedcd4c72f9a"},
  "the negated base point as the key" => {"aa87ca22be8b05378eb1c71ef320ad746e1d3b628ba79b9859f741e082542a385502f25dbf55296c3a545e3872760ab7",
                                          "c9e821b569d9d390a26167406d6d23d6070be242d765eb831625ceec4a0f473ef59f4e30e2817e6285bce2846f15f1a0",
                                          "e114e5c63592a2af1874173850859bf9211d51ea410e5e973b0b56438b0fb754eee0d8f0bdb5e913810b99d4271ca3a4" \
                                          "249fc834c9e532f19753d11f35e7b171d2186ef48e1f926f13fe69f1a63b7ea2ebfc40440fa063fec23674a3f8dd2e9f"},
  "an x coordinate above the order" => {"9afe43fdc687d7c88ee50f32fd108086bf5c23d776e1d15316ee2660e6d6795161771ba13ea6259b12fce2507f7d8854",
                                        "7f5991ccf8cd83dbeeafe8bd435a503bdb30a9e9804534320dade717efb2fee39507b0c8c428a62b861dbd2b435445f1",
                                        "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000002" \
                                        "00000000000000000000000000000000000000000000000000000000000000000000000000000000ab54a98ceb1f0ad2"},
}

# r * d = -hash, so the computed point is the point at infinity.
private INFINITY = {"ca2ada1ffe77e7a424923c961c45cc9b849d0a3e02d192e44d1be30a7a2aa34ac9f883e0303c272b0c10584ebe1e8ab3",
                    "a053912cff59b5bf1905be97f7ab24b1beded4e616daca7007a8018709c67e064a7ee34d2ec6b792b6a894344a5004a1",
                    "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000001234567" \
                    "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000001234567"}

private SIGNATURE = RFC_SIGNATURES[{"sample", Ciphr::Algorithm::SHA384}]

private def key(x = X, y = Y)
  Ciphr::P384::PublicKey.new(x.hexbytes, y.hexbytes)
end

describe Ciphr::P384::PublicKey do
  describe ".new" do
    it "keeps a copy of the coordinates" do
      x = X.hexbytes
      public_key = Ciphr::P384::PublicKey.new(x, Y.hexbytes)
      x[0] ^= 0xff
      public_key.x.should eq(X.hexbytes)
      public_key.y.should eq(Y.hexbytes)
    end

    it "rejects the point at infinity" do
      expect_raises(Ciphr::P384::InvalidPublicKey, "point at infinity") { key("00" * 48, "00" * 48) }
    end

    it "rejects coordinates out of range" do
      ["00" * 48, P_HEX, "ff" * 48].each do |bad|
        expect_raises(Ciphr::P384::InvalidPublicKey, "coordinate out of range") { key(x: bad) }
        expect_raises(Ciphr::P384::InvalidPublicKey, "coordinate out of range") { key(y: bad) }
      end
    end

    it "rejects points that are not on the curve" do
      y = Y.hexbytes
      y[47] ^= 1
      expect_raises(Ciphr::P384::InvalidPublicKey, "not on the curve") { key(y: y.hexstring) }
      expect_raises(Ciphr::P384::InvalidPublicKey, "not on the curve") { key(Y, X) }
      Ciphr::P384::PublicKey.new?(Y.hexbytes, X.hexbytes).should be_nil
    end

    it "rejects coordinates of the wrong size" do
      expect_raises(Ciphr::P384::InvalidPublicKey, "48 bytes") { key(X[2..]) }
      expect_raises(Ciphr::P384::InvalidPublicKey, "48 bytes") { key(y: Y + "00") }
    end
  end

  describe "#verify" do
    it "verifies the RFC 6979 A.2.6 signatures" do
      RFC_SIGNATURES.each do |(message, algorithm), signature|
        Ciphr::Algorithm.each do |other|
          next if other.md5? || other.sha1?
          key.verify(message, signature.hexbytes, other).should eq(other == algorithm)
        end
        key.verify("another", signature.hexbytes, algorithm).should be_false
      end
    end

    it "uses SHA-384 by default" do
      key.verify("sample", SIGNATURE.hexbytes).should be_true
    end

    it "verifies signatures made by OpenSSL" do
      OPENSSL_VECTORS.each do |x, y, message, algorithm, signature|
        key(x, y).verify(message.hexbytes, signature.hexbytes, algorithm).should be_true
        key.verify(message.hexbytes, signature.hexbytes, algorithm).should be_false
      end
    end

    SPECIAL.each do |name, (x, y, signature)|
      it "verifies with #{name}" do
        key(x, y).verify("sample", signature.hexbytes).should be_true
        key(x, y).verify("Sample", signature.hexbytes).should be_false
      end
    end

    it "rejects a signature that leads to the point at infinity" do
      x, y, signature = INFINITY
      key(x, y).verify("sample", signature.hexbytes).should be_false
    end

    it "rejects a signature with a bit flipped in any byte" do
      96.times do |index|
        signature = SIGNATURE.hexbytes
        signature[index] ^= 1_u8 << (index % 8)
        key.verify("sample", signature).should be_false
      end
    end

    it "rejects r or s outside 1...n" do
      ["00" * 48, N_HEX, "ff" * 48].each do |bad|
        key.verify("sample", (bad + SIGNATURE[96, 96]).hexbytes).should be_false
        key.verify("sample", (SIGNATURE[0, 96] + bad).hexbytes).should be_false
      end
    end

    it "rejects signatures of the wrong size" do
      key.verify("sample", Bytes.empty).should be_false
      key.verify("sample", SIGNATURE.hexbytes[0, 95]).should be_false
      key.verify("sample", (SIGNATURE + "00").hexbytes).should be_false
    end

    it "raises for unsupported algorithms" do
      [Ciphr::Algorithm::MD5, Ciphr::Algorithm::SHA1].each do |algorithm|
        expect_raises(ArgumentError, "unsupported") { key.verify("sample", SIGNATURE.hexbytes, algorithm) }
      end
    end
  end
end

describe Ciphr::P384::Point do
  it "has a base point of order n" do
    g = Ciphr::P384::G
    n = Ciphr::P384::ORDER.value
    (g * n).infinity?.should be_true

    n_minus_one, _ = Ciphr::P384::UInt384.sub(n, Ciphr::P384::UInt384::ONE)
    negated = g * n_minus_one
    negated.affine_x.should eq(g.affine_x)
    (negated + g).infinity?.should be_true
  end
end
