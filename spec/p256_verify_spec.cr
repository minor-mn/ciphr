require "./spec_helper"

private N_HEX = "ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551"

private def key(x : String, y : String)
  Ciphr::P256::PublicKey.new(x.hexbytes, y.hexbytes)
end

# RFC 6979 appendix A.2.5 key.
private def rfc_key
  key("60fed4ba255a9d31c961eb74c6356d68c049b8923b61fa6ce669622e60f29fb6",
    "7903fe1008b8bc99a41ae9e95628bc64f2f1b20c2d7e9f5177a3c294d4462299")
end

private RFC_SAMPLE_R = "efd48b2aacb6a8fd1140dd9cd45e81d69d2c877b56aaf991c34d0ea84eaf3716"
private RFC_SAMPLE_S = "f7cb1c942d657c41d436c7a1b6e29f65f3e900dbb9aff4064dc4ab2f843acda8"

# {x, y, message (hex), signature}, signed with `openssl dgst -sha256 -sign`.
private OPENSSL_VECTORS = [
  {"a9a772d9fe37ea9671fadace56d0a5ed02fc19d14886d984528b0f5a4d32cab7",
   "22870f8756c31bbf9fa207e5dc974ea4e27a5798c19777233c4278a9a886ba3a",
   "712a158af8d61906aa7f080093985643265e0dbfa75ee558bcea56",
   "a3356a36ca6dd9dda61a8e8587626f8e519497feae0b03c60e0d3362990d37a7" \
   "07b8c679109ccd5d16e310f9544c1159dd4f85690951bba5f23292ad8a5d1eeb"},
  {"a9a772d9fe37ea9671fadace56d0a5ed02fc19d14886d984528b0f5a4d32cab7",
   "22870f8756c31bbf9fa207e5dc974ea4e27a5798c19777233c4278a9a886ba3a",
   "df99df36346d6e2ee72b824ce909bfaf75af915b7c2ca297a7e1c78d3797aa5c0c43c560aea80a75",
   "77ad6d133226aaa722c642bd45b92663ccaf59022b893dfe560c376d537666b4" \
   "580773f318a7fcd22d808798f8713d73297115aa790a656c7ba1b5c7217cf2c4"},
  {"a9a772d9fe37ea9671fadace56d0a5ed02fc19d14886d984528b0f5a4d32cab7",
   "22870f8756c31bbf9fa207e5dc974ea4e27a5798c19777233c4278a9a886ba3a",
   "542866bf8c2d5962032b595e09a28dea5e71198428a4b6460f23b8282f8e85c6" \
   "695d34721199b436fc84bec6e01c7ef737c093dbae",
   "a12676936b3bcd359d186de32e3be9097ae5ca39b705a88dba2220922d597d88" \
   "fc5952275a29503c5ad148afe521cb9c4022a173377458ca254d8aaefeacc7e9"},
]

describe "Ciphr::P256::PublicKey#verify" do
  it "verifies the RFC 6979 A.2.5 SHA-256 signatures" do
    rfc_key.verify("sample", (RFC_SAMPLE_R + RFC_SAMPLE_S).hexbytes).should be_true
    rfc_key.verify("test", (
      "f1abb023518351cd71d881567b1ea663ed3efcf6c5132b354f28d3b0b7d38367" \
      "019f4113742a2b14bd25926b49c649155f267e60d3814b4c0cc84250e46f0083"
    ).hexbytes).should be_true
  end

  it "verifies the RFC 6979 A.2.5 signatures with other hashes" do
    signatures = {
      Ciphr::Algorithm::SHA256 => RFC_SAMPLE_R + RFC_SAMPLE_S,
      Ciphr::Algorithm::SHA384 => "0eafea039b20e9b42309fb1d89e213057cbf973dc0cfc8f129edddc800ef7719" \
                                  "4861f0491e6998b9455193e34e7b0d284ddd7149a74b95b9261f13abde940954",
      Ciphr::Algorithm::SHA512 => "8496a60b5e9b47c825488827e0495b0e3fa109ec4568fd3f8d1097678eb97f00" \
                                  "2362ab1adbe2b8adf9cb9edab740ea6049c028114f2460f96554f61fae3302fe",
    }
    signatures.each do |algorithm, signature|
      signatures.each_key do |other|
        rfc_key.verify("sample", signature.hexbytes, other).should eq(other == algorithm)
      end
    end
    expect_raises(ArgumentError, "unsupported") do
      rfc_key.verify("sample", signatures.first_value.hexbytes, Ciphr::Algorithm::SHA1)
    end
  end

  it "verifies signatures made by OpenSSL" do
    OPENSSL_VECTORS.each do |(x, y, message, signature)|
      key(x, y).verify(message.hexbytes, signature.hexbytes).should be_true
    end
  end

  it "accepts String and Bytes messages" do
    signature = (RFC_SAMPLE_R + RFC_SAMPLE_S).hexbytes
    rfc_key.verify("sample".to_slice, signature).should be_true
  end

  it "rejects a different message" do
    rfc_key.verify("Sample", (RFC_SAMPLE_R + RFC_SAMPLE_S).hexbytes).should be_false
    rfc_key.verify("", (RFC_SAMPLE_R + RFC_SAMPLE_S).hexbytes).should be_false
  end

  it "rejects a signature with a bit flipped in any byte" do
    signature = (RFC_SAMPLE_R + RFC_SAMPLE_S).hexbytes
    64.times do |index|
      tampered = signature.dup
      tampered[index] ^= 1_u8 << (index % 8)
      rfc_key.verify("sample", tampered).should be_false
    end
  end

  it "rejects a signature from another key" do
    x, y, message, signature = OPENSSL_VECTORS[0]
    rfc_key.verify(message.hexbytes, signature.hexbytes).should be_false
  end

  it "rejects r and s swapped" do
    rfc_key.verify("sample", (RFC_SAMPLE_S + RFC_SAMPLE_R).hexbytes).should be_false
  end

  it "rejects r or s outside 1...n" do
    zero = "00" * 32
    max = "ff" * 32
    [zero, N_HEX, max].each do |bad|
      rfc_key.verify("sample", (bad + RFC_SAMPLE_S).hexbytes).should be_false
      rfc_key.verify("sample", (RFC_SAMPLE_R + bad).hexbytes).should be_false
    end
  end

  it "rejects signatures of the wrong size" do
    signature = (RFC_SAMPLE_R + RFC_SAMPLE_S).hexbytes
    rfc_key.verify("sample", signature[0, 63]).should be_false
    rfc_key.verify("sample", Bytes.new(65)).should be_false
    rfc_key.verify("sample", Bytes.empty).should be_false
  end
end

describe Ciphr::P256::Point do
  it "has a base point of order n" do
    g = Ciphr::P256::G
    n = Ciphr::P256::ORDER.value
    (g * n).infinity?.should be_true

    n_minus_one, _ = Ciphr::P256::UInt256.sub(n, Ciphr::P256::UInt256::ONE)
    negated = g * n_minus_one
    negated.infinity?.should be_false
    negated.affine_x.should eq(g.affine_x)
    (negated + g).infinity?.should be_true
  end

  it "agrees between doubling, addition and scalar multiplication" do
    g = Ciphr::P256::G
    five = Ciphr::P256::Limbs[5_u64, 0_u64, 0_u64, 0_u64]
    by_addition = g + g + g + g + g
    by_doubling = g.double.double + g
    (g * five).affine_x.should eq(by_addition.affine_x)
    by_doubling.affine_x.should eq(by_addition.affine_x)
  end
end
