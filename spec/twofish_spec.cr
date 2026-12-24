require "./spec_helper"

# {key, plaintext, ciphertext} from the official test vectors.
private VECTORS = [
  {"00000000000000000000000000000000",
   "00000000000000000000000000000000", "9f589f5cf6122c32b6bfec2f2ae8c35a"},
  {"0123456789abcdeffedcba98765432100011223344556677",
   "00000000000000000000000000000000", "cfd1d2e5a9be9cdf501f13b892bd2248"},
  {"0123456789abcdeffedcba987654321000112233445566778899aabbccddeeff",
   "00000000000000000000000000000000", "37527be0052334b89f0cfccae87cfa20"},
  {"bca724a54533c6987e14aa827952f921",
   "6b459286f3ffd28d49f15b1581b08e42", "5d9d4eeffa9151575524f115815a12e0"},
  {"d43bb7556ea32e46f2a282b7d45b4e0d57ff739d4dc92c1bd7fc01700cc8216f",
   "90afe91bb288544f2c32dc239b2635e6", "6cb4561c40bf0a9705931cb6d408e7fa"},
]

describe Ciphr::Twofish do
  it "encrypts the official test vectors" do
    VECTORS.each do |(key, plaintext, ciphertext)|
      block = Bytes.new(16)
      Ciphr::Twofish.new(key.hexbytes).encrypt_block(plaintext.hexbytes, block)
      block.hexstring.should eq(ciphertext)
    end
  end

  it "decrypts the official test vectors" do
    VECTORS.each do |(key, plaintext, ciphertext)|
      block = Bytes.new(16)
      Ciphr::Twofish.new(key.hexbytes).decrypt_block(ciphertext.hexbytes, block)
      block.hexstring.should eq(plaintext)
    end
  end

  it "round-trips in place for every key size" do
    [16, 24, 32].each do |key_size|
      100.times do |n|
        cipher = Ciphr::Twofish.new(Bytes.new(key_size) { |i| (i * 37 + n).to_u8! })
        original = Bytes.new(16) { |i| (i * 101 + n * 7).to_u8! }
        block = original.dup
        cipher.encrypt_block(block, block)
        block.should_not eq(original)
        cipher.decrypt_block(block, block)
        block.should eq(original)
      end
    end
  end

  it "produces the CTR key stream block by block for any length" do
    key = Bytes.new(32) { |i| (i * 37).to_u8! }
    block_cipher = Ciphr::Twofish.new(key)
    expected = Bytes.new(16 * 300)
    300.times do |n|
      counter = Bytes.new(16)
      IO::ByteFormat::BigEndian.encode(n, counter[12, 4])
      block_cipher.encrypt_block(counter, expected[16 * n, 16])
    end

    cipher = uninitialized Ciphr::TwofishCipher
    cipher.setup(key)
    ((0..200).to_a + [4799, 4800]).each do |size|
      data = Bytes.new(size)
      cipher.ctr(data, data)
      data.should eq(expected[0, size])
    end
  end

  it "rejects invalid block sizes" do
    cipher = Ciphr::Twofish.new(Bytes.new(16))
    [{15, 16}, {17, 16}, {16, 15}, {16, 17}].each do |(src, dst)|
      expect_raises(ArgumentError, "16 bytes") { cipher.encrypt_block(Bytes.new(src), Bytes.new(dst)) }
      expect_raises(ArgumentError, "16 bytes") { cipher.decrypt_block(Bytes.new(src), Bytes.new(dst)) }
    end
  end

  it "does not show the key in inspect" do
    cipher = Ciphr::Twofish.new(Bytes.new(16))
    cipher.inspect.should eq(cipher.to_s)
    cipher.pretty_inspect.should eq(cipher.to_s)
  end

  it "rejects invalid key sizes" do
    [0, 15, 33].each do |size|
      expect_raises(ArgumentError) { Ciphr::Twofish.new(Bytes.new(size)) }
    end
  end
end
