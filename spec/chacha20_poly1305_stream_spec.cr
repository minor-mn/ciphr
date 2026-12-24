require "./spec_helper"

private KEY   = Bytes.new(32) { |i| (0x80 + i).to_u8 }
private NONCE = Bytes.new(24) { |i| (0x40 + i).to_u8 }
private AAD   = "header"
private BOX   = Ciphr::ChaCha20Poly1305.new(KEY)

private def ptn(size)
  Bytes.new(size) { |i| (i % 251).to_u8 }
end

private def flip(data : Bytes, index)
  data = data.dup
  data[index] ^= 1
  data
end

private def chacha_encrypt(plaintext : Bytes, chunk_size = 16, nonce = NONCE, aad = AAD) : Bytes
  output = IO::Memory.new
  BOX.encrypt_stream(nonce, IO::Memory.new(plaintext), output, aad, chunk_size: chunk_size)
  output.to_slice
end

private def chacha_decrypt(data : Bytes, chunk_size = 16, nonce = NONCE, aad = AAD, output = IO::Memory.new) : Bytes
  BOX.decrypt_stream(nonce, IO::Memory.new(data), output, aad, chunk_size: chunk_size)
  output.to_slice
end

describe Ciphr::ChaCha20Poly1305 do
  describe "#encrypt_stream" do
    # The expected values come from an independent Python implementation, using
    # libgcrypt for ChaCha20-Poly1305.
    it "matches the reference implementation" do
      chacha_encrypt(ptn(0)).hexstring.should eq("aee9083128ca16f666aac26dd00a8e6e")
      chacha_encrypt(ptn(16)).hexstring.should eq(
        "4f0830add7882c7888b4ec8cb0552ab4bd24ee9904ec9f6e1f1f7b9d7d1bf98d")
      chacha_encrypt(ptn(40)).hexstring.should eq(
        "98d521b2638659105df902bdccda0b1a81a42b270624b5f615067952f886578d" \
        "95b2f84a6ef189cc7e8f6e2470d1389d71e3e836f05a5ed971b9f5a94912b8fc" \
        "175a5a445009e3ffc93cc64a842300b0e7fe8f62264013d6")
    end

    it "uses 64 KiB chunks by default" do
      output = IO::Memory.new
      BOX.encrypt_stream(NONCE, IO::Memory.new(ptn(200_000)), output, AAD)
      Ciphr::Digest::SHA256.hexdigest(output.to_slice).should eq(
        "b9a7a89f0a1eca174c7a80c6e24d7e8e82318686b8c73788109f9878853c5b1b")
    end

    it "rejects invalid nonce and chunk sizes" do
      [0, 12, 23, 25].each do |size|
        expect_raises(ArgumentError, "nonce") { chacha_encrypt(ptn(1), nonce: Bytes.new(size)) }
        expect_raises(ArgumentError, "nonce") { chacha_decrypt(ptn(40), nonce: Bytes.new(size)) }
      end
      [0, -1, Int32::MAX].each do |size|
        expect_raises(ArgumentError, "chunk_size") { chacha_encrypt(ptn(1), chunk_size: size) }
      end
    end
  end

  describe "#decrypt_stream" do
    it "round-trips around chunk boundaries" do
      [0, 1, 15, 16, 17, 31, 32, 33, 100].each do |size|
        chacha_decrypt(chacha_encrypt(ptn(size))).should eq(ptn(size))
      end
      chacha_decrypt(chacha_encrypt(ptn(5000), 1500), 1500).should eq(ptn(5000))
    end

    it "rejects a modification of any byte" do
      data = chacha_encrypt(ptn(40))
      data.size.times do |i|
        expect_raises(Ciphr::AuthenticationError) { chacha_decrypt(flip(data, i)) }
      end
    end

    it "rejects truncation at any point, including chunk boundaries" do
      data = chacha_encrypt(ptn(40))
      data.size.times do |size|
        expect_raises(Ciphr::AuthenticationError) { chacha_decrypt(data[0, size]) }
      end
    end

    it "rejects reordered, duplicated, dropped and appended chunks" do
      data = chacha_encrypt(ptn(64)) # 4 chunks of 16 + 16 bytes
      a, b, c, d = Array.new(4) { |i| data[32 * i, 32] }

      [
        [b, a, c, d], [a, c, b, d], [a, a, b, c, d], [a, c, d], [b, c, d], [a, b, c, d, d], [a, b, c, d, a],
      ].each do |chunks|
        expect_raises(Ciphr::AuthenticationError) { chacha_decrypt(Slice.join(chunks)) }
      end
    end

    it "rejects a different nonce, associated data or chunk size" do
      data = chacha_encrypt(ptn(10))
      expect_raises(Ciphr::AuthenticationError) { chacha_decrypt(data, nonce: flip(NONCE, 0)) }
      expect_raises(Ciphr::AuthenticationError) { chacha_decrypt(data, aad: "Header") }
      expect_raises(Ciphr::AuthenticationError) { chacha_decrypt(data, chunk_size: 17) }
    end

    it "writes only authenticated chunks" do
      data = flip(chacha_encrypt(ptn(40)), 32) # the second chunk
      output = IO::Memory.new
      expect_raises(Ciphr::AuthenticationError) { chacha_decrypt(data, output: output) }
      output.to_slice.should eq(ptn(16))
    end
  end
end
