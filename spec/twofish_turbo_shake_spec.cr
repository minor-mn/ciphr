require "./spec_helper"

private KEY   = Bytes.new(32, &.to_u8)
private NONCE = Bytes.new(24) { |i| (0x40 + i).to_u8 }
private AAD   = "header"
private BOX   = Ciphr::TwofishTurboSHAKE.new(KEY)

private def ptn(size)
  Bytes.new(size) { |i| (i % 251).to_u8 }
end

private def fingerprint(data)
  Ciphr::Digest::TurboSHAKE256.new(digest_size: 32).update(data).hexfinal
end

private def flip(data : Bytes, index)
  data = data.dup
  data[index] ^= 1
  data
end

private def encrypt_stream(plaintext : Bytes, chunk_size = 16, nonce = NONCE, aad = AAD) : Bytes
  output = IO::Memory.new
  BOX.encrypt_stream(nonce, IO::Memory.new(plaintext), output, aad, chunk_size: chunk_size)
  output.to_slice
end

private def decrypt_stream(data : Bytes, chunk_size = 16, nonce = NONCE, aad = AAD, output = IO::Memory.new) : Bytes
  BOX.decrypt_stream(nonce, IO::Memory.new(data), output, aad, chunk_size: chunk_size)
  output.to_slice
end

# Returns at most a few bytes per read, like a socket.
private class SlowIO < IO
  def initialize(@io : IO::Memory)
  end

  def read(slice : Bytes) : Int32
    @io.read(slice[0, Math.min(slice.size, 7)])
  end

  def write(slice : Bytes) : Nil
    raise "read only"
  end
end

# The expected values come from an independent Python implementation of the
# construction, using libgcrypt for Twofish.
describe Ciphr::TwofishTurboSHAKE do
  describe "#encrypt" do
    it "matches the reference implementation" do
      ciphertext, tag = BOX.encrypt(NONCE, "")
      ciphertext.should be_empty
      tag.hexstring.should eq("ce8f131cc8d58b6969824f587c01127e43a615364faab8202be9feb4f1576aca")

      ciphertext, tag = BOX.encrypt(NONCE, ptn(5), AAD)
      ciphertext.hexstring.should eq("4f11eed5e0")
      tag.hexstring.should eq("db174a53004781d434b44acd4bb0a548a162bccd971c9c3c5dc529a03bdcbe78")

      ciphertext, tag = BOX.encrypt(NONCE, ptn(1000), AAD)
      fingerprint(ciphertext).should eq("38767857bfcfdb0971793c9d3a8654e078968740f7aff93ce3ab341341a02b15")
      tag.hexstring.should eq("c75dd429e52072766ade646e95b84ac1d035a3f9e3bb0c5e7b7a4a9c1bccdf43")
    end
  end

  describe "#decrypt" do
    it "round-trips" do
      [0, 1, 15, 16, 17, 1000].each do |size|
        ciphertext, tag = BOX.encrypt(NONCE, ptn(size), AAD)
        BOX.decrypt(NONCE, ciphertext, tag, AAD).should eq(ptn(size))
      end
    end

    it "rejects any modification" do
      ciphertext, tag = BOX.encrypt(NONCE, ptn(20), AAD)
      other = Ciphr::TwofishTurboSHAKE.new(flip(KEY, 0))

      expect_raises(Ciphr::AuthenticationError) { other.decrypt(NONCE, ciphertext, tag, AAD) }
      expect_raises(Ciphr::AuthenticationError) { BOX.decrypt(flip(NONCE, 23), ciphertext, tag, AAD) }
      expect_raises(Ciphr::AuthenticationError) { BOX.decrypt(NONCE, ciphertext, tag, "Header") }
      expect_raises(Ciphr::AuthenticationError) { BOX.decrypt(NONCE, ciphertext, tag) }
      expect_raises(Ciphr::AuthenticationError) { BOX.decrypt(NONCE, ciphertext[0, 19], tag, AAD) }
      20.times do |i|
        expect_raises(Ciphr::AuthenticationError) { BOX.decrypt(NONCE, flip(ciphertext, i), tag, AAD) }
      end
      32.times do |i|
        expect_raises(Ciphr::AuthenticationError) { BOX.decrypt(NONCE, ciphertext, flip(tag, i), AAD) }
      end
    end

    it "rejects truncated tags" do
      ciphertext, tag = BOX.encrypt(NONCE, ptn(20), AAD)
      [0, 16, 31].each do |size|
        expect_raises(Ciphr::AuthenticationError) { BOX.decrypt(NONCE, ciphertext, tag[0, size], AAD) }
      end
    end

    it "separates associated data from ciphertext" do
      ciphertext, tag = BOX.encrypt(NONCE, ptn(20), "ab")
      moved = Bytes.new(21)
      moved[0] = 'b'.ord.to_u8
      ciphertext.copy_to(moved + 1)
      expect_raises(Ciphr::AuthenticationError) { BOX.decrypt(NONCE, moved, tag, "a") }
    end
  end

  it "does not show the key in inspect" do
    BOX.inspect.should eq(BOX.to_s)
    BOX.pretty_inspect.should eq(BOX.to_s)
  end

  it "rejects keys and nonces of the wrong size" do
    [0, 31, 33].each do |size|
      expect_raises(ArgumentError, "key") { Ciphr::TwofishTurboSHAKE.new(Bytes.new(size)) }
    end
    [0, 12, 23, 25].each do |size|
      nonce = Bytes.new(size)
      expect_raises(ArgumentError, "nonce") { BOX.encrypt(nonce, "") }
      expect_raises(ArgumentError, "nonce") { BOX.decrypt(nonce, Bytes.empty, Bytes.new(32)) }
      expect_raises(ArgumentError, "nonce") { encrypt_stream(ptn(1), nonce: nonce) }
      expect_raises(ArgumentError, "nonce") { decrypt_stream(ptn(40), nonce: nonce) }
    end
  end

  describe "#encrypt_stream" do
    it "matches the reference implementation" do
      encrypt_stream(ptn(0)).hexstring.should eq(
        "992965f20a5630101615cb4650995bfd5c315f8f05c5ac56935c825a0bfeb0ec")
      encrypt_stream(ptn(16)).hexstring.should eq(
        "1bed5fe766b91669ccfd607956a4aa13d223839c8582a50ea24af35634af9e60" \
        "b68e97da1ec8e8779b6a6e094fac0d27")
      encrypt_stream(ptn(40)).hexstring.should eq(
        "b1cde1c1a2f0a01dbcc6e8087c40f5903157d14bd742976a6122f0f1fc3afe8d" \
        "0a4c7fd1baf5a2d21b740b003dd48504b6bff10037edf8069bc3328da332394a" \
        "260e841ab9e065ee646f1a1ea276118ae1f480eae6bf7062f2c65e285d85c3a6" \
        "f4e267e35185ed71a3197cee1b3e585efe9d28741c65d43bbb4da94ea5ccedb8" \
        "3859b5954b46d2bc")
    end

    it "uses 64 KiB chunks by default" do
      output = IO::Memory.new
      BOX.encrypt_stream(NONCE, IO::Memory.new(ptn(200_000)), output, AAD)
      fingerprint(output.to_slice).should eq("32031d6e46c28125cd909a0b1d95a4a51f525a2922028abf347bb88f58268578")
    end

    it "does not depend on how the input is split into reads" do
      output = IO::Memory.new
      BOX.encrypt_stream(NONCE, SlowIO.new(IO::Memory.new(ptn(100))), output, AAD, chunk_size: 16)
      output.to_slice.should eq(encrypt_stream(ptn(100)))
    end

    it "rejects invalid chunk sizes" do
      [0, -1, Int32::MAX].each do |size|
        expect_raises(ArgumentError, "chunk_size") { encrypt_stream(ptn(1), chunk_size: size) }
      end
    end
  end

  describe "#decrypt_stream" do
    it "round-trips around chunk boundaries" do
      [0, 1, 15, 16, 17, 31, 32, 33, 100].each do |size|
        decrypt_stream(encrypt_stream(ptn(size))).should eq(ptn(size))
      end
    end

    it "rejects a modification of any byte" do
      data = encrypt_stream(ptn(40))
      data.size.times do |i|
        expect_raises(Ciphr::AuthenticationError) { decrypt_stream(flip(data, i)) }
      end
    end

    it "rejects truncation at any point, including chunk boundaries" do
      data = encrypt_stream(ptn(40))
      data.size.times do |size|
        expect_raises(Ciphr::AuthenticationError) { decrypt_stream(data[0, size]) }
      end
    end

    it "rejects reordered, duplicated, dropped and appended chunks" do
      data = encrypt_stream(ptn(64)) # 4 chunks of 16 + 32 bytes
      a, b, c, d = Array.new(4) { |i| data[48 * i, 48] }

      [
        [b, a, c, d], [a, c, b, d], [a, a, b, c, d], [a, c, d], [b, c, d], [a, b, c, d, d], [a, b, c, d, a],
      ].each do |chunks|
        expect_raises(Ciphr::AuthenticationError) { decrypt_stream(Slice.join(chunks)) }
      end
    end

    it "rejects chunks from another stream" do
      data = encrypt_stream(ptn(40)).dup
      encrypt_stream(ptn(40), nonce: flip(NONCE, 0))[0, 48].copy_to(data)
      expect_raises(Ciphr::AuthenticationError) { decrypt_stream(data) }
    end

    it "rejects a different nonce, associated data or chunk size" do
      data = encrypt_stream(ptn(10))
      expect_raises(Ciphr::AuthenticationError) { decrypt_stream(data, nonce: flip(NONCE, 0)) }
      expect_raises(Ciphr::AuthenticationError) { decrypt_stream(data, aad: "Header") }
      expect_raises(Ciphr::AuthenticationError) { decrypt_stream(data, chunk_size: 17) }
    end

    it "writes only authenticated chunks" do
      data = flip(encrypt_stream(ptn(40)), 48) # the second chunk
      output = IO::Memory.new
      expect_raises(Ciphr::AuthenticationError) { decrypt_stream(data, output: output) }
      output.to_slice.should eq(ptn(16))
    end
  end
end
