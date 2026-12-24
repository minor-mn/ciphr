require "./spec_helper"

private def flip(data : Bytes, index)
  data = data.dup
  data[index] ^= 1
  data
end

private def ptn(size)
  Bytes.new(size) { |i| (i % 251).to_u8 }
end

private KEY   = Bytes.new(32, &.to_u8)
private NONCE = Bytes.new(12, &.to_u8)
private AAD   = "header"

describe Ciphr::AES256GCM do
  if Ciphr::AES256GCM.supported?
    box = Ciphr::AES256GCM.new(KEY)

    # Test cases 13 to 16 of the GCM specification (McGrew and Viega)
    it "matches the vectors of the GCM specification" do
      zero = Ciphr::AES256GCM.new(Bytes.new(32))
      ciphertext, tag = zero.encrypt(Bytes.new(12), Bytes.empty)
      ciphertext.should be_empty
      tag.hexstring.should eq("530f8afbc74536b9a963b4f1c4cb738b")

      ciphertext, tag = zero.encrypt(Bytes.new(12), Bytes.new(16))
      ciphertext.hexstring.should eq("cea7403d4d606b6e074ec5d3baf39d18")
      tag.hexstring.should eq("d0d1c8a799996bf0265b98b5d48ab919")

      key = ("feffe9928665731c6d6a8f9467308308" * 2).hexbytes
      nonce = "cafebabefacedbaddecaf888".hexbytes
      plaintext = ("d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a72" \
                   "1c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b391aafd255").hexbytes
      expected = ("522dc1f099567d07f47f37a32a84427d643a8cdcbfe5c0c97598a2bd2555d1aa" \
                  "8cb08e48590dbb3da7b08b1056828838c5f61e6393ba7a0abcc9f662898015ad").hexbytes
      ciphertext, tag = Ciphr::AES256GCM.new(key).encrypt(nonce, plaintext)
      ciphertext.should eq(expected)
      tag.hexstring.should eq("b094dac5d93471bdec1a502270e3cc6c")

      aad = "feedfacedeadbeeffeedfacedeadbeefabaddad2".hexbytes
      ciphertext, tag = Ciphr::AES256GCM.new(key).encrypt(nonce, plaintext[0, 60], aad)
      ciphertext.should eq(expected[0, 60])
      tag.hexstring.should eq("76fc6ece0f4e1768cddf8853bb2d551b")
    end

    # The expected values come from libgcrypt.
    it "matches libgcrypt for a long message" do
      ciphertext, tag = box.encrypt(NONCE, ptn(40_000), AAD)
      Ciphr::Digest::SHA256.hexdigest(ciphertext).should eq(
        "1f98b497922d491f2193ce162427c29c5d64c6851f59d0c29f70172d68013a55")
      tag.hexstring.should eq("e59edfe7d9f4354f6321fee509f5675d")
    end

    it "round-trips around block boundaries" do
      [0, 1, 15, 16, 17, 127, 128, 129, 255, 256, 16_383, 16_384, 16_385].each do |size|
        ciphertext, tag = box.encrypt(NONCE, ptn(size), AAD)
        box.decrypt(NONCE, ciphertext, tag, AAD).should eq(ptn(size))
      end
    end

    it "rejects any modification" do
      ciphertext, tag = box.encrypt(NONCE, ptn(150), AAD)

      ciphertext.size.times do |i|
        expect_raises(Ciphr::AuthenticationError) { box.decrypt(NONCE, flip(ciphertext, i), tag, AAD) }
      end
      tag.size.times do |i|
        expect_raises(Ciphr::AuthenticationError) { box.decrypt(NONCE, ciphertext, flip(tag, i), AAD) }
      end
      [0, 15].each do |size|
        expect_raises(Ciphr::AuthenticationError) { box.decrypt(NONCE, ciphertext, tag[0, size], AAD) }
      end
      expect_raises(Ciphr::AuthenticationError) { box.decrypt(NONCE, ciphertext[0, 149], tag, AAD) }
      expect_raises(Ciphr::AuthenticationError) { box.decrypt(flip(NONCE, 0), ciphertext, tag, AAD) }
      expect_raises(Ciphr::AuthenticationError) { box.decrypt(NONCE, ciphertext, tag, "Header") }
    end

    it "rejects keys and nonces of the wrong size" do
      [0, 16, 24, 31, 33].each do |size|
        expect_raises(ArgumentError, "key") { Ciphr::AES256GCM.new(Bytes.new(size)) }
      end
      [0, 11, 13, 16].each do |size|
        expect_raises(ArgumentError, "nonce") { box.encrypt(Bytes.new(size), "") }
        expect_raises(ArgumentError, "nonce") { box.decrypt(Bytes.new(size), Bytes.empty, Bytes.new(16)) }
      end
    end

    it "does not show the key in inspect" do
      box.inspect.should eq(box.to_s)
      box.pretty_inspect.should eq(box.to_s)
    end
  else
    it "raises without AES instructions" do
      expect_raises(NotImplementedError) { Ciphr::AES256GCM.new(KEY) }
    end
  end
end
