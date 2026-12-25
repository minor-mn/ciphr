require "./spec_helper"

private def flip(data : Bytes, index)
  data = data.dup
  data[index] ^= 1
  data
end

private def ptn(size)
  Bytes.new(size) { |i| (i % 251).to_u8 }
end

private KEY   = Bytes.new(16, &.to_u8)
private NONCE = Bytes.new(12, &.to_u8)
private AAD   = "header"

describe Ciphr::AES128GCM do
  if Ciphr::AES128GCM.supported?
    box = Ciphr::AES128GCM.new(KEY)

    # Test cases 1 to 4 of the GCM specification (McGrew and Viega)
    it "matches the vectors of the GCM specification" do
      zero = Ciphr::AES128GCM.new(Bytes.new(16))
      ciphertext, tag = zero.encrypt(Bytes.new(12), Bytes.empty)
      ciphertext.should be_empty
      tag.hexstring.should eq("58e2fccefa7e3061367f1d57a4e7455a")

      ciphertext, tag = zero.encrypt(Bytes.new(12), Bytes.new(16))
      ciphertext.hexstring.should eq("0388dace60b6a392f328c2b971b2fe78")
      tag.hexstring.should eq("ab6e47d42cec13bdf53a67b21257bddf")

      key = "feffe9928665731c6d6a8f9467308308".hexbytes
      nonce = "cafebabefacedbaddecaf888".hexbytes
      plaintext = ("d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a72" \
                   "1c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b391aafd255").hexbytes
      expected = ("42831ec2217774244b7221b784d0d49ce3aa212f2c02a4e035c17e2329aca12e" \
                  "21d514b25466931c7d8f6a5aac84aa051ba30b396a0aac973d58e091473f5985").hexbytes
      ciphertext, tag = Ciphr::AES128GCM.new(key).encrypt(nonce, plaintext)
      ciphertext.should eq(expected)
      tag.hexstring.should eq("4d5c2af327cd64a62cf35abd2ba6fab4")

      aad = "feedfacedeadbeeffeedfacedeadbeefabaddad2".hexbytes
      ciphertext, tag = Ciphr::AES128GCM.new(key).encrypt(nonce, plaintext[0, 60], aad)
      ciphertext.should eq(expected[0, 60])
      tag.hexstring.should eq("5bc94fbc3221a5db94fae95ae7121a47")
    end

    # The expected values come from OpenSSL.
    it "matches OpenSSL for a long message" do
      ciphertext, tag = box.encrypt(NONCE, ptn(40_000), AAD)
      Ciphr::Digest::SHA256.hexdigest(ciphertext).should eq(
        "f9159935d8254b9607493637fdc4eb3f31410c9cd1c3764bdcc3beb1f6bf040b")
      tag.hexstring.should eq("48c5396b6147766de4e1bb75dc4072f9")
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
      [0, 15, 17, 24, 32].each do |size|
        expect_raises(ArgumentError, "key") { Ciphr::AES128GCM.new(Bytes.new(size)) }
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
      expect_raises(NotImplementedError) { Ciphr::AES128GCM.new(KEY) }
    end
  end
end
