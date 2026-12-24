require "./spec_helper"

# From an independent implementation in Python
private KEY       = "01dcb5bd8115010630b0ae77f2df65a077ada2857ebf5f33fec9965e5de8d3dfa1987ca2804cc514b688743c7f956601011da1412c476bc37851908494d2caae".hexbytes
private PACKET    = "d2117370d8f3d540bd8ea3f190785a9ccb1fb105af89f0f5".hexbytes
private ENCRYPTED = "d215d9450dff376a0966cad3a7e2b3b4b6f54c4355067fea3a5ec8d14242c78672b1368cb617733c".hexbytes

describe Ciphr::OpenSSHChaCha20Poly1305 do
  it "encrypts and decrypts a packet" do
    box = Ciphr::OpenSSHChaCha20Poly1305.new(KEY)
    box.encrypt(0, PACKET).should eq ENCRYPTED
    box.decrypt_length(0, ENCRYPTED[0, 4]).should eq 0xd2117370_u32
    box.decrypt(0, ENCRYPTED[0, 24], ENCRYPTED + 24).should eq PACKET + 4
  end

  it "rejects modified packets and other sequence numbers" do
    box = Ciphr::OpenSSHChaCha20Poly1305.new(KEY)
    ENCRYPTED.size.times do |i|
      modified = ENCRYPTED.dup
      modified[i] ^= 1
      expect_raises(Ciphr::AuthenticationError) { box.decrypt(0, modified[0, 24], modified + 24) }
    end
    expect_raises(Ciphr::AuthenticationError) { box.decrypt(1, ENCRYPTED[0, 24], ENCRYPTED + 24) }
  end
end
