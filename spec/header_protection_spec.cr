require "./spec_helper"

# The header protection of QUIC, with the examples of RFC 9001, appendix A.
describe "header protection" do
  it "encrypts one block with AES-128" do
    next unless Ciphr::AES128GCM.supported?
    box = Ciphr::AES128GCM.new("9f50449e04a0e810283a1e9933adedd2".hexbytes)
    box.encrypt_block("d1b1c98dd7689fb8ec11d242b123dc9b".hexbytes)[0, 5].hexstring.should eq("437b9aec36")
    # FIPS 197, appendix C.1
    box = Ciphr::AES128GCM.new("000102030405060708090a0b0c0d0e0f".hexbytes)
    box.encrypt_block("00112233445566778899aabbccddeeff".hexbytes).hexstring.should eq("69c4e0d86a7b0430d8cdb78070b4c55a")
    expect_raises(ArgumentError) { box.encrypt_block(Bytes.new(15)) }
  end

  it "encrypts one block with AES-256" do
    next unless Ciphr::AES256GCM.supported?
    # FIPS 197, appendix C.3
    box = Ciphr::AES256GCM.new("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f".hexbytes)
    box.encrypt_block("00112233445566778899aabbccddeeff".hexbytes).hexstring.should eq("8ea2b7ca516745bfeafc49904b496089")
  end

  it "returns the key stream of ChaCha20" do
    key = "25a282b9e82f06f21f488917a4fc8f1b73573685608597d0efcb076b0ab7a7a4".hexbytes
    sample = "5e5cd55c41f69080575d7999c25a5bfb".hexbytes
    counter = IO::ByteFormat::LittleEndian.decode(UInt32, sample[0, 4])
    Ciphr::ChaCha20Poly1305.key_stream(key, sample[4, 12], counter, 5).hexstring.should eq("aefefe7d03")
    expect_raises(ArgumentError) { Ciphr::ChaCha20Poly1305.key_stream(key, sample, counter, 5) }
  end
end
