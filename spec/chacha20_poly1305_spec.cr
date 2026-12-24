require "./spec_helper"

private def hex(string)
  string.delete(' ').hexbytes
end

private def flip(data : Bytes, index)
  data = data.dup
  data[index] ^= 1
  data
end

private KEY       = Bytes.new(32) { |i| (0x80 + i).to_u8 }
private NONCE     = "070000004041424344454647".hexbytes
private AAD       = "50515253c0c1c2c3c4c5c6c7".hexbytes
private BOX       = Ciphr::ChaCha20Poly1305.new(KEY)
private PLAINTEXT = "Ladies and Gentlemen of the class of '99: If I could offer you " \
                    "only one tip for the future, sunscreen would be it."

private def poly1305(r : String, data : String, s = "00" * 16)
  poly1305 = Ciphr::ChaCha20Poly1305::Poly1305.new(hex(r + s))
  poly1305.update(hex(data))
  tag = Bytes.new(16)
  poly1305.final(tag)
  tag
end

describe Ciphr::ChaCha20Poly1305 do
  it "matches the RFC 8439 section 2.8.2 vector" do
    ciphertext, tag = BOX.encrypt(NONCE, PLAINTEXT, AAD)
    ciphertext.should eq(hex(
      "d31a8d34648e60db7b86afbc53ef7ec2 a4aded51296e08fea9e2b5a736ee62d6" \
      "3dbea45e8ca9671282fafb69da92728b 1a71de0a9e060b2905d6a5b67ecd3b36" \
      "92ddbd7f2d778b8c9803aee328091b58 fab324e4fad675945585808b4831d7bc" \
      "3ff4def08e4b7a9de576d26586cec64b 6116"))
    tag.hexstring.should eq("1ae10b594f09e26a7e902ecbd0600691")
  end

  it "decrypts the RFC 8439 appendix A.5 vector" do
    box = Ciphr::ChaCha20Poly1305.new(hex(
      "1c9240a5eb55d38af333888604f6b5f0 473917c1402b80099dca5cbc207075c0"))
    plaintext = box.decrypt(
      hex("000000000102030405060708"),
      hex("64a0861575861af460f062c79be643bd 5e805cfd345cf389f108670ac76c8cb2" \
          "4c6cfc18755d43eea09ee94e382d26b0 bdb7b73c321b0100d4f03b7f355894cf" \
          "332f830e710b97ce98c8a84abd0b9481 14ad176e008d33bd60f982b1ff37c855" \
          "9797a06ef4f0ef61c186324e2b350638 3606907b6a7c02b0f9f6157b53c867e4" \
          "b9166c767b804d46a59b5216cde7a4e9 9040c5a40433225ee282a1b0a06c523e" \
          "af4534d7f83fa1155b0047718cbc546a 0d072b04b3564eea1b422273f548271a" \
          "0bb2316053fa76991955ebd63159434e cebb4e466dae5a1073a6727627097a10" \
          "49e617d91d361094fa68f0ff77987130 305beaba2eda04df997b714d6c6f2c29" \
          "a6ad5cb4022b02709b"),
      hex("eead9d67890cbb22392336fea1851f38"),
      hex("f33388860000000000004e91"))
    String.new(plaintext).should start_with("Internet-Drafts are draft documents valid for a maximum of ")
  end

  it "matches the RFC 8439 appendix A.4 one-time key vectors" do
    block = Bytes.new(32)
    Ciphr::ChaCha20Poly1305::ChaCha20.new(Bytes.new(32), Bytes.new(12)).block(0_u32, block)
    block.should eq(hex("76b8e0ada0f13d90405d6ae55386bd28 bdd219b8a08ded1aa836efcc8b770dc7"))
  end

  it "matches the RFC 8439 appendix A.3 vectors for Poly1305 carries" do
    one = "01" + "00" * 15
    two = "02" + "00" * 15

    poly1305(one, "ff" * 16 + "f0" + "ff" * 15 + "11" + "00" * 15).should eq(hex("05" + "00" * 15))
    poly1305(one, "ff" * 16 + "fb" + "fe" * 15 + "01" * 16).should eq(Bytes.new(16))
    poly1305(two, "fd" + "ff" * 15).should eq(hex("fa" + "ff" * 15))

    r = "0100000000000000 0400000000000000"
    data = "e33594d7505e43b9 0000000000000000 3394d7505e4379cd 0100000000000000" + "00" * 16
    poly1305(r, data + one).should eq(hex("1400000000000000 5500000000000000"))
    poly1305(r, data).should eq(hex("13" + "00" * 15))
  end

  # Other specs only cover the implementation that this CPU selects.
  it "computes 16 blocks at once like single blocks, with and without AVX2" do
    random = Random.new(1)
    # The last counter wraps around within the 16 blocks.
    [0_u32, 1_u32, random.rand(UInt32), UInt32::MAX - 7].each do |counter|
      cipher = Ciphr::ChaCha20Poly1305::ChaCha20.new(random.random_bytes(32), random.random_bytes(12))
      src = random.random_bytes(1024)
      expected = Bytes.new(1024)
      16.times { |i| cipher.block(counter &+ i, expected[64 * i, 64]) }
      expected.map_with_index! { |byte, i| byte ^ src[i] }

      dst = Bytes.new(1024)
      cipher.xor_16blocks(counter, src, dst)
      dst.should eq(expected)

      if Ciphr::CPU::AVX2
        dst = Bytes.new(1024)
        cipher.xor_16blocks_avx2(counter, src, dst)
        dst.should eq(expected)
      end
    end
  end

  it "round-trips around block boundaries" do
    [0, 1, 15, 16, 17, 63, 64, 65, 1000, 1023, 1024, 1025, 2100].each do |size|
      data = Bytes.new(size) { |i| (i % 251).to_u8 }
      ciphertext, tag = BOX.encrypt(NONCE, data, AAD)
      BOX.decrypt(NONCE, ciphertext, tag, AAD).should eq(data)
    end
  end

  it "rejects any modification" do
    ciphertext, tag = BOX.encrypt(NONCE, PLAINTEXT, AAD)
    other = Ciphr::ChaCha20Poly1305.new(flip(KEY, 0))

    expect_raises(Ciphr::AuthenticationError) { other.decrypt(NONCE, ciphertext, tag, AAD) }
    expect_raises(Ciphr::AuthenticationError) { BOX.decrypt(flip(NONCE, 11), ciphertext, tag, AAD) }
    expect_raises(Ciphr::AuthenticationError) { BOX.decrypt(NONCE, ciphertext, tag, flip(AAD, 0)) }
    expect_raises(Ciphr::AuthenticationError) { BOX.decrypt(NONCE, ciphertext, tag) }
    expect_raises(Ciphr::AuthenticationError) { BOX.decrypt(NONCE, ciphertext[0..-2], tag, AAD) }
    ciphertext.size.times do |i|
      expect_raises(Ciphr::AuthenticationError) { BOX.decrypt(NONCE, flip(ciphertext, i), tag, AAD) }
    end
    tag.size.times do |i|
      expect_raises(Ciphr::AuthenticationError) { BOX.decrypt(NONCE, ciphertext, flip(tag, i), AAD) }
      expect_raises(Ciphr::AuthenticationError) { BOX.decrypt(NONCE, ciphertext, tag[0, i], AAD) }
    end
  end

  it "rejects keys and nonces of the wrong size" do
    [0, 31, 33].each do |size|
      expect_raises(ArgumentError, "key") { Ciphr::ChaCha20Poly1305.new(Bytes.new(size)) }
    end
    [0, 8, 11, 13, 24].each do |size|
      expect_raises(ArgumentError, "nonce") { BOX.encrypt(Bytes.new(size), "") }
      expect_raises(ArgumentError, "nonce") { BOX.decrypt(Bytes.new(size), Bytes.empty, Bytes.new(16)) }
    end
  end

  it "does not show the key in inspect" do
    BOX.inspect.should eq(BOX.to_s)
    BOX.pretty_inspect.should eq(BOX.to_s)
  end
end
