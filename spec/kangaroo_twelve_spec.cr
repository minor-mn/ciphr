require "./spec_helper"

# Test vectors are from RFC 9861, section 5.

private def ptn(size)
  Bytes.new(size) { |i| (i % 251).to_u8 }
end

private def ff(size)
  Bytes.new(size, 0xff_u8)
end

private def hex(string)
  string.delete(' ').downcase
end

private def turbo128(message, domain : UInt8 = 0x1f_u8, size = 32)
  Ciphr::Digest::TurboSHAKE128.new(domain: domain, digest_size: size).update(message).final
end

private def turbo256(message, domain : UInt8 = 0x1f_u8, size = 64)
  Ciphr::Digest::TurboSHAKE256.new(domain: domain, digest_size: size).update(message).final
end

private def kt128(message, customization = Bytes.empty, size = 32)
  Ciphr::Digest::KT128.new(customization: customization, digest_size: size).update(message).final
end

private def kt256(message, customization = Bytes.empty, size = 64)
  Ciphr::Digest::KT256.new(customization: customization, digest_size: size).update(message).final
end

describe Ciphr::Digest::TurboSHAKE128 do
  it "matches the RFC 9861 vectors" do
    {
      turbo128("")                     => "1E415F1C5983AFF2169217277D17BB53 8CD945A397DDEC541F1CE41AF2C1B74C",
      turbo128("", size: 10032)[-32..] => "A3B9B0385900CE761F22AED548E754DA 10A5242D62E8C658E3F3A923A7555607",
      turbo128(ptn(1))                 => "55CEDD6F60AF7BB29A4042AE832EF3F5 8DB7299F893EBB9247247D856958DAA9",
      turbo128(ptn(17))                => "9C97D036A3BAC819DB70EDE0CA554EC6 E4C2A1A4FFBFD9EC269CA6A111161233",
      turbo128(ptn(17**2))             => "96C77C279E0126F7FC07C9B07F5CDAE1 E0BE60BDBE10620040E75D7223A624D2",
      turbo128(ptn(17**3))             => "D4976EB56BCF118520582B709F73E1D6 853E001FDAF80E1B13E0D0599D5FB372",
      turbo128(ptn(17**5))             => "B97A906FBF83EF7C812517ABF3B2D0AE A0C4F60318CE11CF103925127F59EECD",
      turbo128(ff(3), domain: 0x01_u8) => "BF323F940494E88EE1C540FE660BE8A0 C93F43D15EC006998462FA994EED5DAB",
      turbo128(ff(1), domain: 0x06_u8) => "8EC9C66465ED0D4A6C35D13506718D68 7A25CB05C74CCA1E42501ABD83874A67",
      turbo128(ff(7), domain: 0x0b_u8) => "8DEEAA1AEC47CCEE569F659C21DFA8E1 12DB3CEE37B18178B2ACD805B799CC37",
      turbo128(ff(3), domain: 0x7f_u8) => "16274CC656D44CEFD422395D0F9053BD A6D28E122ABA15C765E5AD0E6EAF26F9",
    }.each { |actual, expected| actual.hexstring.should eq(hex(expected)) }
  end
end

describe Ciphr::Digest::TurboSHAKE256 do
  it "matches the RFC 9861 vectors" do
    {
      turbo256("")                     => "367A329DAFEA871C7802EC67F905AE13 C57695DC2C6663C61035F59A18F8E7DB 11EDC0E12E91EA60EB6B32DF06DD7F00 2FBAFABB6E13EC1CC20D995547600DB0",
      turbo256("", size: 10032)[-32..] => "ABEFA11630C661269249742685EC082F 207265DCCF2F43534E9C61BA0C9D1D75",
      turbo256(ptn(17**2))             => "66B810DB8E90780424C0847372FDC957 10882FDE31C6DF75BEB9D4CD9305CFCA E35E7B83E8B7E6EB4B78605880116316 FE2C078A09B94AD7B8213C0A738B65C0",
      turbo256(ptn(17**5))             => "ADD53B06543E584B5823F626996AEE50 FE45ED15F20243A7165485ACB4AA76B4 FFDA75CEDF6D8CDC95C332BD56F4B986 B58BB17D1778BFC1B1A97545CDF4EC9F",
      turbo256(ff(7), domain: 0x0b_u8) => "BB36764951EC97E9D85F7EE9A67A7718 FC005CF42556BE79CE12C0BDE50E5736 D6632B0D0DFB202D1BBB8FFE3DD74CB0 0834FA756CB03471BAB13A1E2C16B3C0",
    }.each { |actual, expected| actual.hexstring.should eq(hex(expected)) }
  end
end

describe Ciphr::Digest::KT128 do
  it "matches the RFC 9861 vectors" do
    {
      kt128("")                     => "1AC2D450FC3B4205D19DA7BFCA1B3751 3C0803577AC7167F06FE2CE1F0EF39E5",
      kt128("", size: 10032)[-32..] => "E8DC563642F7228C84684C898405D3A8 34799158C079B12880277A1D28E2FF6D",
      kt128(ptn(1))                 => "2BDA92450E8B147F8A7CB629E784A058 EFCA7CF7D8218E02D345DFAA65244A1F",
      kt128(ptn(17**3))             => "CB552E2EC77D9910701D578B457DDF77 2C12E322E4EE7FE417F92C758F0D59D0",
      kt128(ptn(17**4))             => "8701045E22205345FF4DDA05555CBB5C 3AF1A771C2B89BAEF37DB43D9998B9FE",
      kt128(ptn(17**5))             => "844D610933B1B9963CBDEB5AE3B6B05C C7CBD67CEEDF883EB678A0A8E0371682",
      kt128("", ptn(1))             => "FAB658DB63E94A246188BF7AF69A1330 45F46EE984C56E3C3328CAAF1AA1A583",
      kt128(ff(1), ptn(41))         => "D848C5068CED736F4462159B9867FD4C 20B808ACC3D5BC48E0B06BA0A3762EC4",
      kt128(ff(7), ptn(41**3))      => "75D2F86A2E644566726B4FBCFC5657B9 DBCF070C7B0DCA06450AB291D7443BCF",
      kt128(ptn(8191))              => "1B577636F723643E990CC7D6A6598374 36FD6A103626600EB8301CD1DBE553D6",
      kt128(ptn(8192))              => "48F256F6772F9EDFB6A8B661EC92DC93 B95EBD05A08A17B39AE3490870C926C3",
      kt128(ptn(8192), ptn(8189))   => "3ED12F70FB05DDB58689510AB3E4D23C 6C6033849AA01E1D8C220A297FEDCD0B",
      kt128(ptn(8192), ptn(8190))   => "6A7C1B6A5CD0D8C9CA943A4A216CC646 04559A2EA45F78570A15253D67BA00AE",
    }.each { |actual, expected| actual.hexstring.should eq(hex(expected)) }
  end
end

describe Ciphr::Digest::KT256 do
  it "matches the RFC 9861 vectors" do
    {
      kt256("")                     => "B23D2E9CEA9F4904E02BEC06817FC10C E38CE8E93EF4C89E6537076AF8646404 E3E8B68107B8833A5D30490AA3348235 3FD4ADC7148ECB782855003AAEBDE4A9",
      kt256("", size: 10064)[-64..] => "AD4A1D718CF950506709A4C33396139B 4449041FC79A05D68DA35F1E453522E0 56C64FE94958E7085F2964888259B993 2752F3CCD855288EFEE5FCBB8B563069",
      kt256(ptn(17**5))             => "9473831D76A4C7BF77ACE45B59F1458B 1673D64BCD877A7C66B2664AA6DD149E 60EAB71B5C2BAB858C074DED81DDCE2B 4022B5215935C0D4D19BF511AEEB0772",
      kt256(ptn(8191))              => "3081434D93A4108D8D8A3305B89682CE BEDC7CA4EA8A3CE869FBB73CBE4A58EE F6F24DE38FFC170514C70E7AB2D01F03 812616E863D769AFB3753193BA045B20",
      kt256(ptn(8192))              => "C6EE8E2AD3200C018AC87AAA031CDAC2 2121B412D07DC6E0DCCBB53423747E9A 1C18834D99DF596CF0CF4B8DFAFB7BF0 2D139D0C9035725ADC1A01B7230A41FA",
      kt256(ptn(8192), ptn(8189))   => "74E47879F10A9C5D11BD2DA7E194FE57 E86378BF3C3F7448EFF3C576A0F18C5C AAE0999979512090A7F348AF4260D4DE 3C37F1ECAF8D2C2C96C1D16C64B12496",
      kt256(ptn(8192), ptn(8190))   => "F4B5908B929FFE01E0F79EC2F21243D4 1A396B2E7303A6AF1D6399CD6C7A0A2D D7C4F607E8277F9C9B1CB4AB9DDC59D4 B92D1FC7558441F1832C3279A4241B8B",
    }.each { |actual, expected| actual.hexstring.should eq(hex(expected)) }
  end
end

{% for name in %w(TurboSHAKE128 TurboSHAKE256 KT128 KT256) %}
  describe Ciphr::Digest::{{ name.id }} do
    it "gives the same result when fed in uneven chunks" do
      data = ptn(30000)
      digest = Ciphr::Digest::{{ name.id }}.new
      offset = 0
      step = 1
      while offset < data.size
        count = Math.min(step, data.size - offset)
        digest.update(data[offset, count])
        offset += count
        step = step * 3 % 211 + 1
      end
      digest.final.should eq(Ciphr::Digest::{{ name.id }}.digest(data))
    end

    it "can be reused after reset" do
      digest = Ciphr::Digest::{{ name.id }}.new
      digest.update(ptn(20000)).final
      digest.reset
      digest.update("abc").final.should eq(Ciphr::Digest::{{ name.id }}.digest("abc"))
    end

    it "can be duplicated mid-stream" do
      digest = Ciphr::Digest::{{ name.id }}.new.update(ptn(9000))
      copy = digest.dup
      digest.update("other")
      copy.final.should eq(Ciphr::Digest::{{ name.id }}.digest(ptn(9000)))
    end

    it "rejects a non-positive digest_size" do
      expect_raises(ArgumentError, "digest_size") { Ciphr::Digest::{{ name.id }}.new(digest_size: 0) }
    end
  end
{% end %}

describe Ciphr::Digest::TurboSHAKE do
  it "rejects a domain outside 0x01..0x7f" do
    [0x00_u8, 0x80_u8].each do |domain|
      expect_raises(ArgumentError, "domain") { Ciphr::Digest::TurboSHAKE128.new(domain: domain) }
      expect_raises(ArgumentError, "domain") { Ciphr::Digest::TurboSHAKE256.new(domain: domain) }
    end
  end
end
