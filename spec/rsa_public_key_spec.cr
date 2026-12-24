require "./spec_helper"

private E = "010001"

private N = "cc59a0e29b9d07d4d769a2ac0d34d33ecc0643722dbbdd65897f30b8081d9081230d9e5d877eae6a98c3a79c73b124f0" \
            "f6f556b908c43a9ef3f73573b8d991359d01a000a98062f008f3c053d5f785691e939848ec32849dddbbbb6b42c27a02" \
            "ae1ea0fbbcf2222ad89f75b5d2e270e156a1fb61bc5af44a37752a9ee5eb7e92664ff7fa7a3e5936a682f707ce1510aa" \
            "ca7196c50940938a3ab35dfcac9e623ee97781f5b9a263a36c181ae7970d51aa247d9d7bd0ac692f07885c3e7908417f" \
            "0f930baaf7014022a272c9b862a6cb5ddc8418fe53a0bb77739d48aff698e91626872e9e469dd29af738132ec1b0f23d" \
            "0d3c4c9cd782674f45394855fed4089f"

# Signature of "sample" by `openssl dgst -sha256 -sign`.
private SIGNATURE = "bd82da4f2d3448789bcde7a03782a81536db78c00a68136a8c6d35f783a3f0389e5d38ab16894bb264799462146e4766" \
                    "3b19e893fbbc25bdf5888f2a561b32ae236eb67627b06fe3673e551ca8e7044855a32a69a169d5f9db52b9e6dc496854" \
                    "bb0a29d025c7a8ef2815af91b5e93737751a85266049f2943a3cf7a72a14a349efdb88725e5d42ea3ea75dfe132d77f9" \
                    "21913165538f30034768b19caf5ab19d840267424d4b50434725b0dd5d64b0e54a113f813fa6c002116efcb5d490a3cc" \
                    "531367e1f609f57aba4e258b3d4892800205abdaa840c740081304ba6abf6780978804e3d9e0d27a4796215f6d6c3dcd" \
                    "07192bb89a540ddd7e77253773c0e0f0"

# Made with the private key, but with an invalid encoding of the hash of "sample".
private FORGED = {
  "block type 2" => "88bcc5539aa177c1e3795ac2fbf268bf2ab6e429608632d4edffb19a425697560bc577685ee22c83612b9d0adad5511d" \
                    "ef9239f6377eab8e2ff2af0cf75350605d0a71b634ed5bb76410a5df061f93d47d5ca3d59a48d91b1b8e0491faf9cd08" \
                    "74fe29728a1d9ea7241ace4bbb919a1afc3d3348c6feae37a8f649bc4532210b6a2475ba8046e8bef8a0c492074c517a" \
                    "dbbeb307369556c3dd7d4100402c66f3f2d6e76fd07ae5ae8f80c6bb4d9c3c5a3ded4918fb1f7e68afc0b303b498bad4" \
                    "43c5ce1f1ba745a05bd562a83a4b49d78783dce6750443dffc0457d6fdf916e0c4801c75a943bb88432a60092d646b43" \
                    "e7c60059db617d34aad6a07af135b4f0",
  "short padding with garbage after the hash" => "b7681dd0eaf8440b200cf3a3eaf4d692f79893914d96c9ba2b92cc49c06e3bec0feebc0900db436e89e15bf835aefb63" \
                                                 "4d4af8c668dcfd657b5f252d88ec3c772412aad3195e46412d736b8b8a2614faffb0331892bf1ed9671ae521e743fb16" \
                                                 "b1cbff4ac29850d42832c7016f91bdc35d52d7249f81f3a7cb42f1e2194445ba6de75c04d97c635d6e1a910220331376" \
                                                 "cb57c3ad5b098047b25cc647751da351afa6a511f0faaa60cc46013f6dc55b0fb3a392af8e127ed8cc7f68e7db1784be" \
                                                 "f71e98688239e2b18869995c50302e10062411d77f8c38ed35b00767b26b28b4c501631cd7b4b40549f845bed4992320" \
                                                 "f8080efdbc329a60a577e03b7633ca24",
  "short padding with garbage before the DigestInfo" => "33bc9d13492d19a05186ddc3b7cd9d01c5ad76bbea5660c59968874beffe740fa515b2afea609d3bdc54653cdbcc0ef8" \
                                                        "d781661dd2e9bbe500f0a143f69c11355d96ef83075941247d74bca1a9dc79771224ab0505df39baa4224c335528f024" \
                                                        "18ae617cd1bd0edc160de7d9cf54a078e2a69977491f1a1d89645ed1ee5d1900669e74eda849ed36d9359c70fe26a72a" \
                                                        "436b26638e4fc881cb9eccdd84f70306ec530a9ca78d0f4b02bf7248fce237d691b2532420e1328ba002e647ebc0a7d1" \
                                                        "d0653f872626b223e15402895a3874745021cb6856454a03c613b30532d51f22065f3487a9ae03aa2bbef47006c2fb97" \
                                                        "734a13ec22b2f37793b8aeee9835fb25",
  "a DigestInfo without NULL parameters" => "8cc2d2f665436ba3a7c08166141447a8f3211f83a7c57d9b31a4191e95e28c3e1f6156c902ef81ea87eef41521861b7e" \
                                            "fab112de009fe8a7979552d152908f7ad8108782a5bdafba0e7a4126e82f2497815c05203bc96b7713b420507cc6e1c7" \
                                            "56d915a915d4fff9e49a86f4ea28f9881a165dbe3e2c34f6a319c93bcc42687596c4844e57297cb4f966c17ed45f4c31" \
                                            "6487f42c1f3c9556e793c202131a020829baa559f7130d54a9fa6ad99221cc2f76985300d7cef51e64acd0de6265079a" \
                                            "e020709ebac30f7cbbb2070f1cb5a6c0cef19502264d78bb004ce6fecd6af2e1ad481b667840a8f4564abadb01982477" \
                                            "90640139db92fc98f639a13be38b574e",
  "a SHA-1 DigestInfo" => "3644e1092183189b2f0476964b04e38e525d71d6e540f0940be8b103845e7fd4be60c27597f51dfcec8080e9d3857b0b" \
                          "97074cb51827131cb41d7a1d2f49f58f10ee7846e0306cce324986695aba21e9b4f8b7fd0e594f9190610a2bb0519124" \
                          "71e63b05dc1f655fdc4d09bc77824cbc2a3e88faee13411f7282d460db62d4ab65ed5ec06e7c5537a36ca3d40d446b82" \
                          "59e376297d4dd2b55f3dae620fda7a4ab017b5de53f510282c1ac0daf3e003687dbd62fb5c9dcab6ba77d8c3d339d4bd" \
                          "f37da549f32efbb0086cb5719d684c944be9ab31694a1360ca110773779f17e937b5bbc335d9fb9a1f3fe5f7bf32ea43" \
                          "2929e577350fe6f904239dc2578b69cc",
  "the hash of another message" => "a21e768b56a44164d97836aec217842f1c3591a8bb8f7caeb6319de2375fd32886da2f436d4965f214390f980b185e6c" \
                                   "61a481d3e0786760ef517bf78ce0061916d6e1e0834c76cb5b6156fc348e0248ecbdf3f3dd8082802c45d7d68cd94b74" \
                                   "725705b9ac19cc6859fbedc37caa49e571d0bb44e4a74f836b5a2ecb48c9813c320b54a0b11d3e98fd4f99f6ee6209e3" \
                                   "b0fda973d0ebd0e25ee715a1e291947c77823b107cd8eebe5aeffa0b8364572130b27231ba5fde7ac31b34dc10d40186" \
                                   "701a7d4c85b6ac156dc4839d93ea17bea501eda7ee460f0efa1ec7f2b77a8b8ac028d1fab3db69fc027fb8e8d246041d" \
                                   "8db44c01f5897bd2a730610ff6746c86",
}

# {n, e, signature of "sample"}
private OTHER_KEYS = {
  "e = 3" => {"a01d63a5353b5772cf17968243150dc7a2da03e07f08f9feff6492aedc0cb0fae21b43edf1a8b7f4bc138a257a041b7c" \
              "5524ad3bfe626f4218d2abbaedd9b4714abd15425c09087ccb9f20e19019a1ea8e87c69d71fb03147a234de03ddc8473" \
              "c04b43b34a7de0d5dd188217b93fdf715e7a2bb92d09b4cce0957661ade9775ada3c7d83722425af347d4e60441636ee" \
              "2de937fa2aead0f49012327e80227014d5001a8e63d45b9e0eaf587b199fb716cff616042675b882e18c1824c42d6420" \
              "5dc200fade65b50ed81f61f3bb27d2d190632249427a2046328e6f847c9831be9a65a48ed4ad6bb9ac891b5a93da108c" \
              "5c8cae0981242ac2b1bb06f18b4b271f",
              "03",
              "9c77ec42122ef845cc11baec5281d8db2d9757a908b85a48531d9b90f6fd15a8ebb70e13855d29c93010364c9fd33aad" \
              "1fe509ba8e43603b2b689c8fbd7ccde223df623600723162e6b2f56965425c6594b6c11a7cffd0b3ae1ccd6daf36ff21" \
              "6318cf4d0349eb7e1b61ea1d3119682e8f834958245a4a826af6820c5bbe0a02cd3f9d1b733dc53dca3c850e27252aa4" \
              "6285279a53694bebfd884f4b022683b757a2f72a0498a5a805196bdd18483db86a52edf74e1d46323ea5e58b250b50bf" \
              "ab8cf238e84e935a87c7abb23780703bcf0e817646aee3b8ef675be0bf387f2ddee88c89b8652228d54a3024ddc929d8" \
              "c147425483f89b3dc360c48cc2cb6cd7"},
  "a 2049-bit modulus" => {"00aee7ab419f7295a7941bc1f7856e067ccf165fba3e3495467b908f4195d67e83c005468127ddea3265a501518a8528" \
                           "ff0be3a186626ad9a10b98e5dc75fc03f814e698bb174529221c85d73bbdf46004bd27337ff26081db3ff212017c4f9d" \
                           "c04bb23ed63c50417c550cef4e770abd2b26bb630e490580be7d1b7c81269669168ac735837a8bfdf4da6ec83471642f" \
                           "d3fbe4cdafda234ab711f8ded954c385e10f67afcdd51472eaf00b4a19bd060972f8e4f5019dd4e693202bf4ffe67371" \
                           "b2b0df730ea36ac88844e4e116b6635b94d7a7222f57899cfcb1732094710bfb25c40064a3f246033d4abe9124469dea" \
                           "9fcfd25e66e4a6883e147e9eec8d98bc2d",
                           "010001",
                           "803c95f90e81331f3e01a05c6f7f0a8e10a9af1af97fe3a7f094ae99d327e2e829e9f9eaca542f09149ee0f2e594ee68" \
                           "2e85485925b3a318df64efae446ee946e6e9d9053eb36a0b3f124c677ce930b987ab3a98bf11ed2ce3c6830f1d3798b1" \
                           "7319141f089aaa8d4cb75b9a097af3cb6b8152edff3ddcfa99cf7338fbb505cac3794f7804fb7a18f7765d17a2d4b0d0" \
                           "f0e9cc44e5af4c89787a41dfed0a34d7157e89e44abaf6fbb7206babdb600ad19962f93f56564c1d60c3756a902d01c2" \
                           "0c010668d31d88574d721394cea941d8ab6fb068133dc0fe464b1363487800cef656c322b532ab2a858891eea17ac119" \
                           "7ceb532d2caaa389e6415f37b8e82c92"},
}

private def key(n = N, e = E)
  Ciphr::RSA::PublicKey.new(n.hexbytes, e.hexbytes)
end

private def flip(data : Bytes, index)
  data = data.dup
  data[index] ^= 1
  data
end

# Returns the big-endian sum of two integers of the same size.
private def add(a : Bytes, b : Bytes) : Bytes
  sum = Bytes.new(a.size)
  carry = 0
  (a.size - 1).downto(0) do |i|
    carry += a[i].to_i + b[i]
    sum[i] = carry.to_u8!
    carry >>= 8
  end
  raise "overflow" unless carry == 0
  sum
end

describe Ciphr::RSA::PublicKey do
  describe ".new" do
    it "ignores leading zeros" do
      padded = key("0000" + N, "00" + E)
      padded.n.should eq(N.hexbytes)
      padded.e.should eq(E.hexbytes)
      padded.verify("sample", SIGNATURE.hexbytes).should be_true
    end

    it "rejects invalid moduli" do
      ["", "00", "ff" * 255, "7f" + "ff" * 255, "01" + "ff" * 2048, N[0..-3] + "00"].each do |n|
        expect_raises(Ciphr::RSA::InvalidPublicKey, "modulus") { key(n: n) }
        Ciphr::RSA::PublicKey.new?(n.hexbytes, E.hexbytes).should be_nil
      end
    end

    it "rejects invalid exponents" do
      ["", "00", "01", "02", "010000", "01" * 9].each do |e|
        expect_raises(Ciphr::RSA::InvalidPublicKey, "exponent") { key(e: e) }
      end
    end
  end

  describe "#verify" do
    it "verifies OpenSSL signatures" do
      key.verify("sample", SIGNATURE.hexbytes).should be_true
      OTHER_KEYS.each_value do |n, e, signature|
        key(n, e).verify("sample", signature.hexbytes).should be_true
      end
    end

    it "rejects another message, key or signature" do
      signature = SIGNATURE.hexbytes
      key.verify("Sample", signature).should be_false
      key(e: "03").verify("sample", signature).should be_false
      key(n: OTHER_KEYS["e = 3"][0]).verify("sample", signature).should be_false
      signature.size.times do |i|
        key.verify("sample", flip(signature, i)).should be_false
      end
    end

    it "rejects signatures of the wrong size" do
      signature = SIGNATURE.hexbytes
      key.verify("sample", Bytes.empty).should be_false
      key.verify("sample", signature[0, 255]).should be_false
      key.verify("sample", signature[1, 255]).should be_false
      key.verify("sample", ("00" + SIGNATURE).hexbytes).should be_false
    end

    it "rejects signatures that are not less than the modulus" do
      key.verify("sample", N.hexbytes).should be_false
      # Congruent to a valid signature, and still fits in 2056 bits.
      n, e, signature = OTHER_KEYS["a 2049-bit modulus"]
      key(n, e).verify("sample", add(signature.hexbytes, n.hexbytes)).should be_false
    end

    it "rejects 0 and 1" do
      key.verify("sample", Bytes.new(256)).should be_false
      key.verify("sample", flip(Bytes.new(256), 255)).should be_false
    end

    FORGED.each do |name, signature|
      it "rejects #{name}" do
        key.verify("sample", signature.hexbytes).should be_false
      end
    end
  end
end
