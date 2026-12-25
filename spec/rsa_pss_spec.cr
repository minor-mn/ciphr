require "./spec_helper"

private E = "010001"

# The signatures are from OpenSSL 3, of "sample". The keys were only made for this.

private N = "929b3295e39e7d9ed249ccab5cd5057465def8528047fde0bef63f68b466c0f5c40b29507e903b87f41af9195f8c5803" \
            "77349127d771a067419f326a661014fc6f047dac59afa9c49eeb3a33e543df51a5e50e9310ebab8208c06bdc27d5c0d1" \
            "05f2790e58b751290121d1c78fde041d8cf06642bed5750a5234b5ed41ab8e453189c6c7b8c47fce35b376bc7cd8c5c0" \
            "82dbc5e2ef93fcafa5e0d08198a328d99933835aaf21a4e2ff01f4b5f101ed080b0156383c1b1593e8ad6c0a73fe554d" \
            "095d734734b8384f8ade02f2e81b980a9065d3e9152f9c595ecbf5f5e3f808430ab67eaafd9f49bef9ee9aa91c1a723f" \
            "e62aced8809bce72bd381a0d2d469b6f"

private N_2049 = "0177108c2fe62c98232bbaf196a033d6bce6db7f75c341eb3267b40b11e37f2611c463f83741874ff836827c436dbb5c" \
                 "40c6dabaf30c3dced741ef5f39c861d784e18423501a7ce62bf90202eb2c1549908fbe744543cf4ff9dc6cd54313de96" \
                 "0ddf86d0ec67d53dd1c5dc4667390688c121745d88aa163f42701e6526d7be62466d89caa5d6860e257039ca7d29532b" \
                 "94537d1d70532288c03fd4b2edebf8ce040841ee147fdf4e94a5da5731e605818bdf3997fb5f1f907c6e8608b487133c" \
                 "36e2fd3a8144284c8b857d144d90fcd14f67b565fd43da79212b99b0bb984b13cc96c50d7903f28bcf31eb8b18158b85" \
                 "73497c64a68b79ce1265f9b391a3f313c5"

private N_3072 = "90e3b983f5aa7de2b9c830a5c1de739f21b1b02fe72ac5e68013f7aefb367682ac8a4717cb0ad6f3d61fee458c465199" \
                 "3a0af31d619fa91d13cd34fe809d49a6a6a15cc0b481b55f24e846f88f9b968a32770d702fc1375c9f1b7970615803ca" \
                 "90440bb3e43b9c1ec6f48e1341fa0dd6c1ffec29f27bdc205db81758b94dc4cbc532403d280a913ff0b27587bd38b34a" \
                 "3deb56f1f6e514df202ba99296d1de84af851610e1ba071ce9d9a3747747bffa1b55b72efc78669a1e25b07b1c175534" \
                 "9f3032a16e7fe1be0fa9f3d7eb4224d6dae8557186d1f35dd2e9e4c4505489e9a96d370f35dd9a81034c4f7f2a4dfde7" \
                 "434ea2d864b06d93d91f5ed54e20cf4c001735f4c0854d7a76bb040e491e3b8a82d545a70d98244ff76c2601657084c1" \
                 "158e7f78fa7e7b50465ee5989ef4b56a8d79fbcb02a9483bc90572098e9627b0427ca2809b172cb852ddb6382c39c648" \
                 "9c1c09973c764d8eedc6c959f4b19b54b4fbac3085e26ca1ccf53e3dc9fddb7af77173acf40eb670e1f5bec6955ddfc5"

# With N
private PKCS1 = {
  Ciphr::Algorithm::SHA256 => "286312ec8683b9293ba63b6f62adac0358b7ebfe3e5f591aee4c13c6369aef87b9678ecf1c99ea571d3347ce013cb684" \
                              "a21b851b86bee72d6d9efe163cfb125ee77c07c6f34972a3ea1ea69152e6ab90d425b2fb1b26ac2da8910009124f7a3b" \
                              "2f0c43664168bd3684f13307e13e90363748b88e4a559a4c7ba48290f4f8dbc377e365b66415d20c3e0ca94660d7b5e9" \
                              "e16388792578d65b94419b003b4604e4aec850a41736d1a3875e82daa0f8fba39583af78ebb482f5353f77548f95595f" \
                              "1daf9d4e7c960b9f2490570150806b63d29375b9e303d4d6ea80d5009d86c2df9c83bfbac76d8d8bdf11d52aace0eb7c" \
                              "a515f4825944d6d45c6f3c24fc02b97b",
  Ciphr::Algorithm::SHA384 => "36bc924dabc55144b3b4a28eccfe0797dc714c6e64f1cd9bc77ce9ecf27ac419464a63e44f2003ea0f28d810ba460a9c" \
                              "905fb03f9e5d94ded6bd76fb1eda3beaee914755618b1abfbaa387ab8bcd545d5a484aad4fb8a685cb19f62384e35fff" \
                              "cb142db54962b9187862ddc798b028dcbb8421633c0ac01f2b6f32bebbaeb3725bdbf8f917ab90a325d3afb3a7b3b13c" \
                              "76756ecf55d8035a0c3307b2a203dc247d173f13cad72e19c9059dddfdce0e4625ee948580eca30e69e3872a205c4383" \
                              "1c7e1e050b9cf369faae1ce250d6e1841d895d50827d80677da47754116b3fd0b73eb64d7a53139a2b46a7001c5fa068" \
                              "3e0d189698936e0e1e84a7bceaaa302c",
  Ciphr::Algorithm::SHA512 => "5887979999454d7e9dbea8457cd73a20342ce77fb3b59ffc08c001370ab1a492690f2b1830cf60ffdf2b4057689d85a3" \
                              "a16f2d4cdb0ca5a24acb511a0bc1f7887235353c182ce71cf97480dc0538a2c5224b8fb033445e7c5454182d630e7874" \
                              "3c4c43c13aa80f19219de6128c9c56c9424dac3fb463f1bc3cca3922df5dfdac69dd58d35f1b10c321414b1ff90551b0" \
                              "73d7a85a1549740374f6692fbae646396d7fc6bcd7f2ce22e6021a656a39c4222a4aae1446ca86f8f5be12da242ecb6f" \
                              "1f0ac56bd0a41c6718957cafa76782ae0b2da2d3d310d3274faeeb7721ce9c91b26aa4a1c3d48dab98d855762cd7f641" \
                              "e0a5e55470b1ea88863304911b76c440",
}

# The modulus, the hash and the size of the salt
private PSS = {
  {N, Ciphr::Algorithm::SHA256, 32} => "042e1ae3fe0da9a3269ed8070f5443da7ee0fd50f51227c2fcc9463b27660932046878d828f8da33c205ee00a1156410" \
                                       "abd4948a4d5e7e4a3178d5b232b90275374ad680d34cdf0f041e10f1686cd7bb5cd283256e27f943f27e25dab82c34d2" \
                                       "3092cc3421ce25e328964f2aafc7e71ae34acbf95abd48eb24a8f0f4db83e21ab1accad2063ae2b2a03145869ec96b60" \
                                       "9abdeb9c104f3c09f79c9d2e67f50ef05b9ae28ffa9628933c30047729a336ef201bd1d276e31ce1e84e694f6b5fcb85" \
                                       "53e3018b8cb40fb883a0a940f11362a744dbc9a1a38903197c593acc6bf79f595b4646379145f0604fba4be702e08c6a" \
                                       "704539a9ba761cd9bf27cf0751740d45",
  {N, Ciphr::Algorithm::SHA384, 48} => "42b2141778985c36e198c059b888f2534a3439ec56b0e51cc2f962d3ba5d0492ed99f67bc5dca41ab8933761657c9994" \
                                       "f3bdfb387c9772a117864051fac52cd8bf8109358a2e11b87f082758a97199a1e2ef9d1cff1f0bdaa5dac91c5d416f6d" \
                                       "7faa45cb4542579c315c0871cf0bf88929448abbf4438cce9487061df79bbd1076ae8f1425e2051b09683fdefb1ee0c1" \
                                       "200c70592d2860455423fd749d29e6c8494e2e5963e93f7baecf816da880b4b9d90558d23afc76b19257bd51534e1fd6" \
                                       "047dab3108ea64d3cb00a278704776605642a7de43f0c45e403db085f188cca06d761f1923bb5bde33da777248565dca" \
                                       "2b209a23a2b2dbc3de50c6c82d35cb54",
  {N, Ciphr::Algorithm::SHA512, 64} => "55db9a770779fcd68db77e8fdc1d6865d0578702a2be6721ea493948cc2ad27c14bf3e6f281dc52175c3af4ff47f806b" \
                                       "77bdb6280588e1cda87ccc9ce0930c40f83c2061c6dd5ef1e54484638567b3afb9d8e3733aa2fd4410818e829db1fa6c" \
                                       "1bd75170d13acf3e2c20af7c91f2a318ee8206802487c8bdc5226b4a0529b302b2eefc53e169433348b9609f457e6de8" \
                                       "fc408d75fbaa588e9ed42c85a5b83598974723491d45c4db2ae1a5437e1bd57c3f556953b0551934c1561643ad601ab0" \
                                       "c3db18b22a6f28d92ae4600f5ab4ed9750544fcf24bcfb063b9db3a26a72a8ba031e2e3f8177784aec481078bb7838ef" \
                                       "45918f67a2867003059f7f0e14a61d64",
  {N, Ciphr::Algorithm::SHA256, 0} => "4bf994c8624d46171afd9844615634abf58a40405d1036a0052a48e1222b4cc73857aaf09c44907185a421dc78061003" \
                                      "d01909d5f9efbe57b8a268897ba76546425618c4dce893bd89b71db37db4fe696ca9f3530a3a2b19b4377d78a1da9e56" \
                                      "a4b038b828b6d33f70aeb11f2357ab1d31685b289bac1e1f221e50fb5b40712f138163d8e9cce00d618d5241b247011f" \
                                      "d442c5add60a2cb8c2043f43bdd15417b89e52e6844798723b0f1c915e15e41fcf6e3bfe4e83701fa2e199b33fc8fe3e" \
                                      "65bf660c93c1c68c32c4305ad74a44ec1b5a33f244748392827a4f43359673304c647803a7877d80bf3280ea0b52962f" \
                                      "97b41410e29a1c5a6d97018a28bd6f34",
  {N, Ciphr::Algorithm::SHA256, 222} => "804b59ed2bd2e0043bd184be42f031fac0cd5cefc30e76ac173ff53da6e039fc946925396eeac493688f53f8b16ab088" \
                                        "80befddfe601bc212181d4c66adf2b4b5187316b38666ea1e80db5d23776b3aaaca8be7a98e0d8d0c32eb8481d612e34" \
                                        "b8edd324daa05caa12c710886ba71968175fd3e15f32c935cf144ddd754ebe0f1b112c4d7b5ad3deff725b80a1322680" \
                                        "916f1315f3442d96c488bb312d6d35c4de714ae5780d93e27916a2ca655f89bcf953a5b987020ad4d9c9bc76ff69da24" \
                                        "2e4daa577810422e4254b089b048ea0571054ce3662197f7813e4982260cf3e0a110f3fdcda38d88288954bdd4f0391c" \
                                        "0d37c6648999d15f1ddef79b7c965a9b",
  {N_2049, Ciphr::Algorithm::SHA256, 32} => "00ddbf400b336bca589d78356d9aaf7c659dd9f0f8d743d5a71ff2cbce74f5958ecc807a240b60c02c6c1443f9a544a3" \
                                            "f54931181f9e47c55bb3706a558a7b58265ec477761f90bdb19fe4bdffdc2ad9526ded228fdbc312fc0234ffa0770e26" \
                                            "469796082f5c243767ea55226d222ed280de102f0dab049c5723788a77c8d96d2eca178b2d8b05730f07f262696a7ac5" \
                                            "35dbb26009aea8968da681e6c205cea17bcf48ee4422424d63f50e55bbeda27c5e489b609360947958b2bad9432a9f9b" \
                                            "81942b6d5c9d003117952407dcdb2680191c0f42d66c121362f2215caf390350e752d748f3de7fe38b7df56f75367f8e" \
                                            "0be539260448553361988b979f8d5fb622",
  {N_2049, Ciphr::Algorithm::SHA512, 64} => "00f142c3532b67aca7a35c83d827d866069eea396b9d6030046a71532f2ea4a10bd024b11b848429b4f3598ff59b29e5" \
                                            "2fd3e07ab8212156d841511312b9d7a066c839720af352225bda2a2a747f688f63659b5522107a41c389e52a9981e041" \
                                            "c214ef2a8b1fca8399d138a1d0b992aaec1f987756f9c22f819ffad3732b6c5d5a5d8bbabe1fd56cd72df252929b73f7" \
                                            "0b29d1ca12039036e35cf6b75a846e6bea23d23bd1db38222b6d8491441add5931f10373391a8a5b23445e0943cb900b" \
                                            "f9a0445565811556c8ffe86ff7d9c182462b9bdb2b7cac169fdeffe8b13d4cf4a99665a607ab61087026244c5cc849f8" \
                                            "508aafa59c910d62f0b4048ee2805aa95b",
  {N_3072, Ciphr::Algorithm::SHA384, 48} => "4056c16b2b7f142a9f14a38d3c13fe6e3760e7b2a73735cafd305e44f9e9bd9f5df5e466c7796c3f1438bd7dc5d5bab2" \
                                            "8957455a9f3a2fa503d9266acd72df978d26e7372457a823b6998fd6bcdf06120a71a9cbd436b2c1f72229e345ead2cf" \
                                            "aae3c020f8ad8f54566d7e0a1263e559bfe50239005a8cc525dabee9961d47e2ee29d1348432de22d7da1f251a68f87e" \
                                            "6b1bad5f972b9588d682bf934a87e4ac12e207305c4b8804206b5102ea25a6502746b0f3529b162d2ee7306b4b8422d6" \
                                            "0e9834d78ccd5d551b9124def1f619213346afd0604732d1a70a15aa3f43ea24825521a5c65830b7cfb44b469365dd12" \
                                            "f24529ce77bcf667d067cdb2b7ad843a387fd4dd7f8e9a1c5f0c7b5dfc47ff9a210de9c24cc34782424893cd422b803c" \
                                            "aef780e8b8b182a495dd4ee40d9846fe872be71ee19ec31530b2eeec1ce7b152f3d9d18876da93e55eda114a14acf92d" \
                                            "f040a612aeb3041d8757eb7fa89d0abe5c96ce544ab044f7c2fe628e17ccf7a58b4bb039f68104e3d0cc84f61dd37c76",
}

# Made with the private key of N, but with an invalid encoding
private FORGED = {
  "another trailer" => "69002ace963022152d9a62a6836ce1a24e5b36a139f741ff3275a583642f20bfbd09f5da84a46eb51f69a8ba3296cb6b" \
                       "0541f0ddb229b034ae52b6886a44da691aabf0a1090966d57f3153852dc2ee84338b70e113942536981a5a499f8d08c3" \
                       "451073e5a54d7bdb94dbfa6576669127e88249706e2435707231d2c8c6ee4a911a074433ea3a2f7fad712d11bf6b032b" \
                       "e2579a8ee02ab0ba999f0f3685ba139f24360df55d397173b4f65414f443fe8c81ab87d897c6c936e7b91619b7e5b8bd" \
                       "78b429476be6be8efd2d0af9e71451ee94a7188f63de190b10b3bda6c23518561185762e8f087336a926477e2e66e94e" \
                       "409e23599d8b84e18a8c834c2eccf92e",
  "padding that is not zero" => "6d648476bc349dd814633f1e1eb64ee44cd737fdff1593720b25baf6ba61f22415cc742938b1654219c2f37dea938f24" \
                                "4942fbd1d4ab55873f66d7ddf48a56a4c80aac1de3f279937a283f1b107919c8e8cd3253c45df0e68e051258a35f6b5e" \
                                "279a19ac35cec10d349a80d622801e60fece6cd2a8abecad7494cda98323ebdb491b5bd1856157a57c97d6049e4eebf6" \
                                "692b7feff553fc4c1bd9cb8f62673dce08c65d41b6a4a8538f0cfea4a6c1bb96bf588ebdbd8c48e22b2d1e1da17b2a3d" \
                                "4edba81694d663fed265b50270e0e000a5961208dab9a24fa1dcf533e652424cf9c21512da65e50ab99156ca4991d3bc" \
                                "294d006b5baefa21fdaf817f39db4193",
  "no 1 before the salt" => "532320a547d25a8e23d5f50bb7a4747e35c4825b0bf49f45bdf3acec0a707d463cc461cc4c1bc5cbf5e0a8d2b0366d44" \
                            "642a7b08eef5927305f291252610c25e8154a9459e2671f5b53f121b31b6ec9126a19793cf6322769d47b778e6acff3a" \
                            "302773fd3ce36ac4212257bcefd5d01f0eed9d97292d4b7713abf1d84895a6c29c0c31c41af24de308c850e75da36966" \
                            "b9d1e54ddf2982fc928e78aec4b5b65d18b61662d42649bb89366217aee5431dd9a00ddb49da09ff51a4721db1d1350c" \
                            "c9ee91ca2b6ed1a76289f8b71d38d25f3f42900bbd60ab1f1306d673d4a84deb66f7ec0e2396c87d299bda861ae801bb" \
                            "d12c2a60eabc45eae3cafc1902c50506",
  "a shorter salt" => "4873340c9c271c236c946aa96c18618ab83831164b17a5a90a193af666d3fc5113031ccf20880d154fbd9c910d378c50" \
                      "fde5efe42a031053792cfc08a1eacfa2714468916b010bc4a38b607906d83493c57f6ccd70f17e51dbdd65ea2d341436" \
                      "e53847b0f906e89090d36dd3caf0ec0b591dfa51b668346d0bdc563ec17aab3dd7ad457289b6db08f9ea7b08f685eaed" \
                      "92a5be782be4d0f3ce6b1fa945ceeb058a28d20742ec1307c1fd1365cc98cd2d41ddad55083263c1c2d7887ad9551433" \
                      "9e4f821e704feb8ff85fc6caa99c488d8080be11d35dc1ff3ba2f573aae88deff273750cd11ca6787e0f426209386eda" \
                      "de1a44be28124ad62eeec3f667918ccc",
  "a longer salt" => "2075c6878d4d073b181879d24972ca8fd10b0a62d7b956dc83de3334d5ef35929c54467b54b7b316966253786f35b9ee" \
                     "45afeb51f8bca3c5bd63ff9dba16b22ef75a5715cbf0433cba4577e894746ab6db3e94a63fb885bce5ebb386500df7eb" \
                     "c2e2110b4968fd818fafde686032d1a04ffe15d0e422adb1286f9522d0811bccccd5fdb1101363f19c493859fcab6a0c" \
                     "b297ca81e7ab4a7665373a7606bd69d3f4e24f2ee57762fd87d9392e4b43ec83cdbdab5c3172bb0f4efd2e4da7c7117d" \
                     "fa3ddd238368b1960f5ca9f33368209b25aa017c5f9bb0aa620dff1488facaeead139b85faa650df42ad2aa6bb32eded" \
                     "b6ba1e2d719e479d36b3059741299347",
  "another message" => "607aeef8d377775a867bad3228a89937a9886f6122124c7405d42886b77519f8dc94223b88f7ec6b64f0bd30e628862e" \
                       "443dabb9c52f359d6e13b8b768545366e9a8a20c7467ba520511f813613471382dd7b8e91baeb44da6047d59f6fbe409" \
                       "31ae74364d2c7a6bae9139eb0485d39fc35a80cb3e97a24586c1a6c6959dc57375e670643ad70d4476d7168838b578d6" \
                       "b0fef02f6523ccf8d49cf08e10f056667233ca1bb03cb0458b340997e83221cd8cc861e3d131821e508f328a70bd4e6a" \
                       "f0aed3eba18f7df1899673a7cf02ffd5ea43c156b2458227c09ac9e55f3d7d84596a4e78f12abb5140bb2f1c2188b31f" \
                       "e70aa4c6cae51bcf60df0dfc3505ea55",
  "a high bit that must be 0" => "36b187f39e193547af0c9cad1122b9b2ddbc8f34672407eaf489d8e25638b2efabb4b7f4e6b875434a6319c19d2a9bd8" \
                                 "fb635d8afa40086dbeecf56fd32cfd4e47940a75dd9813f621b6bc39047711dce56fd794ed8527cc6aa41a2dffe24cbe" \
                                 "0b31fca4b066129c6b7b5a918379931fb6a033b388835dda5d26894bcc03037bf44dcfd51ae381374b35c722444231a7" \
                                 "4af6310ac07a9dc014b971b4aa25e86b25056205b779c0a49390baf7132a5bd715c17b95c6cbe369684082ca5ced2298" \
                                 "507027fbeb44feb748b890a6a36c03552b00179b70ea52cd285f12ceff12618b8861c12bba890eee9aa8b39fcd7ec945" \
                                 "e4647ea89c7adf6dcad59bd6c1a05c36",
}

# The same for N_2049, with a first byte of 1 instead of 0
private FORGED_2049 = "00fff7a96e68ac303343e50b350d50ded293124be680cc79b92bf16e67e5a459b77577c80038451426416c83dbd85fcc" \
                      "4aeaf352a603be83db9ea140cb462073cbfee25d7efbce982eadd94a5c8cca09942ecb56e79090d9d5ef9a7cda569eb7" \
                      "3e7d10579bf1f1b824e0c7fbe71e78c483eb6d6260b67ed12c631f8440b49bb8e90a6e9bf1d3fefef2a0770245ef7e2b" \
                      "2b129ad2b290d1da7301cfce5a5fc3a50e3f9e7d05cc8e8216c1d76f02a39e1b187a0a3c4b7d86d07a7fb4731bbe2f9d" \
                      "7504646e6010ec1607acbe436cbf4a0d6efdbe156640861bb1fc42cf1a57655f2153d8353311279d67ceff790de74c35" \
                      "696033b1ce4fa7f5c95893f4dc2de2a33a"

private def key(n = N)
  Ciphr::RSA::PublicKey.new(n.hexbytes, E.hexbytes)
end

describe Ciphr::RSA::PublicKey do
  describe "#verify with another algorithm" do
    PKCS1.each do |algorithm, signature|
      it "verifies OpenSSL signatures with #{algorithm}" do
        key.verify("sample", signature.hexbytes, algorithm).should be_true
        key.verify("Sample", signature.hexbytes, algorithm).should be_false
        PKCS1.each_key do |other|
          key.verify("sample", signature.hexbytes, other).should eq(other == algorithm)
        end
      end
    end

    it "raises for unsupported algorithms" do
      signature = PKCS1.first_value.hexbytes
      [Ciphr::Algorithm::MD5, Ciphr::Algorithm::SHA1].each do |algorithm|
        expect_raises(ArgumentError, "unsupported") { key.verify("sample", signature, algorithm) }
        expect_raises(ArgumentError, "unsupported") { key.verify_pss("sample", signature, algorithm) }
      end
    end
  end

  describe "#verify_pss" do
    PSS.each do |(n, algorithm, salt_size), signature|
      it "verifies an OpenSSL signature with #{algorithm}, #{n.size * 4} bits and a salt of #{salt_size} bytes" do
        key(n).verify_pss("sample", signature.hexbytes, algorithm, salt_size).should be_true
        key(n).verify_pss("Sample", signature.hexbytes, algorithm, salt_size).should be_false
        key(n).verify_pss("sample", signature.hexbytes, algorithm, salt_size + 1).should be_false
        key(n).verify_pss("sample", signature.hexbytes, algorithm, salt_size - 1).should be_false if salt_size > 0
        default = algorithm.new_digest.digest_size == salt_size
        key(n).verify_pss("sample", signature.hexbytes, algorithm).should eq(default)
      end
    end

    it "rejects a signature with any byte changed" do
      signature = PSS.first_value.hexbytes
      signature.size.times do |i|
        signature[i] ^= 1
        key.verify_pss("sample", signature).should be_false
        signature[i] ^= 1
      end
      key.verify_pss("sample", signature).should be_true
    end

    it "rejects signatures of the wrong size or range" do
      signature = PSS.first_value.hexbytes
      key.verify_pss("sample", Bytes.empty).should be_false
      key.verify_pss("sample", signature[0, 255]).should be_false
      key.verify_pss("sample", N.hexbytes).should be_false
      key.verify_pss("sample", Bytes.new(256)).should be_false
    end

    it "does not mix the two paddings" do
      key.verify("sample", PSS.first_value.hexbytes).should be_false
      key.verify_pss("sample", PKCS1.first_value.hexbytes).should be_false
    end

    it "checks the size of the salt" do
      signature = PSS.first_value.hexbytes
      expect_raises(ArgumentError) { key.verify_pss("sample", signature, salt_size: -1) }
      key.verify_pss("sample", signature, salt_size: 223).should be_false
      key.verify_pss("sample", signature, salt_size: Int32::MAX).should be_false
    end

    FORGED.each do |name, signature|
      it "rejects #{name}" do
        key.verify_pss("sample", signature.hexbytes).should be_false
      end
    end

    it "rejects a first byte that is not 0" do
      key(N_2049).verify_pss("sample", FORGED_2049.hexbytes).should be_false
    end
  end
end
