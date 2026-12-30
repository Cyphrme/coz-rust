//! Conformance, RFC 10073 Appendix E, hedged signing, adversarial rejection,
//! and revocation tests for `MLDSA65-Ed25519`.

#![cfg(feature = "mldsa")]

use std::collections::BTreeMap;
use std::convert::Infallible;

use coz_rs::algs::ed25519::Ed25519;
use coz_rs::algs::hash::{Sha256, Sha512};
use coz_rs::algs::mldsa::Mldsa65Ed25519;
use coz_rs::{
    Coz, ErrorCode, HashAlgorithm, Key, Pay, Registry, SigningAlgorithm, SigningKey, Timestamp, b64,
};
use digest::Digest;
use ml_dsa::{ExpandedSigningKey, MlDsa65, Seed, Signature};
use rand_core::{TryCryptoRng, TryRng};
use serde::Deserialize;
use serde_json::value::RawValue;
use zeroize::Zeroizing;

const VECTORS_JSON: &str = include_str!("fixtures/vectors.json");

const MLDSA_PUB_SIZE: usize = 1952;
const MLDSA_PRV_SIZE: usize = 32;
const MLDSA_SIG_SIZE: usize = 3309;

/// RFC 10073 Appendix E `id-MLDSA65-Ed25519-SHA512` test vector (verbatim from
/// `Cyphrme/Coz/mldsa_test.go`). `RFC_SIG_HEX` is a hedged signature of
/// `RFC_MSG` with an empty application context.
const RFC_MSG: &[u8] = b"The quick brown fox jumps over the lazy dog.";
const RFC_SK_HEX: &str = "23a578205289555e65ddf567601cb4715fb593a7796a8f71d668c3bca876d93760e9741f5fb8a68b3c490b93e4aa0e5d82206ef3b8e2242e1bcf4729f2e146aa";
const RFC_PK_HEX: &str = concat!(
    "9491ea15c863e26fa3c4ba30e00446cff560af06b486922b3cc813381c7a0e8b",
    "8f99d3b43fcf2e9c258c0ed1b864591102482191d5f3b0d4cda97ccdc2cfcfca",
    "90f8c3cea5f8a38607f0eb00931964afd8de7762e8ff8640f6ec3aeff2a1a1db",
    "89214f6f5839e0f07d1763f1b4d8f622f0f05e6c7ff7ac1e230a5ffc580acdb7",
    "b94ba000f3019f4be079e58574ffff8f976c4f3a21a3b3a7fe5e222bc22d5a2e",
    "c9b5b118d3d9952a9d71971b02b709b3850e74f2ade47865196b095bd3018b64",
    "92110c65b0fb34c2fa1e10fa2e9c9101f766f0329cbda4927a439d7f42883dd0",
    "4943475fe414b95cea16dd25334831e611af0ae01de3d31f157597480e31fda9",
    "71ab789a47e3caeecc2fcff944703628624bd8d9459264837919adb9c1317110",
    "4c27cce420b1f7fb14e119bb5951d23e41ac6924481db71948ddf1073816f99b",
    "dd68fedef9219ca9d57af8a4d449994e3249dcdbefd5a59fafb8bf0001471829",
    "09e7b20d33452916a60351c6d2a9b82899c29a127c5d8615daebe384ef67ace9",
    "4329bc12e873644cb42428ccccfb917763823d09b826922f4709ec78967a2037",
    "53d20da38bfa45228d93757cecd529a27a60b200f4864d03d40f70c33975af6d",
    "3ba770e03e6c26d7a6fe8d6c2b5911221904b6f45c7dd687ac6b8eadba292131",
    "fdc58841a76263b97976b9a6ff7a0516459b9200bd3a18bac07fd59d7adc5df1",
    "e830b259751877eac0fc4bb6064c18d9e70410aa312a537799b7e1d9fcc53253",
    "8600175d1eba758eca110ac7bddab5695e0c48a56ea6e02e602f9a1d090b712e",
    "0af3d840811ef698cd3fafb648a4d24cf4b7166549be5c704725731624a247d6",
    "9edea6026e2a294c75bbe0b3593cfabb8087ba3d00585c45f83fff6feb6018b1",
    "de2e39a41ff3fc54459b846d0c720509ca032870fe1fb996a304828467749045",
    "c82b29790505295d4f4e929f0f3c7ff2fb49c0aa249c462b089d8b3ea942d1d8",
    "05508705cb94fd8cc183b957c9a17d8bd97c081f0fa68526abde22940df16c3a",
    "b72e96364f4e870b7e085a3bb50bfbbe8f7664ee4fd6730001d2de8757fb0fb1",
    "9fbde26a04b45f2df6ebfa3249976c636e3b51fd515c1004456295a257259c0f",
    "4ea51ad8f47d4783259ad39870d465c39c58af0164ac2ceea9a8e85cd8c16e67",
    "e9298c96398d0956d4859e731616b55873c5d2509510598ac04b2b9e7fd0051c",
    "e446d67a908d97a382a62e65e3d4fc4d4d4325b672e15c588392a24eea01def6",
    "731ece04a9bdb957842707baf1037dd937c7cd15fc5e5250ef4243933c9f47f8",
    "77c0e50004df11472bd6a2d50711e098f3a7afbe78a1bd958020c50bc2e78c8b",
    "2cca141ada70f662f488017f437960a7dd649f4ff9075149b0a83a9f48b8f38a",
    "3c7c7c4595c3156f977f37da9062fbaa655d6a8e332bb358748c1212037c4c98",
    "a2ae667532bc95633943a4789df2b3e4531a39a67ebe025bfe7b14155bbf6155",
    "1bcdd88eb148f597d6fc5972e306dab4a4d74f2132bb2db83093be9791f20f56",
    "410093d591830d8e67d78f18380f0a960b2905692ee66df1f27e95313c3c4ebe",
    "ff33c9078d97bde63a7510caf31b1705d81fdb573690516b9d63ffaa1d8f559d",
    "6305c75a5bc85f4cb2786da97fb9fed79a9e6b9b7f4b6ef42955d5d13a40f983",
    "f7bee107bccaae9cb10c5e8458b5cfbc42418a1c6035320ee092d73b43066264",
    "3c5b733a8c9376bb507af33f5562c7b0676450f1aea83531ca53c142f4d77d88",
    "e3a01c34c9bca257edb7f99c562df2f52fb50ed7e9f53f53887bc373a26260c8",
    "93aa9a6a1d40764ddda8cc1f102649e3f520c8dcf439794c23cd047e0c216fa2",
    "50243552fb73e937555b8e00ef0fc2dde6710c7f25b55b6c4d9960bdb4dbc458",
    "8b93e2c3c2540c0376abe9c6fb45ddca1b64327a03531f31573acf6d0bcd9a1a",
    "59e4a962b5af4ef29f4de5891567eacd80f575f9fba578620d2ae54af0656c32",
    "13a2e0312b2a0ed02255ce196ce45bfe88329318389e770951690db2a5c2aecd",
    "38d2a6ab3794c2069559efdbd7ae3892749d9f20dca60d12e3d45edfedbde106",
    "b5d9f1ec8353db5601b22eea34a9d0529abf980641c51e24e996bea818a7c1a9",
    "faa3656302c275b208bc89b3296a8e76c746b81f9a9ba34d6220eddefba81681",
    "1df54b8bc35bdc2b31330988d7556696be0fc786985ddb4a9f1690f5e6ab0934",
    "6fdb8e095f0d0a5ef8b88e5fa8c16a7c0dd2d0dc91407d998df36a83733d4968",
    "e4eb695dae309166b1f23503a420d76e8bea55b4a5376323fffb316b43cd36ad",
    "c5b009bd3099ae1184550612ced253d9a2eb51c80e62b98e88e1fa5690cab676",
    "289a76e2246847339e3a1aa3b08e837d53dd60305e9bd8095f923c7eb0fb7233",
    "2525017263927510df9509cccb06c651660dd97957a505745240654511422508",
    "2b00e0d65db826d2ba3abe2596149c909dfb086b6353c4b0b047b4f42fd29d35",
    "c73fad6e50c81e09f2a16555088d933ad27c32c6ae005f734c5d37a4033fe3e1",
    "4beb2b26dfcae7962a2889f1dc269876a67c52ca90d8dba008ead042739727c5",
    "07ad85edab0213d46252999c0066a0f43cee7fe4e7df930c8abfca4f594c24ca",
    "a6c8ee35f2e2fc0e7accceb30e35e4c452a8af92ff6672f236964f7b0c034305",
    "72c2beafd3345fcf6718e51aef30c60f4fac9f9580ced1429e3ff3f08eb4499b",
    "aa86c6cd1413bf183aa8ff83af3dfe7e221422fb16c255b2c479373fcea02992",
    "42c814ea188183f83627b13c96303ae121c8dc1e1f1badfcc83ffbd5d8504fda"
);
const RFC_SIG_HEX: &str = concat!(
    "17187f0325bebc35043816918d982f85c801256c591bb177b2b93e3101409fce",
    "9ada23721386a8e15a2b74376779e91b21645639994bee8453746f8bcce8da11",
    "a8c3218c81a5b9e839645f26e7a2cea71f6bd27486cf44f98cbcdc93d10e5c8b",
    "866e75d8f805f8df6783c6f5dd3846a9ddb8c5168c560e09eccdac65e3c77cbb",
    "14468efa310c32ccc2374ae0736a7d704327f11e3c5c74f1a8f3b8174019a459",
    "8a5bc7895b4ae7e07f68d27e5f76608b5b94a03237a0e4e5a53f54ec1bddca7b",
    "e5e33e4d2ec9a4a5fc1c88346e4523d8eab0ca66ebd5af0931b93b5bbc4c53e3",
    "9c00545c023f9eec9bb5f9380f1a6ec87c32ab8cb0fa0d5b3d3306787e7af946",
    "7a3221558143ebdb3462fa1164631897356bb58705501b1c3acdbf5a3a45be9c",
    "c2718cbfec015018761a7e1ad3f8e0201671edb795585fb51303917acc30b984",
    "478babe6b489179268bb3daf53713703ca34c0d45809c61a647b408c598e241d",
    "cb38fb6a0531cb27869c761f4724ffc5d34e0d2668cefb4101e19a4779455740",
    "3069db8da4d240f34ea35a2d1d234bfa4a7c4c82e23a809ea112b3ca94d17c9f",
    "3033dae78aa033cda616f587dd8ca381b7969c3240af4b1d1b52e179dd5f6722",
    "02e000e645c76055d8c04940e882f794a726927c48c485b90264e8e48bcb472b",
    "9fc996e360f8d4a486ce8c534a140cbb74b4bfe2d8de2b788b182015052141dd",
    "6ead5a4a0f422ee2eec06698361bf1bd27d7230e9da67adf05e818c428a65b55",
    "983562e8673e22c845cf578531c0b6911a8e3c263a24a1963adc0eee73624f93",
    "07fde76c20b3ea6fe0cb4044c382c2ba2a2d2aa06b491e049eb8234d27c14435",
    "c4b92172fa4ac9ead1f19c72a4c1bc6a2c079790f38feca5fc3a7ce8b6ec9eb6",
    "1b6d5f8254834e947d2f535464bd8f2edd4cb241cb456f6594839f27cad65c9f",
    "838a4570f1861e5c87e227bcbe5af22295db3a3b0cd8275a2436211b420f3922",
    "6049025451622c2fac05bfbbdc2e901d3e538aa3c3ec06aa7a74eaf62441f7c4",
    "79000c2537690b626ee4f6e4a64d9982da6a76fcfefc028e015c2dada585e09a",
    "29e1f03d1c2a28b53d6c96d7f663c967fdff315934a1cc996ff225d691102f4a",
    "0a9297295ffff11a08096acd42b6f4054493ed24d0defecb2784643bc9f1f303",
    "517d4dcf6309f847337c45c17c32a68795d516e93f15ddc1051f2f360d55f565",
    "1db95fb504d88df0409ad42f9e7015131c0f51c3e13fa242ac87330d4e2558fe",
    "79c497fd6e935de37ffeffab9ba7db6fd984d07afdf5c4cf77ee7559a810ce3e",
    "8cc915265a1a7baaf69f9620589832d8df84ad89d1a4d6416a4322922af2bd6e",
    "1b39e44a323f361526ba954dcc6e5e941c52ad37c9221cde9765cd299b75c839",
    "255fc19a0c396b2bdc91aeee9d4a66c736798f3b5aa07cd8decbadef7fe79da1",
    "69ab0b35150edef8ac1033921544bccc2f79dfdcd67d0154a2ba4cb960cc5235",
    "5340f0236f7062206aba53087804ce447002ea8151344e02424fdf816c49728f",
    "ab00a3c59bfd7a4b9793fa235252113043b0d172b16e118f80a3c9de815271ab",
    "93cc5e188a235314d36805a183049908be0eb88730b0107ab2a5509d8fede711",
    "c8e0b2f93113940b326891f0943ae541b00456720789dcc82c73234475baaa31",
    "0f676c806229ecd25da7fec86c4306700fcb13f87f326b826278eb68d0aa48d6",
    "71e7b6f33dbb846025a4019c87ae3d66d031809763fe9a874fcbe3e82722b9ba",
    "c8ce06ea5defa2fba9a949eb58ef6ddcc2170130e8698bbe89215dd6260d132e",
    "cf3cb5655e8b6de73b3d4cc4dd94c2598679f012bda38aec2f5e83d5e86af8fc",
    "22d45f3c343764a8e271f005b0de4967aaf430952772a7adffe6321ba738d2bc",
    "d4d663d379c148ab84b703d92a1b5156e81328d4a1f3c14c5e7ca673e6f134dc",
    "9d8465bae9f070f9d00550e3c387d1d8008052a4bb8f1c13b1b0777ee5e00b95",
    "e7778239d21e1f7dd2d4e57dce1e046d2771c90e4232a7f4c59e8d4e112f275c",
    "d275a1b0acc9ff3162722c79987fdc8d4a1ab3a7a38543cffdee7ab32ec54e7a",
    "8ae95fe767f97d6df09da668e49fa8a2d625e92d5cc394f8d48c11b066a1b834",
    "ee3e844cea3bd0a63e4ea612b8cbbff0f0c4b00e20ada00ebf70ec4780b78da4",
    "33ca68a0b2bf1701a24f9b3ce9de503704b7817b081a3ce49181b7b8f35a3b20",
    "ff9941f65e72e8d1623e656e98c0853067dd17204fdcbe8253f88f9bfaf4650b",
    "3e6eb9b1120140efd8df4b4abc599112be90f2491972682ccfef27a7997cd507",
    "d34136fedf3fc13857961e13f9678c3b9413a3849bd350975b3a54a57466c31c",
    "4b9bbd9db992d5a367b00e552e95ad4804c53850e3c8ce0849435638d653d7d2",
    "76dd9b8c42fe965501832de56beb1d62fdb00fc0e8427b444a50f1ef16351673",
    "f34e140ebf6875e705d8eeb92d22994d3d37eb652a89b570b039006b6a5ac67e",
    "b696e480b82da389c2c27570606b92b3d871a371c6685308b4b00334c2d61eff",
    "9704ba5cce400bb562bbcda09a48ec0948218ba411eb3246fca46c61bd88be51",
    "ab495cb56934d09f08feeef03a7c496d0c233e7472360f7cf02d9f1042d1f2e0",
    "17776294d3e277ccaeedab1350b3500df62a8626e39b1168fd1f4151739a50de",
    "c96863e1c1bca11ccb7b33ff60a0330a6ab7f9b93689cbbd022e89b6cabaddb1",
    "47e9a86b862824ee78a8a9c15633d71d9cb682581548b3096dc31f0dfc8dfa92",
    "4a5a5eb86fdc79175f43ff05022f416ec10d35b8b0abb37760ee371f3173b3c7",
    "af06573037bc1071a1ab69b026671d53479daf873e19a89cd6990f5eae9ec259",
    "a90e4a17974a7aa272b38782fb0b0430fd3ec34bfb1f64dad176cb2ba827e7a1",
    "4d7815cd0810281d59909344399cb98fe59bfbc6623220c4bb2eabe9db26fa18",
    "72b69f642fdbeb4a61b2047eafa5e0520ca7cff6c7bb5c682a010d9e8d00c69e",
    "96b934d13a640d551721ab8d550135a26cb3b7fe30135ea7f3a6278ee0a1bc2f",
    "ac2e4127b6c68012728700da88ccf0ff59e33ff4b01227371e765b9fa9b180da",
    "280adfcb701c9d6f0701ed68a098c7a0b3a10bce87a4b2757c510f884c1e9ad2",
    "94152dbfbea6c6d07111e06483c8812cd561984553aa3ef406bb32be8281a7b0",
    "cc8af8169fff2f1b916267494b009c11ff8f4ca4c14a183c9f826b3bc566c19a",
    "e9a16079702032931fec10d0353e455732276e044cc6eb3cbf010e313affb663",
    "ff16b7991b9604e624929779ebd7ee13f9545a8862650fb7500835e0994cb05b",
    "cd2d301dd4364f851fc6ea5a8dcbf7dee8d6277d41ccfaa6c97386990abbec67",
    "38bdffbe75cadce6c4a084a9aba37885420e398a83a0597ecf11016434015621",
    "6f8d8c0009d3b768aa82bb52531963bae6856479e3b4cb9ba243b9109bd0cc64",
    "e0d920f68581161ba5d156730558a3330c70d540b6c3be7f75ce7bcc34005764",
    "ca74596c3851ac7005ad2edc07881e7960eacc6814d8b3f5671a180bb6b6b1c3",
    "82374ed70b029b1ba5ba7c7398e90120edd56ab73b72dbd3b48d74c9609f80c2",
    "474d71f86824dbbad508801c3d8c5dbe49932eaf3bebca03968e109a7b0f0fa2",
    "9549df6d175333ab29882217d431fc5859474f7bd9ab4eab9d8774e0e5fd65f2",
    "dad936af33f52cd1d6872d0ae7d17089436e6d66b7abb653674b1a180f5cd1ed",
    "906d818073d32030a5c1f66b61b8b75aed5df912133f3001c467ef1093be4660",
    "fbb711ff3f9c9cc461d2462a588db5a158fa2519bad58b36e30441c21cb91981",
    "4611479c8ffbe5a9024aa236bfa2717b59f887f4f336aa6c0bcb2167b7b0b095",
    "4d0d0f31b9ccac50f8ea56143aa4d321c9d7544a8f9a8c99bd64e5c75d39a018",
    "e4b876d15a8c8ef94001f1cb310c3c283b00c4d0d49395d923ad82a04ed4c844",
    "289202d86e3a6425b431392545d43e5607037b965de33bf2dea607bff27970ac",
    "bc3a22d9ffdd01351f3f7a1d73c9c446f412c40f99cd273a5765998a81b4eb7c",
    "83dd1ed8e8e149efde75ef9f9effc7e14a7a071b94c3e55197a6426c52174398",
    "eaff7df875d0ec8fac618d2d2bd8fc2f5bf35245289f050109ad3e850c7a7a58",
    "3b38c27684b4c114ff2449d23ecbba8dd139d8d122fa7909b56b230190afe078",
    "9a4cc8a007a5430cf161d1d302605b3da4b8114d6d3e860ed1777fdbea53bf9a",
    "f4d9aecdc522c620c8cc49c503229e37448520391e8c891aa6301cac5b9644df",
    "250acd928f3c21e8b4394ddbf702174ee5b80d87d69150b5988d7aa4d399152d",
    "9c6fe8e36e5a13585918551b6c310667bd905daee8f2b16c5f328e67e44dd9ff",
    "a55cb240a811ce50a654f5f442ed1b1408d79a181cd65cd0601902316aef2253",
    "79e3e6b617137bd6c3042ea7facfd70954f29242de49ce04c8387ca06250ad42",
    "a675c329ec0bf06cc276244f5e65259b0f6b3e8c431889c26391e17b97843ac8",
    "d690fa056924d4501fcc19c84b4b0f560134caaaa1c682f65a5550a9fd3569ae",
    "3790da191f01c4d1f4899f29e4e2045c06c8a75879b0fc0822d36972b4d75d3f",
    "a3d42ac35138679165aabef805c92ebc1a3b6d8dadd904072d3132353d4f9eb9",
    "142c4a76161b58e00102131f72b9becbcfd1d9fd0e3965798eb4d1d9ee000000",
    "0000000000000006101418242d4be430a76bb7184a93be676ec1f2a2a7aaac46",
    "dc75087c90f4cad5ed5dce888de46fb37df48a861072de770367ce90a16eefc4",
    "8cb5b580d7a19b46d21af94a05"
);

/// Pinned SHA-256 of the deterministic signature of `RFC_MSG` under `RFC_SK_HEX`
/// (from `Cyphrme/Coz/mldsa_test.go:TestMLDSAKnown`).
const RFC_DET_SIG_SHA256: &str = "15e1344fb8180408e0dd32b1dd16f71e056ab5ae2591b85856de47bee104f8a3";

struct TestRng(u64);

impl TryRng for TestRng {
    type Error = Infallible;

    fn try_next_u32(&mut self) -> Result<u32, Infallible> {
        let mut b = [0u8; 4];
        self.try_fill_bytes(&mut b)?;
        Ok(u32::from_le_bytes(b))
    }

    fn try_next_u64(&mut self) -> Result<u64, Infallible> {
        let mut b = [0u8; 8];
        self.try_fill_bytes(&mut b)?;
        Ok(u64::from_le_bytes(b))
    }

    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Infallible> {
        for chunk in dst.chunks_mut(8) {
            self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
            let mut z = self.0;
            z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
            let word = (z ^ (z >> 31)).to_le_bytes();
            chunk.copy_from_slice(&word[..chunk.len()]);
        }
        Ok(())
    }
}

impl TryCryptoRng for TestRng {}

fn decode_hex(s: &str) -> Vec<u8> {
    assert_eq!(s.len() % 2, 0, "hex string must have even length");
    let mut out = Vec::with_capacity(s.len() / 2);
    for pair in s.as_bytes().chunks_exact(2) {
        let hi = hex_nibble(pair[0]);
        let lo = hex_nibble(pair[1]);
        out.push((hi << 4) | lo);
    }
    out
}

fn hex_nibble(b: u8) -> u8 {
    match b {
        b'0'..=b'9' => b - b'0',
        b'a'..=b'f' => b - b'a' + 10,
        b'A'..=b'F' => b - b'A' + 10,
        _ => panic!("invalid hex byte: {b}"),
    }
}

fn encode_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

/// Independently compute RFC 10073 `M'` for test cross-verification.
fn rfc10073_message_representative(cad: &[u8]) -> Vec<u8> {
    let mut m = Vec::with_capacity(127);
    m.extend_from_slice(b"CompositeAlgorithmSignatures2025");
    m.extend_from_slice(b"COMPSIG-MLDSA65-Ed25519-SHA512");
    m.push(0); // len(ctx) = 0
    m.extend_from_slice(&sha2::Sha512::digest(cad));
    assert_eq!(m.len(), 127);
    m
}

/// Local registry registering `SHA-512` and `MLDSA65-Ed25519`.
fn mldsa_registry() -> Registry {
    let mut reg = Registry::new();
    reg.register_hash::<Sha512>().unwrap();
    reg.register_sig::<Mldsa65Ed25519>().unwrap();
    reg
}

#[derive(Debug, Deserialize)]
struct VectorsFixture {
    keys: BTreeMap<String, Box<RawValue>>,
    cases: Vec<VectorCase>,
}

#[derive(Debug, Deserialize)]
struct VectorCase {
    name: String,
    op: String,
    #[serde(default)]
    key: String,
    #[serde(default)]
    coz: String,
    #[serde(default)]
    coz_b64ut: String,
    want: String,
    #[serde(default)]
    code: String,
}

/// Mirrors `Cyphrme/Coz/mldsa_test.go:TestMLDSAKnown` and pins both the RFC
/// 10073 Appendix E vector and the deterministic signature in `vectors.json`
/// byte-for-byte.
#[test]
fn rfc10073_appendix_e_known_answer() {
    let reg = mldsa_registry();
    let sk = decode_hex(RFC_SK_HEX);
    let pk = decode_hex(RFC_PK_HEX);
    let rfc_sig = decode_hex(RFC_SIG_HEX);

    assert_eq!(sk.len(), 64);
    assert_eq!(pk.len(), 1984);
    assert_eq!(rfc_sig.len(), 3373);

    // Public key derivation must match RFC 10073 byte-for-byte.
    let derived_pk = Mldsa65Ed25519::derive_public(&sk).unwrap();
    assert_eq!(derived_pk, pk, "derived pub does not match RFC 10073");

    // RFC 10073 hedged signature must verify.
    assert!(
        Mldsa65Ed25519::verify(&pk, RFC_MSG, &rfc_sig),
        "RFC 10073 signature must verify"
    );

    // Deterministic signature must verify, match RFC Ed25519 half byte-for-byte,
    // and match Go's pinned SHA-256 digest.
    let det_sig = Mldsa65Ed25519::sign_deterministic(&sk, RFC_MSG).unwrap();
    assert_eq!(det_sig.len(), 3373);
    assert!(Mldsa65Ed25519::verify(&pk, RFC_MSG, &det_sig));
    assert_eq!(
        &det_sig[MLDSA_SIG_SIZE..],
        &rfc_sig[MLDSA_SIG_SIZE..],
        "Ed25519 half must match RFC 10073 byte-for-byte"
    );
    assert_eq!(
        encode_hex(&Sha256::hash(&det_sig)),
        RFC_DET_SIG_SHA256,
        "deterministic RFC 10073 signature SHA-256 mismatch"
    );

    // Wire Key constructed from RFC secret key derives the exact RFC public key.
    let wire_json = format!(
        r#"{{"alg":"MLDSA65-Ed25519","prv":"{}"}}"#,
        b64::encode(&sk)
    );
    let key = Key::from_json_bytes(wire_json.as_bytes(), &reg).unwrap();
    assert_eq!(key.pub_key.as_deref(), Some(pk.as_slice()));
    assert!(key.verify(RFC_MSG, &rfc_sig, &reg));
    assert!(key.verify(RFC_MSG, &det_sig, &reg));

    // Deterministic signature of `{"alg":"MLDSA65-Ed25519"}` must also match
    // the exact signature stored in `tests/fixtures/vectors.json` case "mldsa".
    let fixture: VectorsFixture = serde_json::from_str(VECTORS_JSON).unwrap();
    let mldsa_case = fixture
        .cases
        .iter()
        .find(|c| c.name == "mldsa")
        .expect("mldsa case must exist in vectors.json");
    let cz = Coz::from_json_bytes(mldsa_case.coz.as_bytes(), &reg).unwrap();
    let cad = Sha512::hash(cz.pay.as_deref().unwrap());
    let expected_sig = Mldsa65Ed25519::sign_deterministic(&sk, &cad).unwrap();
    assert_eq!(
        cz.sig.as_ref().unwrap().as_bytes(),
        expected_sig.as_slice(),
        "deterministic sig must match vectors.json mldsa case byte-for-byte"
    );
}

/// Runs all 8 `mldsa*` conformance vectors from `tests/fixtures/vectors.json`
/// through `Coz::from_json_bytes` -> `Key::from_json_bytes` -> `Key::verify_coz`.
#[test]
fn conformance_vectors_mldsa_all_eight_cases() {
    let reg = mldsa_registry();
    let fixture: VectorsFixture =
        serde_json::from_str(VECTORS_JSON).expect("vectors.json must parse");

    let mldsa_cases: Vec<&VectorCase> = fixture
        .cases
        .iter()
        .filter(|c| c.key == "mldsa" || c.name.starts_with("mldsa"))
        .collect();

    assert_eq!(
        mldsa_cases.len(),
        8,
        "expected exactly 8 mldsa* cases in vectors.json"
    );

    let expected_names = [
        "mldsa",
        "mldsa tampered",
        "mldsa ML-DSA flipped",
        "mldsa Ed flipped",
        "mldsa sig short",
        "mldsa bare cad",
        "mldsa revoke",
        "mldsa revoke pub in pay",
    ];
    let actual_names: Vec<&str> = mldsa_cases.iter().map(|c| c.name.as_str()).collect();
    assert_eq!(actual_names, expected_names);

    let raw_key = fixture
        .keys
        .get("mldsa")
        .expect("mldsa key must exist in vectors.json");
    let key = Key::from_json_bytes(raw_key.get().as_bytes(), &reg).unwrap();

    for case in mldsa_cases {
        assert_eq!(case.op, "verify", "case {} must be verify op", case.name);
        let raw = if !case.coz_b64ut.is_empty() {
            b64::decode(&case.coz_b64ut).unwrap()
        } else {
            case.coz.as_bytes().to_vec()
        };

        let (got_want, got_code) = match Coz::from_json_bytes(&raw, &reg) {
            Err(e) => (String::from("error"), String::from(e.code().as_str())),
            Ok(cz) => {
                // For the revoke vector, also verify with its embedded public key.
                if case.name == "mldsa revoke" {
                    let embedded = cz
                        .key
                        .as_ref()
                        .expect("mldsa revoke vector must carry embedded coz.key");
                    assert!(embedded.prv.is_none());
                    assert!(embedded.rvk.is_none());
                    assert!(embedded.verify_coz(&cz, &reg).unwrap());
                }
                match key.verify_coz(&cz, &reg) {
                    Ok(true) => (String::from("valid"), String::new()),
                    Ok(false) => (String::from("invalid"), String::new()),
                    Err(e) => (String::from("error"), String::from(e.code().as_str())),
                }
            },
        };

        assert_eq!(
            (got_want.as_str(), got_code.as_str()),
            (case.want.as_str(), case.code.as_str()),
            "case `{}` mismatch",
            case.name
        );
    }
}

/// Mirrors `Cyphrme/Coz/mldsa_test.go:TestMLDSAHedged`: signing the same `cad`
/// twice produces distinct ML-DSA-65 halves (and identical Ed25519 halves), and
/// both verify.
#[test]
fn hedged_signing_produces_distinct_valid_signatures() {
    let reg = mldsa_registry();
    let sk = decode_hex(RFC_SK_HEX);
    let pk = decode_hex(RFC_PK_HEX);

    let key = Key {
        alg: Some(String::from("MLDSA65-Ed25519")),
        prv: Some(Zeroizing::new(sk)),
        pub_key: Some(pk),
        ..Key::default()
    };

    let mut rng = TestRng(42);
    let sig_a = key.sign_with_rng(RFC_MSG, &reg, &mut rng).unwrap();
    let sig_b = key.sign_with_rng(RFC_MSG, &reg, &mut rng).unwrap();

    assert_ne!(
        &sig_a[..MLDSA_SIG_SIZE],
        &sig_b[..MLDSA_SIG_SIZE],
        "hedged ML-DSA halves of the same message should differ"
    );
    assert_eq!(
        &sig_a[MLDSA_SIG_SIZE..],
        &sig_b[MLDSA_SIG_SIZE..],
        "Ed25519 halves of the same message should match"
    );
    assert!(key.verify(RFC_MSG, &sig_a, &reg));
    assert!(key.verify(RFC_MSG, &sig_b, &reg));

    #[cfg(feature = "std")]
    {
        let os_a = key.sign(RFC_MSG, &reg).unwrap();
        let os_b = key.sign(RFC_MSG, &reg).unwrap();
        assert_ne!(&os_a[..MLDSA_SIG_SIZE], &os_b[..MLDSA_SIG_SIZE]);
        assert_eq!(&os_a[MLDSA_SIG_SIZE..], &os_b[MLDSA_SIG_SIZE..]);
        assert!(key.verify(RFC_MSG, &os_a, &reg));
        assert!(key.verify(RFC_MSG, &os_b, &reg));
    }
}

/// Mirrors `Cyphrme/Coz/mldsa_test.go:TestMLDSAReject`: rejects any signature
/// unless both halves verify over `M'` with the RFC 10073 ML-DSA context, and
/// rejects wrong key lengths and malformed public keys cleanly.
#[test]
fn adversarial_rejection_and_length_checks() {
    let reg = mldsa_registry();
    let mut rng = TestRng(7);
    let k = Key::generate_with_rng("MLDSA65-Ed25519", None, &reg, &mut rng).unwrap();
    let other = Key::generate_with_rng("MLDSA65-Ed25519", None, &reg, &mut rng).unwrap();

    let cad = Sha512::hash(br#"{"alg":"MLDSA65-Ed25519","msg":"reject-test"}"#);
    let sig = k.sign_with_rng(&cad, &reg, &mut rng).unwrap();
    let other_sig = other.sign_with_rng(&cad, &reg, &mut rng).unwrap();
    assert!(k.verify(&cad, &sig, &reg));

    let prv: &[u8] = k.prv.as_deref().unwrap().as_slice();
    let pub_key = k.pub_key.as_deref().unwrap();

    // Helper signing `msg` with arbitrary ML-DSA context `ctx` and pure Ed25519.
    let sign_parts = |msg: &[u8], ctx: &[u8]| -> Vec<u8> {
        let mut seed = Seed::default();
        seed.copy_from_slice(&prv[..MLDSA_PRV_SIZE]);
        let esk = ExpandedSigningKey::<MlDsa65>::from_seed(&seed);
        let pq = esk.sign_deterministic(msg, ctx).unwrap();
        let ed_sk = ed25519_zebra::SigningKey::try_from(&prv[MLDSA_PRV_SIZE..]).unwrap();
        let ed = ed_sk.sign(msg);
        let mut out = Vec::with_capacity(3373);
        out.extend_from_slice(pq.encode().as_slice());
        out.extend_from_slice(&ed.to_bytes());
        out
    };

    let flip = |idx: usize| -> Vec<u8> {
        let mut s = sig.clone();
        s[idx] ^= 1;
        s
    };

    let mut sig_long = sig.clone();
    sig_long.push(0);

    let mut other_mldsa = Vec::with_capacity(3373);
    other_mldsa.extend_from_slice(&other_sig[..MLDSA_SIG_SIZE]);
    other_mldsa.extend_from_slice(&sig[MLDSA_SIG_SIZE..]);

    let mut other_ed = Vec::with_capacity(3373);
    other_ed.extend_from_slice(&sig[..MLDSA_SIG_SIZE]);
    other_ed.extend_from_slice(&other_sig[MLDSA_SIG_SIZE..]);

    let m_prime = rfc10073_message_representative(&cad);

    let invalid_cases: [(&str, Vec<u8>); 9] = [
        ("ML-DSA flipped", flip(10)),
        ("Ed flipped", flip(MLDSA_SIG_SIZE + 10)),
        ("sig short", sig[..sig.len() - 1].to_vec()),
        ("sig long", sig_long),
        ("bare cad", sign_parts(&cad, b"")),
        ("empty ML-DSA context", sign_parts(&m_prime, b"")),
        (
            "wrong ML-DSA context",
            sign_parts(&m_prime, b"COMPSIG-MLDSA65-Ed25519-SHA256"),
        ),
        ("other ML-DSA half", other_mldsa),
        ("other Ed half", other_ed),
    ];

    for (name, bad_sig) in invalid_cases {
        assert!(
            !k.verify(&cad, &bad_sig, &reg),
            "{name}: Verify must reject"
        );
    }

    // Wrong pub lengths fail Thumbprint / check_public with ErrorCode::Key and Verify with false.
    for bad_pub in [
        pub_key[..pub_key.len() - 1].to_vec(),
        [pub_key, &[0u8]].concat(),
    ] {
        let bad_key = Key {
            alg: Some(String::from("MLDSA65-Ed25519")),
            pub_key: Some(bad_pub.clone()),
            ..Key::default()
        };
        assert_eq!(bad_key.thumbprint(&reg).unwrap_err().code(), ErrorCode::Key);
        assert_eq!(
            Mldsa65Ed25519::check_public(&bad_pub).unwrap_err().code(),
            ErrorCode::Key
        );
        assert!(!bad_key.verify(&cad, &sig, &reg));
    }

    // Wrong prv lengths fail derive_public, check_private, sign_with_rng, sign_deterministic.
    for bad_prv in [prv[..prv.len() - 1].to_vec(), [prv, &[0u8]].concat()] {
        assert_eq!(
            Mldsa65Ed25519::check_private(&bad_prv).unwrap_err().code(),
            ErrorCode::Key
        );
        assert_eq!(
            Mldsa65Ed25519::derive_public(&bad_prv).unwrap_err().code(),
            ErrorCode::Key
        );
        assert_eq!(
            Mldsa65Ed25519::sign_with_rng(&bad_prv, &cad, &mut rng)
                .unwrap_err()
                .code(),
            ErrorCode::Key
        );
        assert_eq!(
            Mldsa65Ed25519::sign_deterministic(&bad_prv, &cad)
                .unwrap_err()
                .code(),
            ErrorCode::Key
        );
    }

    // Malformed 1984-byte public keys pass check_public (length-only, matching Go
    // Coz_1.0.0) and return `false` at verification without panicking.
    let all_ff_pub = vec![0xffu8; 1984];
    assert!(Mldsa65Ed25519::check_public(&all_ff_pub).is_ok());
    assert!(!Mldsa65Ed25519::verify(&all_ff_pub, &cad, &sig));

    let mut off_curve_ed_pub = pub_key.to_vec();
    off_curve_ed_pub[MLDSA_PUB_SIZE..].fill(0);
    off_curve_ed_pub[MLDSA_PUB_SIZE] = 2; // y = 2 is off-curve for Ed25519
    assert!(Mldsa65Ed25519::check_public(&off_curve_ed_pub).is_ok());
    assert!(!Mldsa65Ed25519::verify(&off_curve_ed_pub, &cad, &sig));

    // Cases with a VALID Ed25519 public key and VALID Ed25519 signature over M'
    // so verify does not short-circuit and reaches ML-DSA key/sig decoding.
    assert!(Ed25519::verify(
        &pub_key[MLDSA_PUB_SIZE..],
        &m_prime,
        &sig[MLDSA_SIG_SIZE..]
    ));

    // 1. All-0xff ML-DSA pub with valid Ed25519 pub + valid Ed25519 sig.
    let mut bad_mldsa_pub = pub_key.to_vec();
    bad_mldsa_pub[..MLDSA_PUB_SIZE].fill(0xff);
    assert!(Mldsa65Ed25519::check_public(&bad_mldsa_pub).is_ok());
    assert!(!Mldsa65Ed25519::verify(&bad_mldsa_pub, &cad, &sig));

    // 2. All-0xff ML-DSA sig with valid Ed25519 sig -> Signature::try_from fails.
    let mut all_ff_mldsa_sig = sig.clone();
    all_ff_mldsa_sig[..MLDSA_SIG_SIZE].fill(0xff);
    assert!(Signature::<MlDsa65>::try_from(&all_ff_mldsa_sig[..MLDSA_SIG_SIZE]).is_err());
    assert!(!Mldsa65Ed25519::verify(pub_key, &cad, &all_ff_mldsa_sig));

    // 3. Corrupted ML-DSA hint cut (> Omega = 55) with valid Ed25519 sig.
    let mut bad_hint_cut = sig.clone();
    bad_hint_cut[MLDSA_SIG_SIZE - 1] = 56;
    assert!(Signature::<MlDsa65>::try_from(&bad_hint_cut[..MLDSA_SIG_SIZE]).is_err());
    assert!(!Mldsa65Ed25519::verify(pub_key, &cad, &bad_hint_cut));

    // 4. Non-zero ML-DSA hint padding after max_cut with valid Ed25519 sig.
    // Hint layout in ML-DSA-65: 55 index bytes (3248..3303) + 6 cut bytes (3303..3309).
    let mut bad_hint_pad = sig.clone();
    bad_hint_pad[MLDSA_SIG_SIZE - 6..MLDSA_SIG_SIZE].fill(0); // max_cut = 0
    bad_hint_pad[MLDSA_SIG_SIZE - 61] = 1; // non-zero padding in indices[0..]
    assert!(Signature::<MlDsa65>::try_from(&bad_hint_pad[..MLDSA_SIG_SIZE]).is_err());
    assert!(!Mldsa65Ed25519::verify(pub_key, &cad, &bad_hint_pad));
}

/// Mirrors `Cyphrme/Coz/mldsa_test.go:TestMLDSARevoke` for both wire `Key` and
/// typed `SigningKey<Mldsa65Ed25519>`.
#[test]
fn revoke_omits_pub_from_pay_and_embeds_public_key_in_coz_key() {
    let reg = mldsa_registry();
    let mut rng = TestRng(99);
    let ts1 = Timestamp::new(1_623_132_000).unwrap();
    let ts2 = Timestamp::new(1_623_132_001).unwrap();

    // Wire Key: `revoke` omits `pub` from `pay`, `revoke_with_key` places
    // public-only key in `coz.key` (never `prv`, never `rvk`).
    let mut k = Key::generate_with_rng("MLDSA65-Ed25519", Some(ts1), &reg, &mut rng).unwrap();
    let plain = k.revoke_with_rng(ts1, &reg, &mut rng).unwrap();
    assert!(k.is_revoked());
    assert!(plain.key.is_none());
    let plain_pay = Pay::from_json_bytes(plain.pay.as_deref().unwrap()).unwrap();
    assert!(plain_pay.is_revoke());
    assert!(
        !plain_pay.has_custom("pub"),
        "MLDSA65-Ed25519 revoke pay must omit pub"
    );
    assert!(k.verify_coz(&plain, &reg).unwrap());
    assert_eq!(
        k.sign_pay_raw_with_rng(&Pay::new(), &reg, &mut rng)
            .unwrap_err()
            .code(),
        ErrorCode::Revoked
    );

    // Re-revoking with `revoke_with_key` attaches public-only key in `coz.key`.
    let cz = k.revoke_with_key_and_rng(ts2, &reg, &mut rng).unwrap();
    let embedded = cz.key.as_ref().expect("revoke_with_key must set coz.key");
    assert_eq!(embedded.alg.as_deref(), Some("MLDSA65-Ed25519"));
    assert_eq!(embedded.pub_key, k.pub_key);
    assert_eq!(embedded.tmb, k.tmb);
    assert!(embedded.prv.is_none(), "coz.key must never include prv");
    assert!(embedded.rvk.is_none(), "coz.key must never include rvk");

    let cz_pay = Pay::from_json_bytes(cz.pay.as_deref().unwrap()).unwrap();
    assert!(!cz_pay.has_custom("pub"));

    // Wire JSON round-trip and verification using embedded `coz.key`.
    let wire = cz.to_json_bytes().unwrap();
    let got = Coz::from_json_bytes(&wire, &reg).unwrap();
    let got_key = got
        .key
        .as_ref()
        .expect("round-tripped revoke must keep key");
    assert!(got_key.prv.is_none());
    assert!(got_key.rvk.is_none());
    assert!(got_key.verify_coz(&got, &reg).unwrap());

    // Embedding MLDSA65-Ed25519 `pub` inside a revoke `pay` exceeds MaxRvkSize.
    let big_pay = format!(
        r#"{{"alg":"MLDSA65-Ed25519","now":1,"rvk":1,"tmb":"{}","pub":"{}"}}"#,
        k.tmb.as_ref().unwrap().to_b64(),
        b64::encode(k.pub_key.as_deref().unwrap())
    );
    assert_eq!(
        Pay::from_json_bytes(big_pay.as_bytes()).unwrap_err().code(),
        ErrorCode::RevokeSize
    );

    // Typed SigningKey<Mldsa65Ed25519> follows identical revocation rules.
    let mut sk = SigningKey::<Mldsa65Ed25519>::generate_with_rng(&mut rng).unwrap();
    let typed_plain = sk.revoke_with_rng(ts1, &mut rng).unwrap();
    assert!(sk.is_revoked());
    assert!(typed_plain.key.is_none());
    let typed_plain_pay = Pay::from_json_bytes(typed_plain.pay.as_deref().unwrap()).unwrap();
    assert!(!typed_plain_pay.has_custom("pub"));
    assert!(sk.verifying_key().verify_coz(&typed_plain).unwrap());
    assert_eq!(
        sk.sign_with_rng(b"cad", &mut rng).unwrap_err().code(),
        ErrorCode::Revoked
    );

    let typed_with_key = sk.revoke_with_key_and_rng(ts2, &mut rng).unwrap();
    let typed_embedded = typed_with_key.key.as_ref().unwrap();
    assert!(typed_embedded.prv.is_none());
    assert!(typed_embedded.rvk.is_none());
    assert_eq!(
        typed_embedded.pub_key.as_deref(),
        Some(sk.verifying_key().public_key_bytes())
    );
    assert!(sk.verifying_key().verify_coz(&typed_with_key).unwrap());
    assert!(typed_embedded.verify_coz(&typed_with_key, &reg).unwrap());

    #[cfg(feature = "std")]
    {
        let mut std_k = Key::generate("MLDSA65-Ed25519", &reg).unwrap();
        let std_plain = std_k.revoke(&reg).unwrap();
        assert!(
            !Pay::from_json_bytes(std_plain.pay.as_deref().unwrap())
                .unwrap()
                .has_custom("pub")
        );
        let std_cz = std_k.revoke_with_key(&reg).unwrap();
        let std_emb = std_cz.key.as_ref().unwrap();
        assert!(std_emb.prv.is_none());
        assert!(std_emb.rvk.is_none());
        assert!(std_emb.verify_coz(&std_cz, &reg).unwrap());
    }
}

#[test]
fn cached_signer_and_three_block_expand_s_and_malformed_pq_sig() {
    use coz_rs::Mldsa65Ed25519Signer;

    // 1. Cached signer matches one-shot deterministic signing, produces valid
    //    hedged signatures, and redacts secret material in Debug output.
    let sk = decode_hex(RFC_SK_HEX);
    let pk = decode_hex(RFC_PK_HEX);
    let signer = Mldsa65Ed25519Signer::from_seed(&sk).unwrap();
    assert_eq!(signer.verifying_key_bytes(), pk);
    assert!(format!("{signer:?}").contains("[REDACTED]"));

    let det_cached = signer.sign_deterministic(RFC_MSG).unwrap();
    let det_oneshot = Mldsa65Ed25519::sign_deterministic(&sk, RFC_MSG).unwrap();
    assert_eq!(det_cached, det_oneshot);
    assert!(Mldsa65Ed25519::verify(&pk, RFC_MSG, &det_cached));

    let mut rng = TestRng(777);
    let hedged_a = signer.sign_with_rng(RFC_MSG, &mut rng).unwrap();
    let hedged_b = signer.sign_with_rng(RFC_MSG, &mut rng).unwrap();
    assert_ne!(&hedged_a[..MLDSA_SIG_SIZE], &hedged_b[..MLDSA_SIG_SIZE]);
    assert_eq!(&hedged_a[MLDSA_SIG_SIZE..], &hedged_b[MLDSA_SIG_SIZE..]);
    assert!(Mldsa65Ed25519::verify(&pk, RFC_MSG, &hedged_a));
    assert!(Mldsa65Ed25519::verify(&pk, RFC_MSG, &hedged_b));

    #[cfg(feature = "std")]
    {
        let hedged_std = signer.sign(RFC_MSG).unwrap();
        assert!(Mldsa65Ed25519::verify(&pk, RFC_MSG, &hedged_std));
    }

    // 2. ML-DSA-65 seed `0000...36db` triggers a 3rd SHAKE256 squeeze block
    //    inside FIPS 204 `ExpandS` (~1/11,600 keys).
    let mut three_block_prv = [0u8; 64];
    three_block_prv[30] = 0x36;
    three_block_prv[31] = 0xdb;
    three_block_prv[32..64].fill(0x5a);
    let tb_signer = Mldsa65Ed25519Signer::from_seed(&three_block_prv).unwrap();
    let tb_pub = Mldsa65Ed25519::derive_public(&three_block_prv).unwrap();
    assert_eq!(tb_signer.verifying_key_bytes(), tb_pub);
    let tb_sig = tb_signer.sign_deterministic(b"three-block-cad").unwrap();
    assert_eq!(
        tb_sig,
        Mldsa65Ed25519::sign_deterministic(&three_block_prv, b"three-block-cad").unwrap()
    );
    assert!(Mldsa65Ed25519::verify(&tb_pub, b"three-block-cad", &tb_sig));

    // 3. Valid Ed25519 half paired with malformed ML-DSA hint encoding (all 0xff
    //    tail fails Signature::try_from before VerifyingKey::decode).
    let mut bad_hint = det_cached;
    bad_hint[MLDSA_SIG_SIZE - 80..MLDSA_SIG_SIZE].fill(0xff);
    assert!(!Mldsa65Ed25519::verify(&pk, RFC_MSG, &bad_hint));
}
