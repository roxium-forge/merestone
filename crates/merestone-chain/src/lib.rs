//! Chain-specific exposure rules.
//!
//! Code scanners find `secp256k1` in your source. They cannot tell you that a
//! third of your coins sit behind public keys that are already on-chain. That
//! requires knowing the chain's output types, so those rules live here, in one
//! auditable place.
//!
//! **These classifications are model assumptions.** They are stated
//! normatively in `spec/PQM-001.adoc`. Where a rule is debatable, it is marked
//! as debatable rather than decided silently — an exposure report that
//! overstates safety is worse than no report.

use merestone_core::ExposureClass;

/// A Bitcoin output type.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OutputType {
    /// Pay-to-public-key: the public key *is* the output. Exposed from creation.
    P2Pk,
    /// Pay-to-public-key-hash: only a hash until the output is spent.
    P2Pkh,
    /// Pay-to-script-hash: script hidden until spend.
    P2Sh,
    /// Pay-to-witness-public-key-hash.
    P2Wpkh,
    /// Pay-to-witness-script-hash.
    P2Wsh,
    /// Taproot key-path: the output key is a tweaked public key, on-chain.
    P2TrKeyPath,
    /// BIP-360 style output that does not reveal a signing key. Labelled
    /// explicitly; we do not attempt to auto-detect it.
    P2Mr,
    /// Could not be classified.
    Unknown,
}

impl OutputType {
    pub const fn name(self) -> &'static str {
        match self {
            OutputType::P2Pk => "P2PK",
            OutputType::P2Pkh => "P2PKH",
            OutputType::P2Sh => "P2SH",
            OutputType::P2Wpkh => "P2WPKH",
            OutputType::P2Wsh => "P2WSH",
            OutputType::P2TrKeyPath => "P2TR-keypath",
            OutputType::P2Mr => "P2MR",
            OutputType::Unknown => "unknown",
        }
    }

    /// How this output type maps onto the exposure model.
    pub const fn exposure(self) -> ExposureClass {
        match self {
            OutputType::P2Pk => ExposureClass::Structural,
            OutputType::P2TrKeyPath => ExposureClass::Structural,
            OutputType::P2Pkh => ExposureClass::Operational,
            OutputType::P2Sh => ExposureClass::Operational,
            OutputType::P2Wpkh => ExposureClass::Operational,
            OutputType::P2Wsh => ExposureClass::Operational,
            OutputType::P2Mr => ExposureClass::Compensated,
            OutputType::Unknown => ExposureClass::Operational,
        }
    }

    /// Why this output type got that classification.
    pub const fn rationale(self) -> &'static str {
        match self {
            OutputType::P2Pk => "the public key is the output; it is on-chain from creation",
            OutputType::P2TrKeyPath => {
                "the output key is a tweaked public key; key-path spends reveal the spend path"
            }
            OutputType::P2Pkh => "only a hash is on-chain until the output is first spent",
            OutputType::P2Sh => "the redeem script stays hidden until the output is spent",
            OutputType::P2Wpkh => "witness key hash; nothing revealed until spend",
            OutputType::P2Wsh => "witness script hash; script stays hidden until spend",
            OutputType::P2Mr => "designed not to reveal a signing key on-chain (BIP-360 style)",
            OutputType::Unknown => "unclassified; treated as needing review",
        }
    }
}

/// Classify a Bitcoin output script from its hex encoding.
///
/// Handles the common templates only. Anything unrecognised is [`OutputType::Unknown`]
/// rather than guessed, so the report says "review this" instead of "you are safe".
pub fn classify_script_hex(script_hex: &str) -> OutputType {
    let s = script_hex.trim().to_ascii_lowercase();
    if s.starts_with("76a914") && s.ends_with("88ac") {
        OutputType::P2Pkh
    } else if s.starts_with("a914") && s.ends_with("87") {
        OutputType::P2Sh
    } else if s.starts_with("0014") && s.len() == 44 {
        OutputType::P2Wpkh
    } else if s.starts_with("0020") && s.len() == 68 {
        OutputType::P2Wsh
    } else if s.starts_with("5120") && s.len() == 68 {
        OutputType::P2TrKeyPath
    } else if s.starts_with("21") && s.len() == 70 && s.ends_with("ac") {
        // 0x21 (push 33-byte key) + key + 0xac (OP_CHECKSIG) = 35 bytes = 70 hex
        OutputType::P2Pk
    } else {
        OutputType::Unknown
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn p2pkh_is_operational_not_structural() {
        let t = classify_script_hex("76a91489abcdefabbaabbaabbaabbaabbaabbaabbaabba88ac");
        assert_eq!(t, OutputType::P2Pkh);
        assert_eq!(t.exposure(), ExposureClass::Operational);
    }

    #[test]
    fn bare_public_key_output_is_structural() {
        let s = format!("21{}{}", "11".repeat(33), "ac");
        let t = classify_script_hex(&s);
        assert_eq!(t, OutputType::P2Pk);
        assert_eq!(t.exposure(), ExposureClass::Structural);
    }

    #[test]
    fn taproot_output_is_structural() {
        let s = format!("5120{}", "22".repeat(32));
        let t = classify_script_hex(&s);
        assert_eq!(t, OutputType::P2TrKeyPath);
        assert_eq!(t.exposure(), ExposureClass::Structural);
    }

    #[test]
    fn unrecognised_script_is_not_assumed_safe() {
        let t = classify_script_hex("deadbeef");
        assert_eq!(t, OutputType::Unknown);
        assert!(t.exposure().is_actionable());
    }

    #[test]
    fn p2mr_is_the_only_compensated_template() {
        assert_eq!(OutputType::P2Mr.exposure(), ExposureClass::Compensated);
        assert!(OutputType::P2Mr.rationale().contains("BIP-360"));
    }
}
