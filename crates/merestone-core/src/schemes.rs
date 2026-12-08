//! Signature sizes, as published.
//!
//! Every value here is taken from the standard, not measured:
//!
//! * Ed25519 — RFC 8032 (32-byte key, 64-byte signature)
//! * ML-DSA-44/65/87 — FIPS 204 (final, August 2024)
//! * SLH-DSA-SHA2-128s — FIPS 205 (final, August 2024)
//! * Falcon-512/1024 — the Falcon specification; NIST's draft standard is FN-DSA.
//!   Falcon signatures are variable-length; the figure used here is the
//!   specification's nominal average, so treat Falcon numbers as approximate.
//!
//! What these numbers do *not* tell you is how fast verification is, or how
//! they interact with your wire format. Those are measured in `benches/`.

use std::fmt;

/// A signature scheme, classical or post-quantum.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SigScheme {
    /// The classical baseline everything is compared against.
    Ed25519,
    MlDsa44,
    MlDsa65,
    MlDsa87,
    Falcon512,
    Falcon1024,
    SlhDsaSha2128s,
}

impl SigScheme {
    /// Every scheme this crate knows about, in ascending order of signature size.
    pub const ALL: [SigScheme; 7] = [
        SigScheme::Ed25519,
        SigScheme::Falcon512,
        SigScheme::Falcon1024,
        SigScheme::MlDsa44,
        SigScheme::MlDsa65,
        SigScheme::MlDsa87,
        SigScheme::SlhDsaSha2128s,
    ];

    /// Stable, lowercase identifier used in output.
    pub const fn name(self) -> &'static str {
        match self {
            SigScheme::Ed25519 => "ed25519",
            SigScheme::MlDsa44 => "ml-dsa-44",
            SigScheme::MlDsa65 => "ml-dsa-65",
            SigScheme::MlDsa87 => "ml-dsa-87",
            SigScheme::Falcon512 => "falcon-512",
            SigScheme::Falcon1024 => "falcon-1024",
            SigScheme::SlhDsaSha2128s => "slh-dsa-sha2-128s",
        }
    }

    /// The document a reviewer can check.
    pub const fn standard(self) -> &'static str {
        match self {
            SigScheme::Ed25519 => "RFC 8032",
            SigScheme::MlDsa44 | SigScheme::MlDsa65 | SigScheme::MlDsa87 => "FIPS 204",
            SigScheme::Falcon512 | SigScheme::Falcon1024 => "Falcon spec / draft FN-DSA",
            SigScheme::SlhDsaSha2128s => "FIPS 205",
        }
    }

    /// NIST security category, where one is defined.
    pub const fn nist_category(self) -> Option<u8> {
        match self {
            SigScheme::Ed25519 => None,
            SigScheme::MlDsa44 => Some(2),
            SigScheme::MlDsa65 | SigScheme::Falcon512 => Some(3),
            SigScheme::MlDsa87 | SigScheme::Falcon1024 => Some(5),
            SigScheme::SlhDsaSha2128s => Some(1),
        }
    }

    /// Public key size in bytes.
    pub const fn public_key_bytes(self) -> usize {
        match self {
            SigScheme::Ed25519 => 32,
            SigScheme::MlDsa44 => 1_312,
            SigScheme::MlDsa65 => 1_952,
            SigScheme::MlDsa87 => 2_592,
            SigScheme::Falcon512 => 897,
            SigScheme::Falcon1024 => 1_793,
            SigScheme::SlhDsaSha2128s => 32,
        }
    }

    /// Signature size in bytes. Approximate for Falcon (variable-length encoding).
    pub const fn signature_bytes(self) -> usize {
        match self {
            SigScheme::Ed25519 => 64,
            SigScheme::MlDsa44 => 2_420,
            SigScheme::MlDsa65 => 3_309,
            SigScheme::MlDsa87 => 4_627,
            SigScheme::Falcon512 => 666,
            SigScheme::Falcon1024 => 1_280,
            SigScheme::SlhDsaSha2128s => 7_856,
        }
    }

    /// How many times larger this signature is than an Ed25519 one.
    pub fn multiplier_vs_ed25519(self) -> f64 {
        self.signature_bytes() as f64 / SigScheme::Ed25519.signature_bytes() as f64
    }

    /// Whether the scheme is designed to survive a cryptographically relevant
    /// quantum computer. Ed25519 is the only non-PQ entry here.
    pub const fn is_post_quantum(self) -> bool {
        !matches!(self, SigScheme::Ed25519)
    }
}

impl fmt::Display for SigScheme {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn published_sizes_match_the_standards() {
        assert_eq!(SigScheme::Ed25519.signature_bytes(), 64);
        assert_eq!(SigScheme::MlDsa44.signature_bytes(), 2_420);
        assert_eq!(SigScheme::MlDsa65.signature_bytes(), 3_309);
        assert_eq!(SigScheme::MlDsa87.signature_bytes(), 4_627);
        assert_eq!(SigScheme::SlhDsaSha2128s.signature_bytes(), 7_856);
    }

    #[test]
    fn ml_dsa_65_is_roughly_52_times_an_ed25519_signature() {
        let m = SigScheme::MlDsa65.multiplier_vs_ed25519();
        assert!(m > 51.0 && m < 52.5, "expected ~51.7, got {m}");
    }

    #[test]
    fn only_ed25519_is_not_post_quantum() {
        assert!(!SigScheme::Ed25519.is_post_quantum());
        for s in SigScheme::ALL.iter().filter(|s| **s != SigScheme::Ed25519) {
            assert!(s.is_post_quantum(), "{s} should be post-quantum");
        }
    }
}
