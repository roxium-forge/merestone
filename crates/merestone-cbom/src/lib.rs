//! CycloneDX CBOM ingest, without pulling a JSON library into a security tool.
//!
//! Several good scanners already emit CycloneDX 1.6 cryptography
//! bill-of-materials files: `pqc-check`, `qScan`, `Quantum Core`, SCANOSS
//! `crypto-finder`. They agree on the schema and disagree on the details, so
//! this crate parses the document itself and tolerates missing fields rather
//! than failing the whole run.
//!
//! The reader below is deliberately small: no dependencies, no `unsafe`, and
//! every byte offset it rejects is reported so a maintainer can see why.

use std::fmt;

/// A parsed JSON value.
#[derive(Debug, Clone, PartialEq)]
pub enum Json {
    Null,
    Bool(bool),
    Number(f64),
    Str(String),
    Array(Vec<Json>),
    Object(Vec<(String, Json)>),
}

impl Json {
    /// Look up a key on an object.
    pub fn get(&self, key: &str) -> Option<&Json> {
        match self {
            Json::Object(pairs) => pairs.iter().find(|(k, _)| k == key).map(|(_, v)| v),
            _ => None,
        }
    }

    pub fn as_str(&self) -> Option<&str> {
        match self {
            Json::Str(s) => Some(s),
            _ => None,
        }
    }

    pub fn as_array(&self) -> Option<&[Json]> {
        match self {
            Json::Array(items) => Some(items),
            _ => None,
        }
    }
}

/// A parse failure, located by byte offset.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParseError {
    pub offset: usize,
    pub message: &'static str,
}

impl fmt::Display for ParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "json error at byte {}: {}", self.offset, self.message)
    }
}

impl std::error::Error for ParseError {}

struct Parser<'a> {
    bytes: &'a [u8],
    pos: usize,
}

fn fail<T>(offset: usize, message: &'static str) -> Result<T, ParseError> {
    Err(ParseError { offset, message })
}

impl<'a> Parser<'a> {
    fn new(input: &'a str) -> Self {
        Self {
            bytes: input.as_bytes(),
            pos: 0,
        }
    }

    fn skip_ws(&mut self) {
        while let Some(&b) = self.bytes.get(self.pos) {
            if matches!(b, b' ' | b'\t' | b'\n' | b'\r') {
                self.pos += 1;
            } else {
                break;
            }
        }
    }

    fn value(&mut self) -> Result<Json, ParseError> {
        self.skip_ws();
        match self.bytes.get(self.pos).copied() {
            None => fail(self.pos, "unexpected end of input"),
            Some(b'{') => self.object(),
            Some(b'[') => self.array(),
            Some(b'"') => self.string().map(Json::Str),
            Some(b't') => self.literal("true", Json::Bool(true)),
            Some(b'f') => self.literal("false", Json::Bool(false)),
            Some(b'n') => self.literal("null", Json::Null),
            Some(_) => self.number(),
        }
    }

    fn literal(&mut self, word: &str, value: Json) -> Result<Json, ParseError> {
        if self.bytes[self.pos..].starts_with(word.as_bytes()) {
            self.pos += word.len();
            Ok(value)
        } else {
            fail(self.pos, "invalid literal")
        }
    }

    fn object(&mut self) -> Result<Json, ParseError> {
        self.pos += 1;
        let mut pairs = Vec::new();
        self.skip_ws();
        if self.bytes.get(self.pos) == Some(&b'}') {
            self.pos += 1;
            return Ok(Json::Object(pairs));
        }
        loop {
            self.skip_ws();
            let key = self.string()?;
            self.skip_ws();
            if self.bytes.get(self.pos) != Some(&b':') {
                return fail(self.pos, "expected ':'");
            }
            self.pos += 1;
            let value = self.value()?;
            pairs.push((key, value));
            self.skip_ws();
            match self.bytes.get(self.pos) {
                Some(b',') => self.pos += 1,
                Some(b'}') => {
                    self.pos += 1;
                    return Ok(Json::Object(pairs));
                }
                _ => return fail(self.pos, "expected ',' or '}'"),
            }
        }
    }

    fn array(&mut self) -> Result<Json, ParseError> {
        self.pos += 1;
        let mut items = Vec::new();
        self.skip_ws();
        if self.bytes.get(self.pos) == Some(&b']') {
            self.pos += 1;
            return Ok(Json::Array(items));
        }
        loop {
            items.push(self.value()?);
            self.skip_ws();
            match self.bytes.get(self.pos) {
                Some(b',') => self.pos += 1,
                Some(b']') => {
                    self.pos += 1;
                    return Ok(Json::Array(items));
                }
                _ => return fail(self.pos, "expected ',' or ']'"),
            }
        }
    }
}

impl<'a> Parser<'a> {
    fn string(&mut self) -> Result<String, ParseError> {
        if self.bytes.get(self.pos) != Some(&b'"') {
            return fail(self.pos, "expected string");
        }
        self.pos += 1;
        let mut buf: Vec<u8> = Vec::new();
        loop {
            let b = match self.bytes.get(self.pos) {
                Some(&b) => b,
                None => return fail(self.pos, "unterminated string"),
            };
            self.pos += 1;
            match b {
                b'"' => return Ok(String::from_utf8_lossy(&buf).into_owned()),
                b'\\' => {
                    let esc = match self.bytes.get(self.pos) {
                        Some(&e) => e,
                        None => return fail(self.pos, "unterminated escape"),
                    };
                    self.pos += 1;
                    let ch = match esc {
                        b'"' => '"',
                        b'\\' => '\\',
                        b'/' => '/',
                        b'b' => '\u{8}',
                        b'f' => '\u{c}',
                        b'n' => '\n',
                        b'r' => '\r',
                        b't' => '\t',
                        b'u' => {
                            let hex = match self.bytes.get(self.pos..self.pos + 4) {
                                Some(h) => h,
                                None => return fail(self.pos, "short unicode escape"),
                            };
                            let text = match std::str::from_utf8(hex) {
                                Ok(t) => t,
                                Err(_) => return fail(self.pos, "bad unicode escape"),
                            };
                            let code = match u32::from_str_radix(text, 16) {
                                Ok(c) => c,
                                Err(_) => return fail(self.pos, "bad unicode escape"),
                            };
                            self.pos += 4;
                            char::from_u32(code).unwrap_or('\u{fffd}')
                        }
                        _ => return fail(self.pos, "invalid escape"),
                    };
                    let mut tmp = [0u8; 4];
                    buf.extend_from_slice(ch.encode_utf8(&mut tmp).as_bytes());
                }
                _ => buf.push(b),
            }
        }
    }

    fn number(&mut self) -> Result<Json, ParseError> {
        let start = self.pos;
        while let Some(&b) = self.bytes.get(self.pos) {
            if matches!(b, b'-' | b'+' | b'.' | b'e' | b'E' | b'0'..=b'9') {
                self.pos += 1;
            } else {
                break;
            }
        }
        if start == self.pos {
            return fail(self.pos, "invalid value");
        }
        let text = match std::str::from_utf8(&self.bytes[start..self.pos]) {
            Ok(t) => t,
            Err(_) => return fail(start, "invalid number"),
        };
        match text.parse::<f64>() {
            Ok(n) => Ok(Json::Number(n)),
            Err(_) => fail(start, "invalid number"),
        }
    }
}

/// Parse a complete JSON document.
pub fn parse(input: &str) -> Result<Json, ParseError> {
    let mut p = Parser::new(input);
    let value = p.value()?;
    p.skip_ws();
    if p.pos != p.bytes.len() {
        return fail(p.pos, "trailing data");
    }
    Ok(value)
}

/// What a cryptographic asset is used for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Primitive {
    Signature,
    KeyExchange,
    KeyDerivation,
    Hash,
    /// Not recognised. **Unclassified is not the same as safe** — a report
    /// must surface these for review rather than count them as clear.
    Other,
}

impl Primitive {
    pub const fn label(self) -> &'static str {
        match self {
            Primitive::Signature => "signature",
            Primitive::KeyExchange => "key-exchange",
            Primitive::KeyDerivation => "key-derivation",
            Primitive::Hash => "hash",
            Primitive::Other => "unclassified",
        }
    }
}

/// One cryptographic asset found by a scanner.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CryptoAsset {
    pub name: String,
    pub primitive: Primitive,
    /// True when a cryptographically relevant quantum computer would break it.
    pub quantum_vulnerable: bool,
}

/// Every asset in a bill of materials.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Cbom {
    pub assets: Vec<CryptoAsset>,
}

impl Cbom {
    pub fn vulnerable(&self) -> usize {
        self.assets.iter().filter(|a| a.quantum_vulnerable).count()
    }

    pub fn unclassified(&self) -> usize {
        self.assets
            .iter()
            .filter(|a| a.primitive == Primitive::Other)
            .count()
    }
}

/// Why a document could not be ingested.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IngestError {
    Parse(ParseError),
    /// Parsed as JSON, but there is no `components` array to read.
    NotACbom,
}

impl fmt::Display for IngestError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            IngestError::Parse(e) => write!(f, "{e}"),
            IngestError::NotACbom => f.write_str("not a CBOM: no `components` array"),
        }
    }
}

impl std::error::Error for IngestError {}

/// Classify an algorithm name into a primitive and a vulnerability verdict.
///
/// Hashes are deliberately treated as *not* broken: Grover halves their
/// strength, which matters for margin but does not forge signatures. MD5 and
/// SHA-1 are flagged because they are broken classically, not quantumly.
pub fn classify(algorithm: &str) -> (Primitive, bool) {
    let a = algorithm.trim().to_ascii_lowercase();
    let has = |needles: &[&str]| needles.iter().any(|n| a.contains(n));

    if has(&[
        "ml-dsa",
        "mldsa",
        "dilithium",
        "falcon",
        "fn-dsa",
        "slh-dsa",
        "sphincs",
        "xmss",
        "lms",
    ]) {
        (Primitive::Signature, false)
    } else if has(&["ml-kem", "mlkem", "kyber"]) {
        (Primitive::KeyExchange, false)
    } else if has(&[
        "rsa",
        "ecdsa",
        "eddsa",
        "ed25519",
        "secp256k1",
        "p-256",
        "p256",
        "secp256r1",
        "schnorr",
    ]) {
        (Primitive::Signature, true)
    } else if has(&["ecdh", "x25519", "diffie"]) {
        (Primitive::KeyExchange, true)
    } else if has(&["md5", "sha-1", "sha1"]) {
        (Primitive::Hash, true)
    } else if has(&["sha-256", "sha256", "keccak", "sha3", "blake"]) {
        (Primitive::Hash, false)
    } else {
        (Primitive::Other, false)
    }
}

/// Read a CycloneDX CBOM into the canonical model.
pub fn ingest(input: &str) -> Result<Cbom, IngestError> {
    let root = parse(input).map_err(IngestError::Parse)?;
    let top = root
        .get("components")
        .and_then(|c| c.as_array())
        .ok_or(IngestError::NotACbom)?;

    let mut flat: Vec<&Json> = Vec::new();
    for component in top {
        collect_components(component, &mut flat);
    }

    let mut assets = Vec::with_capacity(flat.len());
    for component in flat {
        let fallback = component
            .get("name")
            .and_then(|n| n.as_str())
            .unwrap_or("unnamed");
        let algorithm = component
            .get("cryptoProperties")
            .and_then(|p| p.get("algorithmProperties"))
            .and_then(|p| p.get("algorithmName"))
            .and_then(|n| n.as_str());
        let name = algorithm.unwrap_or(fallback);
        let (primitive, quantum_vulnerable) = classify(name);
        assets.push(CryptoAsset {
            name: name.to_string(),
            primitive,
            quantum_vulnerable,
        });
    }

    Ok(Cbom { assets })
}

/// Depth-first collection of a component and its nested components.
///
/// CycloneDX allows `components[].components`. A producer that groups findings
/// hierarchically would otherwise have most of its inventory silently dropped —
/// which is precisely the failure mode this tool exists to prevent. Understating
/// exposure is worse than reporting nothing.
fn collect_components<'a>(component: &'a Json, out: &mut Vec<&'a Json>) {
    out.push(component);
    if let Some(nested) = component.get("components").and_then(|c| c.as_array()) {
        for child in nested {
            collect_components(child, out);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE: &str = r#"
    {
      "bomFormat": "CycloneDX",
      "specVersion": "1.6",
      "components": [
        { "name": "tx-signer", "cryptoProperties": { "algorithmProperties": { "algorithmName": "RSA-2048" } } },
        { "name": "pq-signer", "cryptoProperties": { "algorithmProperties": { "algorithmName": "ML-DSA-65" } } },
        { "name": "hasher",   "cryptoProperties": { "algorithmProperties": { "algorithmName": "SHA-256" } } },
        { "name": "mystery",  "cryptoProperties": { "algorithmProperties": { "algorithmName": "proprietary-v1" } } },
        { "name": "bare-name-only" }
      ]
    }
    "#;

    #[test]
    fn ingest_reads_components_and_classifies() {
        let cbom = ingest(SAMPLE).expect("sample should parse");
        assert_eq!(cbom.assets.len(), 5);
        assert_eq!(cbom.vulnerable(), 1, "only RSA-2048 is quantum-vulnerable");
        assert_eq!(
            cbom.unclassified(),
            2,
            "proprietary-v1 and the component with no declared algorithm both need review"
        );
    }

    #[test]
    fn post_quantum_schemes_are_clear() {
        assert_eq!(classify("ML-DSA-65"), (Primitive::Signature, false));
        assert_eq!(classify("Falcon-512"), (Primitive::Signature, false));
        assert_eq!(classify("SLH-DSA-SHA2-128s"), (Primitive::Signature, false));
        assert_eq!(classify("ML-KEM-768"), (Primitive::KeyExchange, false));
    }

    #[test]
    fn classical_schemes_are_vulnerable() {
        assert_eq!(classify("ECDSA-secp256k1"), (Primitive::Signature, true));
        assert_eq!(classify("Ed25519"), (Primitive::Signature, true));
        assert_eq!(classify("X25519"), (Primitive::KeyExchange, true));
    }

    #[test]
    fn unknown_algorithm_is_unclassified_not_clear() {
        let (primitive, vulnerable) = classify("proprietary-v1");
        assert_eq!(primitive, Primitive::Other);
        assert!(!vulnerable);
        assert_eq!(primitive.label(), "unclassified");
    }

    #[test]
    fn fallback_name_is_used_when_no_algorithm_is_declared() {
        let cbom = ingest(SAMPLE).unwrap();
        assert!(cbom.assets.iter().any(|a| a.name == "bare-name-only"));
    }

    #[test]
    fn malformed_json_reports_an_offset() {
        let err = parse("{ \"a\": }").unwrap_err();
        assert!(err.offset > 0);
    }

    #[test]
    fn trailing_data_is_rejected() {
        assert_eq!(parse("{} junk").unwrap_err().message, "trailing data");
    }

    #[test]
    fn document_without_components_is_not_a_cbom() {
        assert_eq!(
            ingest("{ \"bomFormat\": \"CycloneDX\" }"),
            Err(IngestError::NotACbom)
        );
    }

    #[test]
    fn unicode_escapes_survive() {
        let v = parse(r#""caf\u00e9""#).unwrap();
        assert_eq!(v.as_str(), Some("café"));
    }

    #[test]
    fn nested_components_are_collected_not_dropped() {
        let nested = r#"
        {
          "components": [
            {
              "name": "wallet-binary",
              "components": [
                { "name": "signer", "cryptoProperties": { "algorithmProperties": { "algorithmName": "ECDSA-secp256k1" } } },
                { "name": "kex",    "cryptoProperties": { "algorithmProperties": { "algorithmName": "X25519" } } }
              ]
            },
            { "name": "top-level", "cryptoProperties": { "algorithmProperties": { "algorithmName": "ML-DSA-65" } } }
          ]
        }
        "#;
        let cbom = ingest(nested).expect("nested CBOM should parse");
        assert_eq!(
            cbom.assets.len(),
            4,
            "parent plus two children plus sibling"
        );
        assert_eq!(cbom.vulnerable(), 2, "secp256k1 and X25519");
    }
}
