//! 24-word BIP39 recovery phrase for the 256-bit master key (like crypto wallets).
use crate::crypto::MasterKey;
use bip39::{Language, Mnemonic};
pub fn phrase_for(key: &MasterKey) -> String {
    Mnemonic::from_entropy_in(Language::English, &key.0).unwrap().to_string()
}
pub fn key_from_phrase(phrase: &str) -> Result<MasterKey, String> {
    let m = Mnemonic::parse_in(Language::English, phrase.trim()).map_err(|e| e.to_string())?;
    let (entropy, len) = m.to_entropy_array();
    if len != 32 { return Err("phrase must be 24 words".into()); }
    let mut k=[0u8;32]; k.copy_from_slice(&entropy[..32]); Ok(MasterKey(k))
}
#[cfg(test)] mod tests { use super::*;
    #[test] fn phrase_roundtrip() { let k=MasterKey::generate(); let p=phrase_for(&k);
        assert_eq!(p.split_whitespace().count(),24); assert_eq!(key_from_phrase(&p).unwrap().0,k.0); }
    #[test] fn bad_phrase() { assert!(key_from_phrase("not a real phrase").is_err()); }
}
