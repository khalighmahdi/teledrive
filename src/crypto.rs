//! Chunked AEAD encryption. XChaCha20-Poly1305, per-file key, per-chunk nonce.
//! Tampering with any chunk fails authentication. Encryption is mandatory.
use chacha20poly1305::{aead::{Aead, KeyInit, Payload}, XChaCha20Poly1305, XNonce};
use rand::RngCore;
use thiserror::Error;
use zeroize::Zeroize;

pub const CHUNK: usize = 256 * 1024;
#[derive(Error, Debug)]
pub enum CryptoError {
    #[error("authentication failed (data tampered or wrong key)")] Auth,
    #[error("invalid format")] Format,
}
#[derive(Clone)]
pub struct MasterKey(pub [u8; 32]);
impl Drop for MasterKey { fn drop(&mut self) { self.0.zeroize(); } }
impl MasterKey {
    pub fn generate() -> Self { let mut k=[0u8;32]; rand::thread_rng().fill_bytes(&mut k); Self(k) }
}

/// Encrypt bytes -> header(24B base nonce) || chunks(each len-prefixed u32 LE + ciphertext)
pub fn encrypt(key: &MasterKey, plain: &[u8]) -> Vec<u8> {
    let cipher = XChaCha20Poly1305::new((&key.0).into());
    let mut base=[0u8;24]; rand::thread_rng().fill_bytes(&mut base);
    let mut out = base.to_vec();
    for (i, chunk) in plain.chunks(CHUNK).enumerate() {
        let mut nonce = base; nonce[16..24].copy_from_slice(&(i as u64).to_le_bytes());
        let ct = cipher.encrypt(XNonce::from_slice(&nonce), Payload{msg:chunk, aad:&(i as u64).to_le_bytes()}).expect("encrypt");
        out.extend_from_slice(&(ct.len() as u32).to_le_bytes()); out.extend_from_slice(&ct);
    }
    if plain.is_empty() {
        let mut nonce=base; nonce[16..24].copy_from_slice(&0u64.to_le_bytes()); let ct = cipher.encrypt(XNonce::from_slice(&nonce), Payload{msg:&[], aad:&0u64.to_le_bytes()}).expect("encrypt");
        out.extend_from_slice(&(ct.len() as u32).to_le_bytes()); out.extend_from_slice(&ct);
    }
    out
}
pub fn decrypt(key: &MasterKey, data: &[u8]) -> Result<Vec<u8>, CryptoError> {
    if data.len() < 24 { return Err(CryptoError::Format); }
    let cipher = XChaCha20Poly1305::new((&key.0).into());
    let base: [u8;24] = data[..24].try_into().unwrap();
    let mut pos=24usize; let mut idx=0u64; let mut out=Vec::new();
    while pos < data.len() {
        if pos+4 > data.len() { return Err(CryptoError::Format); }
        let len = u32::from_le_bytes(data[pos..pos+4].try_into().unwrap()) as usize; pos+=4;
        if pos+len > data.len() { return Err(CryptoError::Format); }
        let mut nonce=base; nonce[16..24].copy_from_slice(&idx.to_le_bytes());
        let pt = cipher.decrypt(XNonce::from_slice(&nonce), Payload{msg:&data[pos..pos+len], aad:&idx.to_le_bytes()}).map_err(|_| CryptoError::Auth)?;
        out.extend_from_slice(&pt); pos+=len; idx+=1;
    }
    Ok(out)
}
/// Random opaque remote name (Telegram sees no real filename)
pub fn opaque_name() -> String {
    let mut b=[0u8;16]; rand::thread_rng().fill_bytes(&mut b);
    b.iter().map(|x| format!("{:02x}",x)).collect::<String>() + ".tdv"
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test] fn roundtrip() { let k=MasterKey::generate(); let d=vec![7u8; CHUNK*2+5]; assert_eq!(decrypt(&k,&encrypt(&k,&d)).unwrap(), d); }
    #[test] fn empty() { let k=MasterKey::generate(); assert_eq!(decrypt(&k,&encrypt(&k,&[])).unwrap(), Vec::<u8>::new()); }
    #[test] fn tamper_rejected() { let k=MasterKey::generate(); let mut c=encrypt(&k,b"hello"); let n=c.len(); c[n-1]^=1; assert!(decrypt(&k,&c).is_err()); }
    #[test] fn wrong_key_rejected() { let k=MasterKey::generate(); let c=encrypt(&k,b"hello"); assert!(decrypt(&MasterKey::generate(),&c).is_err()); }
    #[test] fn opaque() { assert!(opaque_name().ends_with(".tdv")); assert_ne!(opaque_name(), opaque_name()); }
}
