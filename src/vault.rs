//! Master-key wrapping with Argon2id + XChaCha20-Poly1305. Password >= 12 chars.
use crate::crypto::{decrypt, encrypt, MasterKey};
use argon2::{Argon2, PasswordHasher, password_hash::{SaltString, rand_core::OsRng}};
use serde::{Deserialize, Serialize};
#[derive(Serialize, Deserialize)]
pub struct WrappedKey { pub salt: String, pub wrapped: Vec<u8> }
fn derive(password: &str, salt: &SaltString) -> MasterKey {
    let hash = Argon2::default().hash_password(password.as_bytes(), salt).unwrap();
    let bytes = hash.hash.unwrap(); let mut k=[0u8;32]; k.copy_from_slice(&bytes.as_bytes()[..32]); MasterKey(k)
}
pub fn wrap(master: &MasterKey, password: &str) -> Result<WrappedKey, String> {
    if password.chars().count() < 12 { return Err("password must be at least 12 characters".into()); }
    let salt = SaltString::generate(&mut OsRng);
    let kek = derive(password, &salt);
    Ok(WrappedKey { salt: salt.to_string(), wrapped: encrypt(&kek, &master.0) })
}
pub fn unwrap(w: &WrappedKey, password: &str) -> Result<MasterKey, String> {
    let salt = SaltString::from_b64(&w.salt).map_err(|e| e.to_string())?;
    let kek = derive(password, &salt);
    let pt = decrypt(&kek, &w.wrapped).map_err(|_| "wrong password".to_string())?;
    let mut k=[0u8;32]; k.copy_from_slice(&pt[..32]); Ok(MasterKey(k))
}
#[cfg(test)] mod tests { use super::*;
    #[test] fn wrap_roundtrip() { let m=MasterKey::generate(); let w=wrap(&m,"correct horse battery").unwrap();
        assert_eq!(unwrap(&w,"correct horse battery").unwrap().0, m.0); assert!(unwrap(&w,"wrong password here").is_err()); }
    #[test] fn short_password() { assert!(wrap(&MasterKey::generate(),"short").is_err()); }
}
