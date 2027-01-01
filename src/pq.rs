//! Post-quantum hybrid key encapsulation (ML-KEM-768, FIPS 203) for future
//! device-to-device / sharing key exchange. File encryption itself stays
//! symmetric XChaCha20-Poly1305 with a 256-bit key (Grover-resistant margin);
//! ML-KEM protects key *exchange* against harvest-now-decrypt-later.
use ml_kem::{KemCore, MlKem768, EncodedSizeUser, kem::{Encapsulate, Decapsulate}};
use sha2::{Digest, Sha256};
pub struct PqKeypair { pub public: Vec<u8>, secret: Vec<u8> }
pub fn generate() -> PqKeypair {
    let (dk, ek) = MlKem768::generate(&mut rand::thread_rng());
    PqKeypair { public: ek.as_bytes().to_vec(), secret: dk.as_bytes().to_vec() }
}
/// Encapsulate to a public key -> (ciphertext, 32-byte hybrid wrapping key)
pub fn encapsulate(public: &[u8]) -> Result<(Vec<u8>, [u8;32]), String> {
    let ek = ml_kem::kem::EncapsulationKey::<ml_kem::MlKem768Params>::from_bytes(
        public.try_into().map_err(|_| "bad public key".to_string())?);
    let (ct, ss) = ek.encapsulate(&mut rand::thread_rng()).map_err(|_| "encapsulate failed".to_string())?;
    Ok((ct.to_vec(), Sha256::digest(ss).into()))
}
pub fn decapsulate(kp: &PqKeypair, ct: &[u8]) -> Result<[u8;32], String> {
    let dk = ml_kem::kem::DecapsulationKey::<ml_kem::MlKem768Params>::from_bytes(
        kp.secret.as_slice().try_into().map_err(|_| "bad secret".to_string())?);
    let ss = dk.decapsulate(ct.try_into().map_err(|_| "bad ciphertext".to_string())?)
        .map_err(|_| "decapsulate failed".to_string())?;
    Ok(Sha256::digest(ss).into())
}
#[cfg(test)] mod tests { use super::*;
    #[test] fn kem_roundtrip() { let kp=generate(); let (ct,k1)=encapsulate(&kp.public).unwrap();
        assert_eq!(k1, decapsulate(&kp,&ct).unwrap()); }
}
