use ed25519_dalek::{SigningKey, VerifyingKey, Signer, Verifier};
use rand::rngs::OsRng;
use rand::RngCore;

/// Signed Diffie–Hellman demonstration
pub fn demo_sigdhl() {
    println!("=== Signed Diffie-Hellman Demo ===");

    // === 1. Generate Ed25519 signing keypair ===
    let mut csprng = OsRng {};
    let mut secret_bytes = [0u8; 32];
    csprng.fill_bytes(&mut secret_bytes);

    let signing_key = SigningKey::from_bytes(&secret_bytes);
    let verifying_key = VerifyingKey::from(&signing_key);

    // === 2. Fake DH public messages ===
    let alice_msg = b"Alice's DH public info";
    let bob_msg = b"Bob's DH public info";

    // === 3. Sign messages ===
    let sig_a = signing_key.sign(alice_msg);
    let sig_b = signing_key.sign(bob_msg);

    // === 4. Verify ===
    println!("Alice signature valid: {}", verifying_key.verify(alice_msg, &sig_a).is_ok());
    println!("Bob signature valid: {}", verifying_key.verify(bob_msg, &sig_b).is_ok());
}
