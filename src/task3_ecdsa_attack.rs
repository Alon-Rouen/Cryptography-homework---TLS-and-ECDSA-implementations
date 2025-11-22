use p256::ecdsa::{
    signature::Verifier,
    Signature, SigningKey, VerifyingKey,
};
use sha2::{Digest, Sha256};
use p256::{Scalar, NonZeroScalar, AffinePoint, ProjectivePoint};
use p256::elliptic_curve::PrimeField;
use p256::elliptic_curve::group::GroupEncoding;

/// Helper function to convert hash output to fixed 32-byte array
fn hash_to_bytes(data: &[u8]) -> [u8; 32] {
    let mut result = [0u8; 32];
    result.copy_from_slice(&Sha256::digest(data)[..32]);
    result
}

/// ECDSA attack demonstrating the danger of nonce reuse
pub fn demo_attack() {
    println!("=== ECDSA Nonce Reuse Attack Demo ===\n");
    
    // Setup: generate a signing key pair
    let signing_key = SigningKey::random(&mut rand::thread_rng());
    let verifying_key = VerifyingKey::from(&signing_key);

    // Two different messages
    let msg1 = b"first message";
    let msg2 = b"second message";

    // Compute message hashes
    let h1_bytes = hash_to_bytes(msg1);
    let h2_bytes = hash_to_bytes(msg2);
    let h1 = Scalar::from_repr(h1_bytes.into()).unwrap();
    let h2 = Scalar::from_repr(h2_bytes.into()).unwrap();

    // Simulate nonce reuse: use same k for both signatures
    // In practice this happens due to broken RNGs
    let k_bytes = [42u8; 32];
    let k = Scalar::from_repr(k_bytes.into()).unwrap();
    let k_inv = k.invert().unwrap();

    // Compute r = x-coordinate of k*G
    let generator = ProjectivePoint::GENERATOR;
    let point = generator * k;
    let point_affine = AffinePoint::from(point);
    let point_bytes = point_affine.to_bytes();
    
    let mut r_bytes = [0u8; 32];
    r_bytes.copy_from_slice(&point_bytes[1..33]);
    let r_scalar = Scalar::from_repr(r_bytes.into()).unwrap();
    let r_nonzero = NonZeroScalar::try_from(&r_bytes[..]).unwrap();

    // Get private key for signature generation
    let d_bytes = signing_key.to_bytes();
    let d = Scalar::from_repr(d_bytes.into()).unwrap();

    println!("Part 1: Creating two signatures with same nonce\n");

    // Generate first signature: s1 = k^(-1) * (h1 + d*r)
    let s1 = k_inv * (h1 + (d * r_scalar));
    let s1_nonzero = NonZeroScalar::try_from(&s1.to_bytes()[..]).unwrap();
    let sig1 = Signature::from_scalars(r_nonzero, s1_nonzero).unwrap();

    println!("Signature 1:");
    println!("  r: {}", hex::encode(sig1.r().to_bytes()));
    println!("  s: {}", hex::encode(sig1.s().to_bytes()));

    // Generate second signature with SAME k: s2 = k^(-1) * (h2 + d*r)
    let s2 = k_inv * (h2 + (d * r_scalar));
    let s2_nonzero = NonZeroScalar::try_from(&s2.to_bytes()[..]).unwrap();
    let sig2 = Signature::from_scalars(r_nonzero, s2_nonzero).unwrap();

    println!("\nSignature 2:");
    println!("  r: {} (same as sig1!)", hex::encode(sig2.r().to_bytes()));
    println!("  s: {}", hex::encode(sig2.s().to_bytes()));

    // Verify both signatures work
    println!("\nVerification:");
    println!("  Signature 1 valid: {}", verifying_key.verify(msg1, &sig1).is_ok());
    println!("  Signature 2 valid: {}", verifying_key.verify(msg2, &sig2).is_ok());

    // Now perform the attack
    println!("\nPart 2: Exploiting nonce reuse\n");
    println!("An attacker observing both signatures can recover the private key:");

    let s1_scalar = Scalar::from_repr(sig1.s().to_bytes()).unwrap();
    let s2_scalar = Scalar::from_repr(sig2.s().to_bytes()).unwrap();

    // Recovery attack:
    // From s1 - s2 = k^(-1) * (h1 - h2), we get k = (h1 - h2) / (s1 - s2)
    let k_recovered = (h1 - h2) * (s1_scalar - s2_scalar).invert().unwrap();

    println!("Step 1: Recover nonce k");
    println!("  Original k:  {}", hex::encode(k.to_bytes()));
    println!("  Recovered k: {}", hex::encode(k_recovered.to_bytes()));
    println!("  Match: {}", k == k_recovered);

    // From s1 = k^(-1) * (h1 + d*r), we get d = r^(-1) * (s1*k - h1)
    let d_recovered = r_scalar.invert().unwrap() * ((s1_scalar * k_recovered) - h1);

    println!("\nStep 2: Recover private key d");
    println!("  Original d:  {}", hex::encode(d.to_bytes()));
    println!("  Recovered d: {}", hex::encode(d_recovered.to_bytes()));
    println!("  Match: {}", d == d_recovered);

    // Demonstrate complete compromise by forging a signature
    println!("\nPart 3: Forging signatures with recovered key\n");
    
    let msg3 = b"forged message by attacker";
    let h3_bytes = hash_to_bytes(msg3);
    let h3 = Scalar::from_repr(h3_bytes.into()).unwrap();

    // Create new signature with recovered key
    let k_new_bytes = [99u8; 32];
    let k_new = Scalar::from_repr(k_new_bytes.into()).unwrap();
    let k_new_inv = k_new.invert().unwrap();

    let point_new = generator * k_new;
    let point_new_affine = AffinePoint::from(point_new);
    let point_new_bytes = point_new_affine.to_bytes();
    let mut r_new_bytes = [0u8; 32];
    r_new_bytes.copy_from_slice(&point_new_bytes[1..33]);
    let r_new_scalar = Scalar::from_repr(r_new_bytes.into()).unwrap();
    let r_new_nonzero = NonZeroScalar::try_from(&r_new_bytes[..]).unwrap();

    let s_new = k_new_inv * (h3 + (d_recovered * r_new_scalar));
    let s_new_nonzero = NonZeroScalar::try_from(&s_new.to_bytes()[..]).unwrap();
    let forged_sig = Signature::from_scalars(r_new_nonzero, s_new_nonzero).unwrap();

    println!("Forged message: {:?}", std::str::from_utf8(msg3).unwrap());
    println!("Forged signature valid: {}", 
        verifying_key.verify(msg3, &forged_sig).is_ok());

    println!("\n=== Attack Summary ===");
    println!("1. Observed two signatures with identical r values");
    println!("2. Computed k = (h1 - h2) / (s1 - s2)");
    println!("3. Computed d = r^(-1) * (s*k - h)");
    println!("4. Successfully forged signature on arbitrary message");
    println!("\nReal-world examples:");
    println!("- Sony PS3 (2010): Console signing keys compromised");
    println!("- Bitcoin wallets with faulty random number generators");
}