use rand::rngs::OsRng;
use sha2::{Sha256, Digest};
use x25519_dalek::{EphemeralSecret, PublicKey};
use hmac::{Hmac, Mac};
use p256::ecdsa::{SigningKey, VerifyingKey, Signature, signature::{Signer, Verifier}};
use hex;
use rand::RngCore;

type HmacSha256 = Hmac<Sha256>;

// HKDF-Extract as defined in RFC 5869
fn hkdf_extract(salt: &[u8], ikm: &[u8]) -> Vec<u8> {
    let mut mac = HmacSha256::new_from_slice(salt).unwrap();
    mac.update(ikm);
    mac.finalize().into_bytes().to_vec()
}

// HKDF-Expand as defined in RFC 5869
fn hkdf_expand(prk: &[u8], info: &[u8]) -> Vec<u8> {
    let mut mac = HmacSha256::new_from_slice(prk).unwrap();
    mac.update(info);
    mac.update(&[1u8]);
    mac.finalize().into_bytes().to_vec()
}

// DeriveHS function from assignment specification
fn derive_hs(gxy: &[u8]) -> Vec<u8> {
    let zeros = [0u8; 32];
    
    // Step 1: ES = HKDF.Extract(0, 0)
    let es = hkdf_extract(&zeros, &zeros);
    
    // Step 2: dES = HKDF.Expand(ES, SHA256("DerivedES"))
    let des = hkdf_expand(&es, &Sha256::digest(b"DerivedES"));
    
    // Step 3: HS = HKDF.Extract(dES, SHA256(g^xy))
    let hs = hkdf_extract(&des, &Sha256::digest(gxy));
    
    hs
}

// KeySchedule1: First key derivation stage
fn key_schedule1(gxy: &[u8]) -> (Vec<u8>, Vec<u8>) {
    let hs = derive_hs(gxy);
    
    let k1c = hkdf_expand(&hs, &Sha256::digest(b"ClientKE"));
    let k1s = hkdf_expand(&hs, &Sha256::digest(b"ServerKE"));
    
    (k1c, k1s)
}

// KeySchedule2: Second key derivation stage
fn key_schedule2(
    nonce_c: &[u8], 
    x: &[u8], 
    nonce_s: &[u8], 
    y: &[u8], 
    gxy: &[u8]
) -> (Vec<u8>, Vec<u8>) {
    let hs = derive_hs(gxy);

    // Build ClientKC context
    let mut client_context = Vec::new();
    client_context.extend_from_slice(nonce_c);
    client_context.extend_from_slice(x);
    client_context.extend_from_slice(nonce_s);
    client_context.extend_from_slice(y);
    client_context.extend_from_slice(b"ClientKC");
    let client_kc = Sha256::digest(&client_context);

    // Build ServerKC context
    let mut server_context = Vec::new();
    server_context.extend_from_slice(nonce_c);
    server_context.extend_from_slice(x);
    server_context.extend_from_slice(nonce_s);
    server_context.extend_from_slice(y);
    server_context.extend_from_slice(b"ServerKC");
    let server_kc = Sha256::digest(&server_context);

    let k2c = hkdf_expand(&hs, &client_kc);
    let k2s = hkdf_expand(&hs, &server_kc);

    (k2c, k2s)
}

// KeySchedule3: Final key derivation stage
fn key_schedule3(
    nonce_c: &[u8],
    x: &[u8],
    nonce_s: &[u8],
    y: &[u8],
    gxy: &[u8],
    sigma: &[u8],
    cert_pks: &[u8],
    mac_s: &[u8]
) -> (Vec<u8>, Vec<u8>) {
    let hs = derive_hs(gxy);
    
    // Derive master secret
    let dhs = hkdf_expand(&hs, &Sha256::digest(b"DerivedHS"));
    let zeros = [0u8; 32];
    let ms = hkdf_extract(&dhs, &zeros);

    // Build ClientSKH context
    let mut client_skh_context = Vec::new();
    client_skh_context.extend_from_slice(nonce_c);
    client_skh_context.extend_from_slice(x);
    client_skh_context.extend_from_slice(nonce_s);
    client_skh_context.extend_from_slice(y);
    client_skh_context.extend_from_slice(sigma);
    client_skh_context.extend_from_slice(cert_pks);
    client_skh_context.extend_from_slice(mac_s);
    client_skh_context.extend_from_slice(b"ClientEncK");
    let client_skh = Sha256::digest(&client_skh_context);

    // Build ServerSKH context
    let mut server_skh_context = Vec::new();
    server_skh_context.extend_from_slice(nonce_c);
    server_skh_context.extend_from_slice(x);
    server_skh_context.extend_from_slice(nonce_s);
    server_skh_context.extend_from_slice(y);
    server_skh_context.extend_from_slice(sigma);
    server_skh_context.extend_from_slice(cert_pks);
    server_skh_context.extend_from_slice(mac_s);
    server_skh_context.extend_from_slice(b"ServerEncK");
    let server_skh = Sha256::digest(&server_skh_context);

    let k3c = hkdf_expand(&ms, &client_skh);
    let k3s = hkdf_expand(&ms, &server_skh);

    (k3c, k3s)
}

// Compute HMAC for message authentication
fn compute_hmac(key: &[u8], message: &[u8]) -> Vec<u8> {
    let mut mac = HmacSha256::new_from_slice(key).unwrap();
    mac.update(message);
    mac.finalize().into_bytes().to_vec()
}

// Verify HMAC
fn verify_hmac(key: &[u8], message: &[u8], expected: &[u8]) -> bool {
    let computed = compute_hmac(key, message);
    computed.as_slice() == expected
}

pub fn demo_tls() {
    println!("=== Tweaked TLS Handshake Protocol ===\n");

    // Step 1: Generate random nonces
    let mut nonce_c = [0u8; 32];
    let mut nonce_s = [0u8; 32];
    OsRng.fill_bytes(&mut nonce_c);
    OsRng.fill_bytes(&mut nonce_s);

    println!("Step 1: Client and Server generate nonces");
    println!("  nonce_C: {}", hex::encode(&nonce_c[..16]));
    println!("  nonce_S: {}", hex::encode(&nonce_s[..16]));

    // Step 2: Diffie-Hellman key exchange (using X25519)
    let client_secret = EphemeralSecret::random_from_rng(&mut OsRng);
    let server_secret = EphemeralSecret::random_from_rng(&mut OsRng);

    let client_public = PublicKey::from(&client_secret);
    let server_public = PublicKey::from(&server_secret);

    // Compute shared secret g^xy
    let shared_secret = client_secret.diffie_hellman(&server_public);
    let gxy = shared_secret.as_bytes();

    println!("\nStep 2: Diffie-Hellman key exchange");
    println!("  Client public key X: {}", hex::encode(&client_public.as_bytes()[..16]));
    println!("  Server public key Y: {}", hex::encode(&server_public.as_bytes()[..16]));
    println!("  Shared secret g^xy: {}", hex::encode(&gxy[..16]));

    // Step 3: Server generates signature using ECDSA (P-256 curve)
    let server_signing_key = SigningKey::random(&mut OsRng);
    let server_verifying_key = VerifyingKey::from(&server_signing_key);
    let cert_pks = server_verifying_key.to_encoded_point(false).as_bytes().to_vec();

    // Prepare signature data: nonce_C || X || nonce_S || Y || cert_pk_S
    let mut signature_data = Vec::new();
    signature_data.extend_from_slice(&nonce_c);
    signature_data.extend_from_slice(client_public.as_bytes());
    signature_data.extend_from_slice(&nonce_s);
    signature_data.extend_from_slice(server_public.as_bytes());
    signature_data.extend_from_slice(&cert_pks);
    
    let signature_hash = Sha256::digest(&signature_data);
    let sigma: Signature = server_signing_key.sign(&signature_hash);
    let sigma_bytes = sigma.to_vec();

    println!("\nStep 3: Server authentication");
    println!("  Server certificate: {}", hex::encode(&cert_pks[..16]));
    println!("  Server signature σ: {}", hex::encode(&sigma_bytes[..16]));

    // Step 4: KeySchedule1 - derive early traffic keys
    let (k1c, k1s) = key_schedule1(gxy);
    
    println!("\nStep 4: KeySchedule1");
    println!("  K1C: {}", hex::encode(&k1c[..16]));
    println!("  K1S: {}", hex::encode(&k1s[..16]));

    // Step 5: KeySchedule2 - derive handshake traffic keys
    let (k2c, k2s) = key_schedule2(
        &nonce_c,
        client_public.as_bytes(),
        &nonce_s,
        server_public.as_bytes(),
        gxy
    );
    
    println!("\nStep 5: KeySchedule2");
    println!("  K2C: {}", hex::encode(&k2c[..16]));
    println!("  K2S: {}", hex::encode(&k2s[..16]));

    // Step 6: Server computes MAC
    let mut server_mac_data = Vec::new();
    server_mac_data.extend_from_slice(&nonce_c);
    server_mac_data.extend_from_slice(client_public.as_bytes());
    server_mac_data.extend_from_slice(&nonce_s);
    server_mac_data.extend_from_slice(server_public.as_bytes());
    server_mac_data.extend_from_slice(&sigma_bytes);
    server_mac_data.extend_from_slice(&cert_pks);
    server_mac_data.extend_from_slice(b"ServerMAC");
    
    let server_mac_hash = Sha256::digest(&server_mac_data);
    let mac_s = compute_hmac(&k2s, &server_mac_hash);

    println!("\nStep 6: Server MAC");
    println!("  MAC_S: {}", hex::encode(&mac_s[..16]));

    // Step 7: Client computes MAC
    let mut client_mac_data = Vec::new();
    client_mac_data.extend_from_slice(&nonce_c);
    client_mac_data.extend_from_slice(client_public.as_bytes());
    client_mac_data.extend_from_slice(&nonce_s);
    client_mac_data.extend_from_slice(server_public.as_bytes());
    client_mac_data.extend_from_slice(&sigma_bytes);
    client_mac_data.extend_from_slice(&cert_pks);
    client_mac_data.extend_from_slice(b"ClientMAC");
    
    let client_mac_hash = Sha256::digest(&client_mac_data);
    let mac_c = compute_hmac(&k2c, &client_mac_hash);

    println!("\nStep 7: Client MAC");
    println!("  MAC_C: {}", hex::encode(&mac_c[..16]));

    // Step 8: KeySchedule3 - derive application traffic keys
    let (k3c, k3s) = key_schedule3(
        &nonce_c,
        client_public.as_bytes(),
        &nonce_s,
        server_public.as_bytes(),
        gxy,
        &sigma_bytes,
        &cert_pks,
        &mac_s
    );

    println!("\nStep 8: KeySchedule3");
    println!("  K3C (Client encryption key): {}", hex::encode(&k3c[..16]));
    println!("  K3S (Server encryption key): {}", hex::encode(&k3s[..16]));

    // Step 9: Verification
    println!("\nStep 9: Verification");
    
    let signature_valid = server_verifying_key.verify(&signature_hash, &sigma).is_ok();
    println!("  Server signature: {}", if signature_valid { "Valid" } else { "Invalid" });
    
    let server_mac_valid = verify_hmac(&k2s, &server_mac_hash, &mac_s);
    println!("  Server MAC: {}", if server_mac_valid { "Valid" } else { "Invalid" });
    
    let client_mac_valid = verify_hmac(&k2c, &client_mac_hash, &mac_c);
    println!("  Client MAC: {}", if client_mac_valid { "Valid" } else { "Invalid" });

    println!("\n=== Handshake Complete ===");
    println!("All keys derived and authenticated successfully");
}