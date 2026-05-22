# Cryptography Module Overview

This module provides secure cryptographic functionalities, primarily focusing on symmetric encryption and decryption using AES-256-GCM. It is designed to handle sensitive data by ensuring strong key derivation and robust error handling.

## Key Features

- **AES-256-GCM Encryption/Decryption:** Utilizes the industry-standard AES-256 Galois/Counter Mode (GCM) for authenticated encryption.
- **Key Derivation:** Employs SHA-256 hashing on a master key to derive the necessary cryptographic key, ensuring that the key material is securely derived from the service's internal key.
- **Nonce Handling:** Requires a 12-byte Nonce, which must be provided in a specific hex-encoded format within the `salt` argument.
- **Password-Based Security:** Supports password-based encryption, where the password is used in conjunction with the key derivation process.

## Core Functionality: `decrypt`

The `decrypt` method is responsible for reversing the encryption process, recovering the original plaintext from ciphertext.

## Example

```rust
let client = CredentialCrypto::new("1000000002".to_string());

let salt = "b3d6f762773d4ef7d1cbdfda";
let password = "21c95597d3829efd728eb1084e2e22b2350a199b8c14";
let p = client.decrypt(salt, password).unwrap();

let w = client.encrypt(salt, "888888").unwrap();

println!("{}, {}, {}", p, w, password == w);
```
