# Encryption Algorithms - Step by Step Explanations

This document provides detailed step-by-step explanations of how each encryption algorithm works.

---

## Table of Contents

- [Classic Ciphers](#classic-ciphers)
  - [Caesar Cipher](#caesar-cipher)
  - [ROT-X (ROT13)](#rot-x-rot13)
  - [Vigenère Cipher](#vigenère-cipher)
  - [XOR Cipher](#xor-cipher)
- [Block Ciphers](#block-ciphers)
  - [DES (Data Encryption Standard)](#des-data-encryption-standard)
  - [Triple DES (3DES)](#triple-des-3des)
  - [AES (Advanced Encryption Standard)](#aes-advanced-encryption-standard)
  - [Blowfish](#blowfish)
  - [Block Cipher Modes](#block-cipher-modes)
- [Stream Ciphers](#stream-ciphers)
  - [RC4](#rc4)
  - [ChaCha20](#chacha20)
  - [Salsa20](#salsa20)
- [Asymmetric Cryptography](#asymmetric-cryptography)
  - [RSA](#rsa-rivest-shamir-adleman)
  - [Diffie-Hellman (DH)](#diffie-hellman-dh)
  - [ECDHE](#ecdhe-elliptic-curve-diffie-hellman-ephemeral)

---

## Classic Ciphers

### Caesar Cipher

**Type**: Substitution cipher  
**Key**: Integer shift value (typically 1-25)

#### How It Works:

1. **Choose a shift value** (e.g., shift = 3)
2. **For each letter in plaintext:**
   - Determine if it's uppercase or lowercase
   - Convert letter to number (A=0, B=1, ..., Z=25)
   - Add the shift value: `new_position = (old_position + shift) mod 26`
   - Convert back to letter
3. **Non-alphabetic characters** remain unchanged

#### Example (shift = 3):

```
Plaintext:  HELLO
Positions:  7 4 11 11 14
+ Shift:    3 3  3  3  3
= New Pos:  10 7 14 14 17
Ciphertext: KHOOR
```

#### Decryption:

- Use negative shift: `shift = -3`
- Or equivalently: `shift = 26 - 3 = 23`

---

### ROT-X (ROT13)

**Type**: Special case of Caesar cipher  
**Key**: Fixed shift value (13 for ROT13)

#### How It Works:

1. **ROT13 is Caesar cipher with shift = 13**
2. Because 13 is half of 26, **encryption = decryption**
3. **For each letter:**
   - `new_position = (old_position + 13) mod 26`

#### Why ROT13 is symmetric:

```
Encrypt: A (0) + 13 = N (13)
Decrypt: N (13) + 13 = A (26 mod 26 = 0)
```

#### Example:

```
Plaintext:  HELLO
ROT13:      URYYB
ROT13 again: HELLO (back to original)
```

---

### Vigenère Cipher

**Type**: Polyalphabetic substitution cipher  
**Key**: Alphabetic string (e.g., "SECRET")

#### How It Works:

1. **Prepare the key:**
   - Convert key to uppercase: "SECRET"
   - Repeat key to match plaintext length
2. **For each letter in plaintext:**

   - Get corresponding key letter
   - Convert both to numbers (A=0, B=1, ...)
   - Add them: `cipher_pos = (plaintext_pos + key_pos) mod 26`
   - Convert back to letter

3. **Key repeats cyclically** if plaintext is longer

#### Example:

```
Plaintext:  H E L L O W O R L D
Key:        S E C R E T S E C R

H (7)  + S (18) = Z (25)
E (4)  + E (4)  = I (8)
L (11) + C (2)  = N (13)
L (11) + R (17) = C (28 mod 26 = 2)
O (14) + E (4)  = S (18)
...
Ciphertext: ZINCS...
```

#### Decryption:

- Subtract key values instead of adding:
- `plaintext_pos = (cipher_pos - key_pos) mod 26`

---

### XOR Cipher

**Type**: Stream cipher  
**Key**: Any byte sequence

#### How It Works:

1. **Convert plaintext to bytes**
2. **For each byte in plaintext:**
   - Get corresponding key byte (cycle if key is shorter)
   - XOR operation: `ciphertext_byte = plaintext_byte ⊕ key_byte`
3. **Concatenate all ciphertext bytes**

#### XOR Truth Table:

```
0 ⊕ 0 = 0
0 ⊕ 1 = 1
1 ⊕ 0 = 1
1 ⊕ 1 = 0
```

#### Example:

```
Plaintext: "AB"
Key:       "K"

A = 01000001 (65)
K = 01001011 (75)
XOR:--------
    00001010 (10)

B = 01000010 (66)
K = 01001011 (75)
XOR:--------
    00001001 (9)

Ciphertext: bytes[10, 9]
```

#### Decryption:

- **XOR is symmetric**: applying XOR twice returns original
- `plaintext = ciphertext ⊕ key`

---

## Block Ciphers

Block ciphers encrypt fixed-size blocks of data (e.g., 64 or 128 bits).

### DES (Data Encryption Standard)

**Block Size**: 64 bits (8 bytes)  
**Key Size**: 56 bits (stored in 64 bits with parity)  
**Rounds**: 16

#### How It Works:

1. **Initial Permutation (IP):**

   - Rearrange the 64 bits of input according to a fixed table

2. **Generate 16 Round Keys:**

   - From the 56-bit key, create 16 different 48-bit subkeys
   - Each round uses a different subkey

3. **16 Feistel Rounds:**

   - Split 64-bit block into Left (32 bits) and Right (32 bits)
   - For each round i:
     ```
     L[i] = R[i-1]
     R[i] = L[i-1] ⊕ f(R[i-1], K[i])
     ```
   - The function `f` involves:
     - **Expansion**: Expand 32 bits to 48 bits
     - **Key mixing**: XOR with round key
     - **S-boxes**: Substitute using 8 S-box tables (6 bits → 4 bits)
     - **Permutation**: Rearrange the 32 bits

4. **Swap Left and Right:** After 16 rounds

5. **Final Permutation (FP):**
   - Inverse of initial permutation

#### Decryption:

- Use the same algorithm but with round keys in **reverse order**

#### Visual Flow:

```
Plaintext (64 bits)
    ↓
Initial Permutation
    ↓
┌─────────────────┐
│  16 Rounds      │
│  (Feistel)      │
└─────────────────┘
    ↓
Final Permutation
    ↓
Ciphertext (64 bits)
```

---

### Triple DES (3DES)

**Block Size**: 64 bits  
**Key Size**: 168 bits (three 56-bit keys) or 112 bits (K1=K3)  
**Method**: DES applied three times

#### How It Works:

1. **Three DES operations in sequence:**

   ```
   Ciphertext = DES_encrypt(K3, DES_decrypt(K2, DES_encrypt(K1, Plaintext)))
   ```

2. **This is called EDE (Encrypt-Decrypt-Encrypt)**

3. **Why Encrypt-Decrypt-Encrypt?**
   - When K1 = K2 = K3, 3DES becomes regular DES (backward compatible)
   - Middle "decrypt" step doesn't weaken security

#### Key Options:

- **Keying Option 1**: K1 ≠ K2 ≠ K3 (168-bit security)
- **Keying Option 2**: K1 = K3 ≠ K2 (112-bit security)
- **Keying Option 3**: K1 = K2 = K3 (56-bit, same as DES)

#### Visual Flow:

```
Plaintext
    ↓
DES Encrypt (K1)
    ↓
DES Decrypt (K2)
    ↓
DES Encrypt (K3)
    ↓
Ciphertext
```

---

### AES (Advanced Encryption Standard)

**Block Size**: 128 bits (16 bytes)  
**Key Sizes**: 128, 192, or 256 bits  
**Rounds**: 10 (AES-128), 12 (AES-192), 14 (AES-256)

#### How It Works:

1. **Arrange data in 4×4 matrix of bytes** (called the State)

2. **Key Expansion:**

   - Expand key into multiple round keys
   - AES-128: 11 round keys (1 initial + 10 rounds)
   - AES-256: 15 round keys (1 initial + 14 rounds)

3. **Initial Round:**

   - **AddRoundKey**: XOR state with first round key

4. **Main Rounds** (repeat 9/11/13 times):

   - **SubBytes**: Substitute each byte using S-box (non-linear substitution)
   - **ShiftRows**: Shift rows of state array cyclically
   - **MixColumns**: Mix data within each column
   - **AddRoundKey**: XOR state with round key

5. **Final Round** (no MixColumns):
   - **SubBytes**
   - **ShiftRows**
   - **AddRoundKey**

#### AES Operations Explained:

**SubBytes:**

```
Each byte → Look up in S-box → Replace
Example: 0x53 → S-box[0x53] → 0xED
```

**ShiftRows:**

```
Row 0: No shift
Row 1: Shift left by 1
Row 2: Shift left by 2
Row 3: Shift left by 3
```

**MixColumns:**

```
Each column multiplied by fixed matrix in GF(2^8)
Provides diffusion across the state
```

**AddRoundKey:**

```
state[i][j] = state[i][j] ⊕ roundKey[i][j]
```

#### Decryption:

- Use inverse operations in reverse order:
  - InvSubBytes, InvShiftRows, InvMixColumns, AddRoundKey

---

### Blowfish

**Block Size**: 64 bits  
**Key Size**: 32-448 bits (variable)  
**Rounds**: 16

#### How It Works:

1. **Key Expansion:**

   - Initialize P-array (18 32-bit subkeys)
   - Initialize four S-boxes (256 entries each)
   - Mix key into P-array and S-boxes using Blowfish itself

2. **Feistel Network (16 rounds):**

   ```
   For i = 1 to 16:
       L = L ⊕ P[i]
       R = R ⊕ F(L)
       Swap L and R

   After round 16:
       L = L ⊕ P[17]
       R = R ⊕ P[18]
   ```

3. **F Function:**
   - Split 32-bit input into four 8-bit quarters
   - Look up each in corresponding S-box
   - Combine: `((S1[a] + S2[b]) ⊕ S3[c]) + S4[d]`

#### Visual Flow:

```
Plaintext (64 bits)
    ↓
┌──────────────────┐
│  16 Feistel      │
│  Rounds with     │
│  F function      │
└──────────────────┘
    ↓
Final XOR with P[17], P[18]
    ↓
Ciphertext (64 bits)
```

---

### Block Cipher Modes

Block ciphers need modes to encrypt data larger than one block.

#### ECB (Electronic Codebook) Mode

**⚠️ INSECURE - Educational Only**

**How It Works:**

1. **Divide plaintext into blocks**
2. **Encrypt each block independently:**
   ```
   C[i] = Encrypt(K, P[i])
   ```

**Problem:**

- Identical plaintext blocks → identical ciphertext blocks
- Patterns in plaintext visible in ciphertext

```
Block 1 → [Encrypt] → Cipher Block 1
Block 2 → [Encrypt] → Cipher Block 2
Block 3 → [Encrypt] → Cipher Block 3
```

---

#### CBC (Cipher Block Chaining) Mode

**Secure - Most Common**

**How It Works:**

1. **Generate random IV (Initialization Vector)**
2. **For first block:**
   ```
   C[1] = Encrypt(K, P[1] ⊕ IV)
   ```
3. **For subsequent blocks:**
   ```
   C[i] = Encrypt(K, P[i] ⊕ C[i-1])
   ```

**Decryption:**

```
P[i] = Decrypt(K, C[i]) ⊕ C[i-1]
P[1] = Decrypt(K, C[1]) ⊕ IV
```

**Visual:**

```
IV ⊕ Block 1 → [Encrypt] → Cipher 1
               ⊕ Block 2 → [Encrypt] → Cipher 2
                          ⊕ Block 3 → [Encrypt] → Cipher 3
```

---

#### CTR (Counter) Mode

**Turns block cipher into stream cipher**

**How It Works:**

1. **Start with nonce/counter**
2. **For each block:**
   ```
   Keystream[i] = Encrypt(K, Nonce || Counter[i])
   C[i] = P[i] ⊕ Keystream[i]
   ```
3. **Increment counter for each block**

**Advantages:**

- Parallelizable (all blocks can be encrypted simultaneously)
- No padding needed
- Random access to encrypted data

**Visual:**

```
Nonce||0 → [Encrypt] ⊕ Block 1 → Cipher 1
Nonce||1 → [Encrypt] ⊕ Block 2 → Cipher 2
Nonce||2 → [Encrypt] ⊕ Block 3 → Cipher 3
```

---

#### GCM (Galois/Counter Mode)

**Authenticated Encryption - Provides confidentiality AND authenticity**

**How It Works:**

1. **CTR mode for encryption:**

   ```
   C[i] = P[i] ⊕ Encrypt(K, Counter[i])
   ```

2. **GMAC for authentication:**

   - Compute authentication tag over:
     - Ciphertext
     - Additional authenticated data (AAD)
     - Lengths
   - Uses GHASH function (Galois field multiplication)

3. **Output:**
   - Ciphertext
   - Authentication tag (128 bits)

**Decryption:**

1. **Verify authentication tag FIRST**
2. **If valid, decrypt**
3. **If invalid, reject (prevents tampering)**

**Visual:**

```
Plaintext → [CTR Encrypt] → Ciphertext
                ↓
Ciphertext + AAD → [GHASH] → Auth Tag
```

---

## Stream Ciphers

Stream ciphers encrypt data one byte (or bit) at a time using a keystream.

### RC4

**⚠️ BROKEN - Educational Only**  
**Key Size**: 40-2048 bits (typically 128 bits)

#### How It Works:

1. **KSA (Key-Scheduling Algorithm):**

   ```
   Initialize S[0..255] = [0, 1, 2, ..., 255]

   j = 0
   For i = 0 to 255:
       j = (j + S[i] + Key[i mod keylen]) mod 256
       Swap S[i] and S[j]
   ```

2. **PRGA (Pseudo-Random Generation Algorithm):**

   ```
   i = 0, j = 0
   For each byte of plaintext:
       i = (i + 1) mod 256
       j = (j + S[i]) mod 256
       Swap S[i] and S[j]
       K = S[(S[i] + S[j]) mod 256]
       Output K
   ```

3. **Encryption:**
   ```
   Ciphertext[n] = Plaintext[n] ⊕ Keystream[n]
   ```

#### Why RC4 is Broken:

- Biased keystream (some bytes more likely than others)
- Related-key attacks
- Weak key scheduling

**Visual:**

```
Key → [KSA] → Initial State S[0..255]
               ↓
      [PRGA] → Keystream byte
               ↓
Plaintext ⊕ Keystream → Ciphertext
```

---

### ChaCha20

**Modern, Secure Stream Cipher**  
**Key Size**: 256 bits (32 bytes)  
**Nonce**: 96 bits (12 bytes)  
**Block**: 512 bits (64 bytes)

#### How It Works:

1. **Build Initial State (16 words of 32 bits):**

   ```
   State[0..3]   = Constants ("expand 32-byte k")
   State[4..11]  = Key (256 bits)
   State[12]     = Block counter
   State[13..15] = Nonce (96 bits)
   ```

2. **ChaCha20 Block Function (20 rounds):**

   - 10 double rounds, each double round has:
     - 4 column rounds
     - 4 diagonal rounds

3. **Quarter Round Function:**

   ```
   a += b; d ^= a; d <<<= 16;
   c += d; b ^= c; b <<<= 12;
   a += b; d ^= a; d <<<= 8;
   c += d; b ^= c; b <<<= 7;
   ```

   (+ is addition mod 2^32, ⊕ is XOR, <<<= is left rotate)

4. **Add Initial State:**

   ```
   Working_State = Initial_State + Final_State
   ```

5. **Generate Keystream Block (64 bytes)**

6. **XOR with plaintext:**
   ```
   Ciphertext = Plaintext ⊕ Keystream
   ```

**Visual:**

```
Key + Nonce + Counter → [ChaCha20 Block] → 64 bytes keystream
                                            ⊕
                        Plaintext → Ciphertext
```

#### Why ChaCha20 is Secure:

- No known attacks
- Fast in software
- Constant-time (resistant to timing attacks)
- Good diffusion after 20 rounds

---

### Salsa20

**Predecessor to ChaCha20**  
**Key Size**: 256 bits  
**Nonce**: 64 bits

#### How It Works:

1. **Build Initial State:**

   ```
   State[0..3]   = Constants
   State[4..7]   = Key[0..15]
   State[8..9]   = Nonce
   State[10..11] = Counter
   State[12..15] = Key[16..31]
   ```

2. **Salsa20 Block Function:**

   - 10 double rounds (20 rounds total)
   - Each double round applies quarter round to:
     - 4 columns
     - 4 rows

3. **Quarter Round (different from ChaCha20):**

   ```
   b ^= (a + d) <<< 7;
   c ^= (b + a) <<< 9;
   d ^= (c + b) <<< 13;
   a ^= (d + c) <<< 18;
   ```

4. **Add to initial state and serialize**

5. **XOR with plaintext**

#### Salsa20 vs ChaCha20:

- ChaCha20 has better diffusion
- ChaCha20 quarter round is simpler
- Both equally secure in practice

---

## Asymmetric Cryptography

Asymmetric algorithms use two keys: public and private.

### RSA (Rivest-Shamir-Adleman)

**Key Size**: Typically 2048 or 4096 bits  
**Based on**: Factorization problem

#### How It Works:

**Key Generation:**

1. **Choose two large prime numbers** p and q

   ```
   Example: p = 61, q = 53
   ```

2. **Compute n = p × q**

   ```
   n = 61 × 53 = 3233
   ```

3. **Compute φ(n) = (p-1)(q-1)**

   ```
   φ(n) = 60 × 52 = 3120
   ```

4. **Choose e** (public exponent, typically 65537)

   ```
   e must be coprime with φ(n)
   Common: e = 65537 = 2^16 + 1
   ```

5. **Compute d** (private exponent)

   ```
   d = e^(-1) mod φ(n)
   d × e ≡ 1 (mod φ(n))
   ```

6. **Keys:**
   ```
   Public Key: (n, e)
   Private Key: (n, d)
   ```

**Encryption:**

```
Ciphertext = Plaintext^e mod n
```

**Decryption:**

```
Plaintext = Ciphertext^d mod n
```

**Example (small numbers):**

```
p = 61, q = 53
n = 3233
φ(n) = 3120
e = 17
d = 2753

Encrypt M = 123:
C = 123^17 mod 3233 = 855

Decrypt C = 855:
M = 855^2753 mod 3233 = 123
```

**Why It Works:**

```
(M^e)^d ≡ M^(ed) ≡ M (mod n)
Because: ed ≡ 1 (mod φ(n))
```

**Digital Signatures:**

1. **Sign:** `Signature = Hash(Message)^d mod n`
2. **Verify:** `Hash(Message) = Signature^e mod n`

**Security:**

- Hard to factor n into p and q
- Without p and q, can't compute d from e

---

### Diffie-Hellman (DH)

**Purpose**: Key exchange (not encryption)  
**Based on**: Discrete logarithm problem

#### How It Works:

1. **Public Parameters (shared by everyone):**

   ```
   p = large prime number
   g = generator (primitive root mod p)
   ```

2. **Alice's Steps:**

   ```
   1. Choose secret: a (random number)
   2. Compute public: A = g^a mod p
   3. Send A to Bob
   4. Receive B from Bob
   5. Compute shared: K = B^a mod p
   ```

3. **Bob's Steps:**

   ```
   1. Choose secret: b (random number)
   2. Compute public: B = g^b mod p
   3. Send B to Alice
   4. Receive A from Alice
   5. Compute shared: K = A^b mod p
   ```

4. **Both compute same key:**
   ```
   Alice: K = B^a = (g^b)^a = g^(ab) mod p
   Bob:   K = A^b = (g^a)^b = g^(ab) mod p
   ```

**Example:**

```
p = 23, g = 5

Alice:
a = 6 (secret)
A = 5^6 mod 23 = 8 (public)

Bob:
b = 15 (secret)
B = 5^15 mod 23 = 19 (public)

Shared Key:
Alice: K = 19^6 mod 23 = 2
Bob:   K = 8^15 mod 23 = 2
```

**Visual:**

```
Alice                           Bob
  a (secret)                      b (secret)
  ↓                               ↓
  A = g^a mod p  --------→      B = g^b mod p
               ←--------
  K = B^a mod p                   K = A^b mod p

  Both K = g^(ab) mod p
```

**Security:**

- Attacker knows: p, g, A, B
- Cannot easily compute: g^(ab) mod p
- Discrete log problem: given g^a, find a

**Man-in-the-Middle Attack:**

- DH alone doesn't authenticate parties
- Need to sign/authenticate A and B

---

### ECDHE (Elliptic Curve Diffie-Hellman Ephemeral)

**Purpose**: Key exchange with smaller keys  
**Based on**: Elliptic curve discrete logarithm

#### How Elliptic Curves Work:

1. **Define elliptic curve:**

   ```
   y² = x³ + ax + b (mod p)

   Common curve P-256:
   y² = x³ - 3x + b (mod p)
   where p = 2^256 - 2^224 + 2^192 + 2^96 - 1
   ```

2. **Point Addition:**

   - Add two points on the curve
   - Result is another point on the curve
   - Geometric interpretation: line through P and Q

3. **Scalar Multiplication:**
   ```
   nP = P + P + ... + P (n times)
   ```

#### How ECDHE Works:

1. **Choose elliptic curve** (e.g., P-256, secp256k1)

2. **Public Parameters:**

   ```
   E = elliptic curve equation
   G = generator point (base point on curve)
   n = order of G
   ```

3. **Alice's Steps:**

   ```
   1. Choose secret scalar: a (random)
   2. Compute public point: A = a × G
   3. Send A to Bob
   4. Receive B from Bob
   5. Compute shared: K = a × B
   ```

4. **Bob's Steps:**

   ```
   1. Choose secret scalar: b (random)
   2. Compute public point: B = b × G
   3. Send B to Alice
   4. Receive A from Alice
   5. Compute shared: K = b × A
   ```

5. **Both compute same point:**

   ```
   Alice: K = a × B = a × (b × G) = (ab) × G
   Bob:   K = b × A = b × (a × G) = (ab) × G
   ```

6. **Derive key from K's x-coordinate using KDF (e.g., HKDF)**

**Example (conceptual):**

```
Curve: P-256
G = (x, y) base point

Alice:
a = random scalar
A = a × G = (x₁, y₁)

Bob:
b = random scalar
B = b × G = (x₂, y₂)

Shared:
K = a × B = b × A = (ab) × G = (x₃, y₃)
Shared key = KDF(x₃)
```

**Advantages over DH:**

- **Smaller keys:** 256-bit ECC ≈ 3072-bit RSA
- **Faster computation**
- **Less bandwidth**

**Security:**

- Hard to find scalar a given A = a × G
- Elliptic curve discrete log problem
- Even harder than regular discrete log

**Ephemeral:**

- "Ephemeral" means temporary keys
- New keys for each session
- Provides forward secrecy

---

## Comparison Summary

### Symmetric vs Asymmetric

| Feature              | Symmetric                    | Asymmetric               |
| -------------------- | ---------------------------- | ------------------------ |
| **Keys**             | Same key for encrypt/decrypt | Public/private key pair  |
| **Speed**            | Fast                         | Slow (100-1000x slower)  |
| **Key Size**         | 128-256 bits                 | 2048-4096 bits (RSA)     |
| **Use Case**         | Bulk encryption              | Key exchange, signatures |
| **Key Distribution** | Difficult                    | Easy (public key)        |

### Block vs Stream Ciphers

| Feature               | Block Cipher               | Stream Cipher          |
| --------------------- | -------------------------- | ---------------------- |
| **Processing**        | Fixed blocks (64/128 bits) | One byte at a time     |
| **Padding**           | Required (except CTR mode) | Not required           |
| **Error Propagation** | Depends on mode            | Minimal                |
| **Random Access**     | Easy (CTR, ECB)            | Difficult              |
| **Examples**          | AES, DES, Blowfish         | ChaCha20, RC4, Salsa20 |

### Security Levels (Symmetric)

| Key Size          | Security Level | Status           |
| ----------------- | -------------- | ---------------- |
| 56-bit (DES)      | Weak           | Broken           |
| 80-bit            | Weak           | Deprecated       |
| 112-bit (3DES)    | Acceptable     | Being phased out |
| 128-bit (AES-128) | Strong         | Good until ~2030 |
| 256-bit (AES-256) | Very Strong    | Long-term secure |

---

## Practical Tips

### When to Use What:

**Classical Ciphers (Caesar, Vigenère):**

- Educational purposes only
- Not secure for real data

**XOR:**

- Building block for other ciphers
- Never use alone (one-time pad only if truly random)

**AES:**

- Default choice for symmetric encryption
- Use AES-GCM for authenticated encryption
- Use AES-256 for long-term security

**ChaCha20:**

- Software-only environments
- Mobile devices
- When constant-time execution matters

**RSA:**

- Digital signatures
- Key exchange (though ECDHE preferred now)
- Use 2048-bit minimum, 4096-bit for long-term

**ECDHE:**

- Modern key exchange
- TLS 1.3 default
- Smaller keys, better performance

---

## References

- NIST Special Publications (FIPS)
- RFC specifications (ChaCha20: RFC 7539)
- ECDHE: RFC 8422
- Applied Cryptography (Bruce Schneier)

---

_Generated for IT Security Exam preparation_
