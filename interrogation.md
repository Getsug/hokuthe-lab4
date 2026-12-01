# Interrogation

## Q1. How does the client mathematically verify that a certificate was signed by the trusted CA using RSA-PSS?

### The setting

The CA holds an RSA key pair with modulus `n` (2048 bits) and exponents `e` (public) and `d` (private). The client has only `(n, e)`, the CA public key from `Pre_installed_CA_information.txt`. The signed message `M` is the first five lines of the certificate, each followed by CRLF, including the 40-hyphen divider line. The signature line is not part of `M`.

Verification follows RSASSA-PSS-VERIFY from RFC 8017 §8.1.2 and §9.1.2, with SHA-256, MGF1-SHA-256 and a 32-byte salt. The 2048-bit modulus means `emLen = ⌈(2048 − 1) / 8⌉ = 256` bytes.

### What the CA did when signing

1. Compute `mHash = SHA-256(M)`.
2. Draw a random 32-byte `salt`.
3. Compute `M' = 0x00×8 ‖ mHash ‖ salt` and `H = SHA-256(M')`.
4. Build `DB = 0x00×190 ‖ 0x01 ‖ salt`, which is 223 bytes.
5. Compute `maskedDB = DB ⊕ MGF1-SHA256(H, 223)`, then clear the top bit.
6. Form `EM = maskedDB ‖ H ‖ 0xBC`, which is 256 bytes.
7. Compute the signature `s = EM^d mod n`. Only the holder of `d` can do this.

### What the client does when verifying

1. **Base64-decode line 6** to 256 bytes and read them as the integer `s`. Require `0 ≤ s < n`.
2. **Apply the public key:** `m = s^e mod n`. Convert `m` to a 256-byte string `EM'`. Because `s^e = EM^(d·e) ≡ EM (mod n)`, an honest signature gives back exactly `EM`.
3. **Check the structure of `EM'`:**
   - the final byte is `0xBC`;
   - the top bit of the first byte is 0;
   - split into `maskedDB` (223 bytes) and `H` (32 bytes).
4. **Unmask:** `DB = maskedDB ⊕ MGF1(H, 223)`, then clear the top bit. Require that `DB` is 190 zero bytes, then `0x01`, then 32 bytes of `salt`.
5. **Recompute the hash from the client's own copy of the data:** `mHash = SHA-256(M)`, `M' = 0x00×8 ‖ mHash ‖ salt`, `H' = SHA-256(M')`.
6. **Accept only if `H' == H`.** Any other outcome is a rejection.

With the `cryptography` library this is `public_key.verify(signature, M, padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=32), hashes.SHA256())`. It raises `InvalidSignature` on any failure, and the client treats that as "certificate rejected".

### Why this proves the CA signed it

Step 2 only produces a well-formed `EM'` ending in `0xBC` with consistent structure if `s` was computed with `d`. Producing such an `s` without `d` means inverting RSA, which is believed to be infeasible for a 2048-bit modulus. Step 6 ties `EM'` to this exact `M`. If one bit of `M` changes, `mHash` changes, `H'` changes, and the check fails with overwhelming probability.

## Q2. What is the role of each component?

- **CA public key `(n, e)`:** it is the trust anchor, and it is the only thing the client trusts beforehand. It is never taken from the certificate or the server. If the client accepted a key delivered over the network, an attacker could substitute their own key and forge any certificate. That is why it is pre-installed.
- **SHA-256:** it compresses the arbitrary-length certificate text into a 32-byte digest, so the RSA operation covers the whole text. It is collision-resistant, so an attacker cannot find a different certificate with the same digest. It is used twice: once on `M` to get `mHash`, and once on `M'` to get `H`.
- **MGF1 (mask generation function):** it stretches the 32-byte seed `H` into a 223-byte mask by concatenating `SHA-256(H ‖ C)` for the 4-byte counters `C = 0, 1, …, 6` and truncating. XORing the mask with `DB` spreads the hash across the whole 256-byte block so the encoded message looks random and has no exploitable algebraic structure. The mask is deterministic given `H`, so the verifier can remove it. MGF1 is not secret and gives no confidentiality.
- **32-byte salt:** it is fresh randomness chosen by the signer, so signing the same certificate twice gives different signatures (PSS is probabilistic). This is what gives PSS its security proof, and it removes the deterministic structure that PKCS#1 v1.5 has. The salt is not secret. The verifier recovers it from `DB` in step 4, so it need not be transmitted separately. The verifier does need to know the salt **length**. The `cryptography` library, given `salt_length=32`, requires the recovered salt to be exactly 32 bytes, and a signature made with another salt length fails.

## Q3. Why preserve the exact CRLF bytes?

A signature covers **bytes**, not "text". `SHA-256(M)` changes completely if any byte changes. Two variants of the same visible text are different messages:

- CA signed `line1\r\nline2\r\n…line5\r\n`.
- If the client reads in text mode, or the file passes through something that turns CRLF into LF, it hashes `line1\nline2\n…`. This gives a different `mHash`, and a genuine certificate fails verification.

Two consequences:

1. **Correctness.** Text mode, editors that normalize line endings, `.strip()`, and LF-only parsing all produce false rejections. The client therefore reads and writes in binary mode, saves the certificate exactly as received (`Results/received/cert_<id>.txt`), and rebuilds the signed data as lines 1–5 each followed by `\r\n`.
2. **Security.** Strict byte handling also removes ambiguity. If the parser accepted several equivalent encodings (LF vs CRLF, extra blank lines, trailing bytes, leading zeros in numbers), the bytes that were signed and the bytes that were interpreted could differ. Requiring exactly the canonical six-line CRLF format means "the text I parsed" and "the bytes the CA signed" are the same thing.

## Q4. Why check the username, `p` and `α` after the signature is valid?

A valid signature proves only one thing: *the CA once signed exactly these bytes.* It does not prove that these bytes are the ones **you asked for**, or that they are **suitable for this system**. The certificate server is untrusted, and the network is not protected, so the signature check alone leaves gaps.

- **Username check (step 3).** Every genuine certificate has a valid CA signature, including Alice's, Bob's, and the instructor's. A malicious or buggy server, or a man-in-the-middle, could answer a request for Alice's certificate with Bob's real certificate. It verifies perfectly, but it carries Bob's public key. Encrypting to it would give Bob, not Alice, the ability to read the AES key. The signature covers the `username = …` line, so it binds a key to a name. The client still must compare that name with the one it requested. That comparison is what turns "signed by the CA" into "this is the certificate for the person I meant".
- **`p` and `α` check (step 4).** The El Gamal computation uses the client's own trusted `p` and `α` (from the CA file). A certificate signed by the CA under a different prime or generator, for example a past term, another course, or a deliberately weak group, would carry a public key `β = α'^a mod p'` that means nothing in the client's group. Using it would give unreadable ciphertext, or a group an attacker can exploit, such as a small subgroup. Requiring `p = 4294967291` and `α = 1000005` to equal the pre-installed values ensures encryption happens in exactly the group the system intends. The client must also never take parameters from the certificate on trust.
- **Range check (step 5).** A well-signed certificate could still contain a public key outside `1 ≤ β ≤ p−1`, such as `0` or a value ≥ `p`. `β = 0` makes `δ = 0` and the ciphertext useless, and out-of-range values are not valid group elements. The signature does not guarantee the value makes sense, so the client checks it. A value of `β = 1` is in range, so the spec allows it, but the client warns, because then `δ = 1` and `y₂ = x` leaks the plaintext.

### Summary

The signature check answers "did the CA sign these bytes?". The remaining checks answer "are these the bytes I asked for, in the cryptographic group I expect, with a usable key?". All five checks must pass, in order, before the public key is used. This is defence in depth. Authenticity of the signer alone isn't enough to trust the content of a message the attacker may have chosen.

---

## Q5. What are the security risks if the same exponent `b` is reused across groups? Show how plaintext relationships leak without the private key.

### Setup

Per group, the client computes `σ = α^b mod p`, `δ = β^b mod p`, `y₂ = δ·x mod p`. Our implementation draws a fresh `b ∈ {1,…,p−1}` for each of the 11 groups with `secrets.randbelow(p−1) + 1`. Suppose instead one `b` were used for all groups. Then `σ` and `δ` are the same for every group, and the 11 ciphertext pairs are

```
(σ, y₂,i)   with   y₂,i = δ·xᵢ mod p,   i = 1..11
```

Here `p` is prime and `δ ≠ 0`, because `δ = β^b` and `β ∈ [1, p−1]`. So `δ` is invertible mod `p`. The attacker never needs `a`, `b` or `δ`, because everything below uses only the public ciphertext.

### Risk 1: reuse is visible

Every line has the same first 4 bytes, `σ`. Anyone looking at the file sees it at once. With fresh `b`, `σ` values are distinct except with probability about `C(11,2)/p ≈ 55 / 4.29·10⁹ ≈ 1.3·10⁻⁸`.

### Risk 2: ratios of plaintexts are exposed

Divide two ciphertext components:

```
y₂,i · (y₂,j)⁻¹  ≡  (δ·xᵢ)(δ·xⱼ)⁻¹  ≡  xᵢ · xⱼ⁻¹   (mod p)
```

`δ` cancels. Equivalently:

```
y₂,i · xⱼ  ≡  y₂,j · xᵢ   (mod p)
```

So the attacker learns `xᵢ/xⱼ mod p` for every pair, without the private key. Likewise, `y₂,i − y₂,j ≡ δ(xᵢ − xⱼ)` and `y₂,i·y₂,j⁻¹` leak structure. The ciphertext is no longer a one-time pad on each group. All groups are encrypted under one multiplicative mask `δ`, so its effect can be divided out.

### Risk 3: one known group reveals all of them

If the attacker knows or guesses any single group `xⱼ`, then:

```
δ  ≡  y₂,j · xⱼ⁻¹  (mod p)
xᵢ ≡  y₂,i · δ⁻¹   (mod p)   for every i
```

The whole 44-character Base64 AES key follows. No discrete logarithm and no private key are needed.

**Worked toy example** (`p = 23`, so arithmetic can be checked by hand; the real `p` is 4294967291). Let the shared mask be `δ = 7`, with `x₁ = 3` and `x₂ = 10`:

```
y₂,1 = 7·3  = 21
y₂,2 = 7·10 = 70 ≡ 1 (mod 23)
```

Without `δ`, the attacker checks the relation: `y₂,1·x₂ = 210 ≡ 3` and `y₂,2·x₁ = 3`. They match, so the pair `(x₁, x₂) = (3, 10)` is consistent. If `x₂ = 10` is known, then `δ = 1·10⁻¹ = 1·7 = 7` because `10·7 = 70 ≡ 1`. Then `x₁ = 21·7⁻¹ = 21·10 = 210 ≡ 3`, which recovers `x₁`.

### Risk 4: no plaintext needs to be known, because Base64 gives the attacker a filter

The plaintext groups are 4 ASCII characters from the 64-character Base64 alphabet, and the whole string is 44 characters ending in `=`. This structure is public. The attacker can:

1. Enumerate candidates for `x₁`. There are `64⁴ = 2²⁴ ≈ 16.7 million` valid groups.
2. For each candidate, compute `δ = y₂,1 · x₁⁻¹` and then `xᵢ = y₂,i · δ⁻¹` for `i = 2..11`.
3. Keep the candidate only if all ten recovered `xᵢ` are valid Base64 groups. A random value passes one group with probability roughly `(64/256)⁴ = 2⁻⁸`, so a wrong candidate survives all ten with probability about `2⁻⁸⁰`. Only the correct candidate survives, and the final group must also end in `=`.

That is about 16.7 million modular operations, which takes seconds on a laptop. The scheme therefore collapses to a search over a single group. With fresh `b` this attack does not exist, because each group has its own independent `δᵢ`, so the relation in Risk 2 involves unknown, unrelated masks and no candidate for one group can be tested against another.

### Why fresh `b` per group prevents it

With independent `bᵢ`, we get `δᵢ = β^bᵢ` and `y₂,i = δᵢ·xᵢ`. For any observed `y₂,i` and any candidate plaintext `x`, there is some `δ` that explains it, so each ciphertext, taken alone, is consistent with every plaintext. The relation `y₂,i·xⱼ ≡ y₂,j·xᵢ` no longer holds. Relating two groups would require knowing `δᵢ/δⱼ = β^(bᵢ−bⱼ)`, which needs either `a` or the discrete log problem.

### Implementation implications

- Draw `b` inside the per-group loop, not once before it.
- Use only `secrets.randbelow(p−1) + 1` (or `random.SystemRandom`). A seeded or predictable `random` would also repeat or let an attacker reconstruct `b`.
- Never log or keep `b` after the group is done. It is not a protocol output, and leaking it gives `δ = β^b` and therefore `x` for that group.
- A unit test should assert that the 11 `σ` values in a generated file are pairwise distinct. A random collision has probability about `10⁻⁸`, so a retry or tolerance is not needed in practice.

### Caveats

- A fresh `b` does not make this teaching system strong overall. `p = 4294967291` is only 32 bits, so an attacker can recover `a` from the public `β = α^a mod p` with baby-step giant-step in about `2¹⁶` operations and then decrypt everything. The security goal of this lab is correct protocol structure, and the toy parameters are not a real security margin.
- El Gamal is also malleable regardless of `b`: multiplying `y₂` by `k` multiplies the plaintext group by `k`. Integrity is not provided by this scheme.

---

## Q6. Why must the 32-bit plaintext integer `x` be smaller than `p = 4294967291`, what breaks if `x ≥ p`, and how does Base64 help?

### Why `x < p` is required

El Gamal here works in the multiplicative group of integers modulo the prime `p`, so every value is only defined up to residues `{0, 1, …, p−1}`. Encryption is

```
y₂ = δ·x mod p
```

so `y₂` depends only on `x mod p`. Decryption computes `x' = δ⁻¹·y₂ mod p`, and its result is always in `[0, p−1]`. For the round trip to return the original integer, `x` must already be one of those residues. That is why the spec requires `0 ≤ x < p`, and why the implementation validates it before encrypting (E6).

### What happens if `x ≥ p`

Two different integers with the same residue produce identical ciphertexts, and the original cannot be recovered:

```
x and x − p  →  same y₂   (because δ·x ≡ δ·(x − p) mod p)
```

Decryption returns `x − p`, not `x`. The 4-character string is then wrong without any error being raised, which is a silent corruption.

**Toy example** (`p = 23`, `δ = 7`): `x = 25` gives `y₂ = 7·25 = 175 ≡ 14`. Decrypting gives `7⁻¹·14 = 10·14 = 140 ≡ 2`. We get `2`, not `25`. Here `25` and `2` are indistinguishable once encrypted.

**For the real prime.** Since `p = 2³² − 5`, the unrepresentable range is just the five 32-bit values `p … 2³²−1`, which are `0xFFFFFFFB … 0xFFFFFFFF`. They collapse onto `0, 1, 2, 3, 4`. The value `x = p` becomes `0`, and then `y₂ = 0` for every `δ`, so the ciphertext reveals that the residue is `0`. That is a further small leak. A 32-bit value of `0` has the same problem, and `y₂ = 0` is a valid-looking output that tells an attacker the plaintext group exactly.

### Why the risk is small for raw bytes but still real

If the 32-byte key were encrypted as raw bytes in 4-byte groups, each group would be a uniform 32-bit value. Each group would then fail with probability about `5/2³² ≈ 1.2·10⁻⁹` (and the same again for `x = 0`), so over 8 groups there would be a roughly `10⁻⁸` chance per key of silent corruption or a leak. That is rare, but a cryptographic client should not be correct only with high probability, since the failure is silent and cannot be detected by the receiver.

### How Base64 removes the problem

The client encrypts the **Base64 text** of the key, not the raw key bytes. Every Base64 character is a printable ASCII character, from the alphabet `A–Z a–z 0–9 + /` plus `=` padding. This gives three useful guarantees:

1. **The top bit of every byte is 0.** ASCII is below `0x80`, so the most significant bit of `x` is 0 and `x < 2³¹`, which is well below `p ≈ 2³²`.
2. **A tighter bound.** The largest Base64 character is `z` = `0x7A`, so the largest possible group is `0x7A7A7A7A = 2,054,847,098`. This is under half of `p`, so no group can be `≥ p`.
3. **`x` is never `0`.** The smallest character in the alphabet, `+` = `0x2B`, makes the smallest group `0x2B2B2B2B`. The zero byte cannot appear, so `x = 0` and `y₂ = 0` cannot occur.

So with Base64 input, the problem is ruled out by construction. It does not depend on luck. The check `0 ≤ x < p` in the implementation then serves as a defensive assertion that should never fire.

Base64 also gives fixed groups. A 32-byte key encodes to exactly 44 characters, which is exactly 11 groups of 4, with the last character being `=`. No partial group needs padding rules.

### Decryption side

After decrypting, `x` is converted back to 4 bytes (big-endian). The client must reject the result if:

- `x ≥ 2³²` is impossible by construction, but each byte must still be a valid Base64 character;
- the 44 characters concatenated are not valid Base64 decoding to 32 bytes (D7).

A wrong private key, a corrupted line or a malicious ciphertext usually produces a residue whose bytes are not all valid Base64 characters. This check therefore detects most errors, and an element decoding to garbage is rejected instead of being returned as a key.

### Cost

Base64 expands the 32-byte key to 44 bytes, which is about 33% more data and 11 El Gamal groups instead of 8. That is a small price for a deterministic correctness guarantee.
