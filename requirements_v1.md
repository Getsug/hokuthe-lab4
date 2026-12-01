## Overview
This project involves developing a cryptographic client application that supports secure AES key distribution through digital certificate verification and El Gamal encryption. The client program retrieves a user's digital certificate from a cloud-based cryptographic server and verifies its authenticity using the Certificate Authority's (CA) pre-installed RSA public key. Certificate verification uses RSA-PSS with SHA-256 to establish trust in the recipient's public key before encryption.Once the certificate is verified, the client generates a random 256-bit AES key, encodes it in Base64, and encrypts the encoded key using the recipient's certified El Gamal public key. Encryption processes the Base64 string in 4-byte chunks, producing `(sigma, y2)` pairs that are subsequently encoded and saved in a structured text file. This ensures that only the intended recipient, who possesses the corresponding private key, can recover the original AES key.

The program also supports **AES-256-GCM** workflow, which encrypts files locally and supports server-assisted decryption; It also supports **HMAC**, which generates file authentication codes and submits them for server verification
## Project Requirements

1. Use **Python 3.14.7** as the programming language, with compatibility verified for Tkinter and the `cryptography` package.
2. Use Tkinter for the Graphical User Interface (GUI).
3. The project should include a `README.md`  that explains installation, application startup, usage, testing and project structure.
4. The deliverable Python file should be named `elgamal_client.py`.
5. The GUI shall use a clean, modern, and consistent visual design.
6. **`crypto_message_spec_v3.md` is the authoritative guide.** `crypto_message_spec_v2.md` may be referenced only where v3 defers to it or where the two are byte-identical (framing, transport, the AES-GCM test vector, the HMAC test vectors). Where they differ, v3 wins.
7. The client must import `hashlib` for the SHA-256 hashing in the HMAC and must **not** use Python's `hmac` module or any other standard HMAC implementation.
8. All client–server messages must use ``crypto_message_spec_v3.md`` framing.
9. Receive loops must read exactly the stated number of bytes . Use one connection per request. The server's idle timeout is **60 seconds**.
10. Use **standard base64 with `=` padding** for all key, HMAC, and certificate-signature fields.
11. The program shall validate `username` **before opening a connection**. If rejected, surface a client-side error without contacting the server.
12. The program should check the size of any file it intends to send against the payload limit in `crypto_message_spec_v3.md`
13. The program must read the CA's public RSA key from **`Pre_installed_CA_information.txt`** in the same local directory as the deliverable.
14. The client shall provide a field for the user to enter a **username (Andrew ID)**, request that user's certificate using the **`get_certificate`** command and save the returned result **exactly as received**.
15. If the server replies with `error` and `detail` exactly `"no certificate for that user"`, the client must show that message as "no certificate for that user" (not a program crash). Any other reply, connection failure, or malformed response must be reported clearly.
16. The client must verify the downloaded certificate using the CA's public key **before** trusting or using any value in it, performing **in order**:
    1. RSA-PSS / SHA-256 / MGF1-SHA-256 / salt length 32 on lines 1–5 (each with CRLF) using the CA public key.
    2. The `username` line equals the requested username.
    3. `p` and `alpha` equal `p = 4294967291`, `alpha = 1000005` from `Pre_installed_CA_information.txt`.
    4. The public key is an integer in `[1, p−1]`.
    If **any** step fails, reject the certificate and do **not** use its public key.
17. The client must treat the certificate's first five lines as the signed content. The divider line is also part of the signed content
18. The program must take note that all lines of the certificate end with a carriage-return/line-feed sequence (CRLF, `\r\n`). This includes the divider line and the final signature line. The certificate file must use Windows line endings throughout.
19. The client program must generate a **random 256-bit AES key** using a **cryptographically secure source** (e.g., `secrets.token_bytes(32)`) and write its **base64 representation** (44 characters) to a file.
20. The client program must extract the target user's **El Gamal public key** `(p, α, β)` from the verified certificate.
21. The client program must **El Gamal-encrypt the base64 AES key** in **11 groups of 4 characters** each. For each group:
    - Interpret the 4 characters as a **32-bit unsigned integer** `x`.
    - Choose a **fresh random exponent** `b ∈ {1, …, p−1}` using a cryptographically secure source (`secrets.randbelow(p−1) + 1` or `random.SystemRandom().randint(1, p−1)`). Never use seeded `random`.
    - Compute `sigma = α^b mod p`, `δ = β^b mod p`, `y2 = δ · x mod p`.
    - Represent `sigma` and `y2` each as **4-byte big-endian unsigned integers** (8 bytes per group, sigma first), then **base64-encode** to 12 characters.
22. The El Gamal output file must contain **exactly one line per group, in order** (11 lines), each a 12-character base64 encoding of `sigma‖y2`, each terminated with **CRLF**, with no other content.
23. The program must **not** proceed with El Gamal encryption if certificate verification fails. Report the failure and abort.
24. The AES workflow obtains a **32-byte key** via the `get_key` command and decodes the base64 reply to raw bytes. The key is stored in a **workflow-specific field** so it cannot be reused by the HMAC workflow.
25. The program shall generate a **fresh 12-byte nonce** using `os.urandom(12)` for each file. A new nonce is generated on every encryption call.
26. The program instantiates `cryptography.hazmat.primitives.ciphers.aead.AESGCM(key)` and calls `encrypt(nonce, plaintext_bytes, None)` with **`None` as associated data**. The result is `ciphertext || tag` (`tag` is 16 bytes). The client reads the file's bytes in full before calling `encrypt`.
27. The encrypted file written to disk must be exactly **`nonce (12) || ciphertext (N) || tag (16)`**, totaling **N + 28 bytes**.
28. The program shall write a sibling file with the same base name and a `.key` extension (e.g., `report.txt.enc` and `report.txt.key`). The `.key` file contains the key as base64 text.
29. The program shall be capable of **reading an `.enc` file and its `.key`**, sending them to the server via `decrypt`  and writing the server's `decrypt_result` to the results payload
30. The program shall expose the **AES-GCM test vector** as a `check_aes_vector()` function and shall run it at startup. If it does not match, the program shall refuse to send `decrypt` requests and shall show an error explaining that the AES-GCM implementation is incorrect.
31. The HMAC workflow obtains a **32-byte key** via `get_key` and decodes it to raw bytes. The key is stored in a **workflow-specific field** so it cannot be reused by the AES-GCM workflow.
32. The program shall derive two **32-byte** keys:
    - `Ki = bytes(k ^ 0x36 for k in key)`
    - `Ko = bytes(k ^ 0x5c for k in key)`
    **No padding to the SHA-256 block size (64 bytes) is applied.**
33. The program shall compute `HMAC = SHA-256( Ko || SHA-256( Ki || file_bytes ) )` using `hashlib.sha256()`:
    - `inner_digest = hashlib.sha256(Ki + file_bytes).digest()`
    - `hmac_digest = hashlib.sha256(Ko + inner_digest).digest()`
    - Use `.digest()` (32 raw bytes), **not** `.hexdigest()`.
34. The custom HMAC shall live in a single function named `custom_hmac`.
35. The program writes `<name>.hmac` (base64 text of the 32-byte HMAC) and `<name>.hmackey` (base64 text of the key) next to the original file.
36. The client should support **loading an existing `.hmac` and `.hmackey` pair** from disk and sending them to the server via `verify_hmac` o check them.
37. The program shall map the `verify_hmac` reply to exactly one of three internal states:
    - `VERIFIED` — the MAC matched.
    - `FAILED` — the server replied with a well-formed `verify_result` whose `result` is `"FAILED"`. **This is a legitimate outcome, not a program error.**
    - `ERROR` — the server replied with `type == "error"`, or the connection failed, or any client-side validation failed.
    The three states must be rendered differently in the UI, and `FAILED` must never be shown as an error dialog or an exception.
38. On program start, the client runs `check_hmac_vectors()` against the HMAC test vectors and refuses to send `verify_hmac` requests if they do not match.
39. Both the HMAC and AES-GCM implementations must match the test vectors in `crypto_message_spec_v3.md`.
40. The program must have a clear entry point (e.g., `main()` and `if __name__ == "__main__":`).
41. All network operations must not block the GUI's event loop (worker thread + result marshaling).
42. The client program  shall map every workflow outcome to exactly one of the three internal states described in item 37 and rendered distinctly in the UI. `FAILED` and `VERIFICATION_FAILED` must never be shown as error dialogs or exceptions.
43. The client must handle file I/O using binary mode where exact byte sequences (CRLF) matter, and must not alter line endings when reading or writing certificate and output files.
44. The client must never print, log, or display the AES key, HMAC key, El Gamal shared secret, or `b`, except when writing the `.key` / `.hmackey` files required by the spec.
45. A certificate's public key must never be used before verification succeeds.
46. The implementation must be **self-contained** in the directory folder and must not rely on hard-coded user-specific secrets other than the pre-installed CA public key file.
47. All output and input files must be clearly named and documented in the README. 
48. All file-selection controls use standard OS file dialogs. The program shall confirm before overwriting any existing file it is about to write.
49. The UI provides input fields for **server IP**, **port** (default `8080`), and **username**.
50. The UI provides an **operation selector** (Certificate + El Gamal / AES-GCM / HMAC) and a **Start** control whose label changes with the selected workflow (e.g., **Fetch & Encrypt**, **Start Encrypting**, **Start Verifying**).
51. The UI provides separate **Get AES Key** and **Get HMAC Key** actions. Each workflow maintains its own in-memory key state to prevent accidental cross-workflow key reuse.
52. The UI provides **Browse** controls for selecting input files and output locations for each workflow. Selected file paths shall be displayed, and users shall be able to change their selections before starting.
53. The AES workflow exposes Browse controls for the input file and the output `.enc` path, plus a **Start AES encrypting** button enabled only when a key, an input file, and an output path are all present.
54. The HMAC workflow exposes Browse controls for the input file, plus (for deferred verification) the `.hmac` / `.hmackey` pair, plus a **Start verifying** button enabled when the required inputs are present.
55. While any operation is running, the **Start** button, action buttons, and file pickers are disabled, and a **progress bar** appears in a **fixed reserved area** at the bottom of the window so no widget shifts. On completion or failure, all controls are re-enabled and the status area shows the outcome.
56. The client program should have a `Results` folder that stores screenshots and outputs of a program run.