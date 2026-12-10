# Treasury Project Design Sheet

**GROUP:** `16001420-16002776-16004987`  
**Members:** Abdelrahman Hesham (`16001420`), Mohamed Issa (`16002776`), Adam Mostafa (`16004987`)  
**Default threshold:** `t = 3`, `n = 5` (founder-configurable at setup)

## 1. System values, ownership and visibility

| Value | Chosen / created by | Who knows or receives it | Visibility |
|---|---|---|---|
| `GROUP` | Group, before setup | All programs and members | Public; included in certificates and protocol transcripts |
| Group parameters `P`, `Q`, `G` | Fixed by project specification (RFC 3526 group 14) | All programs | Public constants |
| Threshold `t`, member count `n` | Founder at setup; defaults are 3 and 5 | Founder and all participating programs | Public configuration |
| Founder ECDSA key pair | Generated during founder setup | Private key: founder only; public key: all programs | Private key secret; public key public |
| Program P-256 key pairs | Each server/member program during enrollment | Private key: owning program; public key: founder and certificate holders | Private keys secret; public keys public |
| Founder-signed certificates | Founder during setup | All programs | Public; bind `GROUP`, program name, public key and expiry |
| Ephemeral ECDH scalars `x`, `y` and points `X`, `Y` | Member and server, once per connection | Each scalar: its endpoint only; points: both endpoints | Scalars secret and temporary; points public in handshake |
| ECDH shared secret and directional channel keys | Both endpoints during handshake | Connected member and server only | Secret; endpoint memory only |
| AES-GCM frame nonce counter | Each endpoint's channel, starts at zero | Sender and receiver | Public counter in each frame; never reused within a direction |
| Login secret `x_M` and public value `X_M = g^x_M` | Member on first registration | `x_M`: member only; `X_M`: member and server | Secret / public respectively; server pins first `X_M` |
| Login challenge `e` or server nonce `N`; proof values `R`, `z` | Server challenge; member proof | Member and server | Challenge and proof are protocol values; transported inside the secure channel |
| Signed request (`seq`, `op`, `body`, signature) | Member for each request | Member and server | Message is visible to the server inside the secure channel; signature protects integrity; sequence prevents replay |
| Shamir secret `s` and polynomial coefficients | Founder during setup | Founder during setup only | Secret; kept in memory and erased after setup |
| Member share `s_i` | Derived by founder for member index `i` | That member only | Secret; stored in that member's own folder |
| Feldman commitments `C_j` and derived public check value `h_i` | Founder publishes commitments; members derive `h_i` | All programs | Public; commitment transcript is founder-signed |
| Vault ElGamal values `u`, `r`, `m = g^u`, `h = g^s`, `(c1,c2)` | Founder during vault setup | `u`, `r`, `m`, `s`: founder during setup; public key and ciphertext: all programs | Randomness and `s` secret; `h`, `c1`, `c2` public |
| Vault AES-GCM salt, nonce and ciphertext | Founder during setup | All programs | Public metadata and ciphertext; plaintext and derived file key remain secret |
| Decryption share `d_i` and Chaum–Pedersen proof | Member when opening vault or vote | Sending member and server | Sent to server inside that member's secure channel; not broadcast to other members |
| Ballot randomness `r_i` | Member when voting | That member only | Secret and temporary |
| Encrypted ballot `(c1,c2)` and member signature | Member for a numbered vote | All programs / server | Public ciphertext and signature; individual yes/no choice remains encrypted |
| Aggregated ballot ciphertext and recovered yes count | Server aggregates; threshold members decrypt | Ciphertext: all programs; tally: server and authorized participants | Aggregate stays encrypted until threshold decryption; final count is revealed |

## 2. Message flows

### Milestone 1 — authenticated channel, login and signed requests

1. A member sends its founder-signed certificate and fresh P-256 ECDH point `X` to the server.
2. The server checks the member certificate, then returns its founder-signed certificate, fresh point `Y`, and an ECDSA signature over [`"hs-server"`, `GROUP`, member, `X`, `Y`].
3. The member validates the server certificate and handshake signature, then returns its ECDSA signature over [`"hs-member"`, `GROUP`, member, `X`, `Y`]. The server verifies this signature.
4. Both endpoints compute the ECDH shared secret and derive two directional 256-bit keys with HKDF-SHA256, bound to the canonical handshake transcript. Application frames use AES-256-GCM with a 12-byte, per-direction increasing nonce counter.
5. The member registers public login value `X_M`. It proves knowledge of secret `x_M` using either a server challenge `e` (interactive mode) or a fresh server nonce `N` (non-interactive mode), with Schnorr proof values `(R,z)`.
6. Each later request contains a sequence number, operation and body, signed by the member's P-256 key. The server verifies the signature and requires a strictly increasing sequence number.

### Milestone 2 — threshold treasury and vault opening

1. The founder chooses `t` and `n`, creates a random degree-`t−1` polynomial over `Z_Q`, and distributes one private share `s_i` to each participating member.
2. The founder publishes Feldman commitments `C_j = G^a_j` and signs the public treasury transcript. Each member checks its share against the commitments before participating; a mismatch causes a signed complaint and refusal.
3. The founder uses the shared secret `s` to form the ElGamal public key `h = G^s`, wraps a random group element `m = G^u` as `(c1,c2)`, and derives an AES-256-GCM file key from `m` using HKDF-SHA256. The encrypted vault and its public metadata are stored; the polynomial and setup secrets are not persisted.
4. To open the vault, a member sends `d_i = c1^s_i` with a Chaum–Pedersen proof that the same exponent relates `(G,h_i)` and `(c1,d_i)`.
5. The server verifies each proof, rejects invalid shares, and combines any `t` accepted shares using Lagrange coefficients. It recovers the ElGamal-wrapped value and decrypts the vault without reconstructing the Shamir secret `s`.

### Milestone 3 — private spending vote

1. A member's signed spending request opens a uniquely numbered vote.
2. Each member encrypts a yes/no value (`1`/`0`) with ElGamal and signs the transcript containing `GROUP`, member name, vote number and ciphertext.
3. The server verifies the signature and vote number, accepts at most one ballot per member, and multiplies accepted ciphertexts to form the aggregate. Individual votes are not stored or logged in plaintext.
4. Any `t` members provide Chaum–Pedersen-proven decryption shares for the aggregate. The server recovers the yes count by matching the decrypted group element against `G^0` through `G^n`; the request passes with at least three yes votes.

## 3. Attacks and mitigations

| Attack | Attacker's goal and demonstrated weakness | Secure mitigation |
|---|---|---|
| **A1 — unsigned-handshake MITM (mandatory)** | Mallory relays the member connection, substitutes handshake points and reads login/request traffic when `--weak unsigned-handshake` skips handshake-signature validation. In the demo, changing the spend amount is still rejected because the request itself is signed. | Both endpoints validate the peer's founder-signed certificate and the signature over the complete handshake transcript before deriving the channel keys. The secure member rejects a missing/invalid server handshake signature; the server also verifies the member's handshake signature. |
| **A5 — member submits a false decryption share (mandatory)** | M3 changes its decryption value to `d_3 * G` and omits the proof under `--weak no-proof`. Without proof verification, the bad share can prevent the vault from opening and the server cannot identify the dishonest share. | The server checks both Chaum–Pedersen equations. It rejects M3's invalid/missing proof and continues collecting valid shares; M4 can supply the third valid share for a 3-of-5 opening. |
| **A6 — dishonest founder (selected bonus)** | A dishonest founder gives M4 a share that does not match the published polynomial commitments under `--weak no-share-check`. M4's bad share would otherwise be used in an opening. | M4 verifies `G^s_i` against the founder-signed commitments during setup. On mismatch it refuses participation and sends a signed complaint to the server. |

**Selected attacks:** A1 and A5 are mandatory; A6 is the selected bonus. A2, A3, A4 and A7 are not selected. The repository also demonstrates tampered and replayed encrypted frames: AES-GCM authentication and strict nonce-counter checks cause the connection to be rejected.
