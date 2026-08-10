// Blind Schnorr signature for anonymous credentials (Okamoto-style, 2-move).
//
// Goal: the voter wants a signature on their commitment C = G^t · H^r, without
// the authority learning C. The authority should only see a blinded value C'
// and the adjusted challenge c, from which it cannot recover C.
//
// Protocol (normally 2-move; here we run all moves client-side because the
// authority key is held locally for this demo — in production the authority
// would be a separate service holding x privately):
//
//   Voter:  pick t, r, α, β (random scalars)
//           C  = G^t · H^r                    (the credential commitment)
//           C' = C · G^α                      (blinded commitment → sent to board)
//   Authority: pick k, R = G^k                (→ sent back to voter)
//   Voter:  R' = R · G^α · y^β                (blinded nonce, y = G^x = auth pk)
//           c' = H(C, R')                     (real challenge)
//           c  = c' - β   (mod Q)              (blinded challenge → sent to authority)
//   Authority: s = k - c·x   (mod Q)          (→ sent back to voter)
//   Voter:  s' = s + α   (mod Q)              (unblinded response)
//           Credential = (C, c', s', t, r)
//
// Verify: R' = G^{s'} · y^{c'}  and  c' = H(C, R').
//   G^{s'} · y^{c'} = G^{s+α} · y^{c'} = G^{k - cx + α} · y^{c'}
//                   = G^{k + α} · y^{c' - cx} = G^{k+α} · y^{(c' - (c'-β))x ... }
//   Since c = c' - β, c·x = c'x - βx, so c' - cx = c' - c'x + βx ... wait:
//   c' - c·x = c' - (c'-β)·x = c' - c'x + βx. Hmm that's not right dimensionally.
//
//   Let's just verify directly:
//   G^{s'} · y^{c'} = G^{k - (c'-β)x + α} · G^{c'x}
//                  = G^{k - c'x + βx + α + c'x}
//                  = G^{k + α + βx}
//   R' = R · G^α · y^β = G^k · G^α · G^{βx} = G^{k + α + βx}.  ✓
//   c' = H(C, R').  ✓
//
// Blindness: the authority sees C' = C · G^α, R, c = c' - β, s. To recover C
// it would need α (discrete log of C'/C) or β (to get c' and then R'). Both
// are infeasible. So the authority cannot link (C, c', s') back to (C', c).

// 127-bit Mersenne prime (P = 2^127 - 1). The multiplicative group Z_P^* has
// order P-1 = 2·Q where Q = (P-1)/2 is also prime — a Schnorr subgroup.
const P = 2n ** 127n - 1n;
const Q = (P - 1n) / 2n;
const G = 3n; // generator of Z_P^* (we work in the prime-order-Q subgroup)
const H = 5n; // second independent generator for Pedersen commitments

export interface AuthorityKey {
  x: string; // secret scalar (hex)
  y: string; // public group element G^x (hex)
}

export interface BlindedToken {
  // Sent to the bulletin board.
  commitment: string; // C' = C · G^α (hex)
}

export interface VoterSecret {
  // Kept client-side in the wallet.
  alpha: string; // α (hex)
  beta: string; // β (hex)
  C: string; // unblinded commitment (hex)
  t: string; // token scalar (hex)
  r: string; // Pedersen randomness (hex)
}

export interface AuthorityPartial {
  // What the authority produces and stores on the board.
  R: string; // G^k (hex)
  c: string; // blinded challenge the voter sent (hex)
  s: string; // s = k - c·x (hex)
}

export interface Credential {
  commitment: string; // C (hex)
  c: string; // c' = H(C, R') (hex)
  s: string; // s' = s + α (hex)
  token: string; // t (hex)
  r: string; // r (hex)
}

export function authorityKeygen(): AuthorityKey {
  const x = randScalar();
  const y = modPow(G, x, P);
  return { x: x.toString(16), y: y.toString(16) };
}

function randScalar(): bigint {
  let x = 0n;
  for (let i = 0; i < 8; i++) {
    x = (x << 8n) | BigInt(Math.floor(Math.random() * 256));
  }
  return x % Q;
}

function modPow(base: bigint, exp: bigint, mod: bigint): bigint {
  let result = 1n;
  let b = base % mod;
  let e = exp;
  while (e > 0n) {
    if (e & 1n) result = (result * b) % mod;
    e >>= 1n;
    b = (b * b) % mod;
  }
  return result;
}

function hashToScalarBig(...inputs: (bigint | string)[]): bigint {
  let acc = 0x811c9dc5;
  const str = inputs
    .map((x) => (typeof x === 'string' ? x : x.toString(16)))
    .join('|');
  for (let i = 0; i < str.length; i++) {
    acc ^= str.charCodeAt(i);
    acc = Math.imul(acc, 0x01000193) >>> 0;
  }
  let state = acc >>> 0;
  let h = 0n;
  for (let i = 0; i < 4; i++) {
    state = (Math.imul(state, 1103515245) + 12345) >>> 0;
    state = (Math.imul(state ^ (state >>> 16), 0x85ebca6b)) >>> 0;
    h = (h << 32n) | BigInt(state >>> 0);
  }
  return h % Q;
}

// --- Voter: create the blinded token + local secret ---
export function createBlindedToken(): {
  blinded: BlindedToken;
  secret: VoterSecret;
} {
  const t = randScalar();
  const r = randScalar();
  const alpha = randScalar();
  const beta = randScalar();
  const C = (modPow(G, t, P) * modPow(H, r, P)) % P;
  const CPrime = (C * modPow(G, alpha, P)) % P;
  return {
    blinded: { commitment: CPrime.toString(16) },
    secret: {
      alpha: alpha.toString(16),
      beta: beta.toString(16),
      C: C.toString(16),
      t: t.toString(16),
      r: r.toString(16),
    },
  };
}

// --- Authority: produce R (move 1) ---
// In a real deployment the authority would hold k between moves. Here we
// return k so the caller (simulating the authority) can finish the signature
// after the voter computes the challenge.
export function authorityStart(): { R: string; k: string } {
  const k = randScalar();
  const R = modPow(G, k, P);
  return { R: R.toString(16), k: k.toString(16) };
}

// --- Voter: compute the (blinded) challenge from R ---
export function voterComputeChallenge(
  auth: AuthorityKey,
  RHex: string,
  secret: VoterSecret,
): { c: string; cPrime: string } {
  const y = BigInt('0x' + auth.y);
  const R = BigInt('0x' + RHex);
  const alpha = BigInt('0x' + secret.alpha);
  const beta = BigInt('0x' + secret.beta);
  const C = BigInt('0x' + secret.C);
  const RPrime = (((R * modPow(G, alpha, P)) % P) * modPow(y, beta, P)) % P;
  const cPrime = hashToScalarBig(C, RPrime);
  const c = (((cPrime - beta) % Q) + Q) % Q;
  return { c: c.toString(16), cPrime: cPrime.toString(16) };
}

// --- Authority: finish the signature (move 2) ---
export function authorityFinish(
  auth: AuthorityKey,
  kHex: string,
  cHex: string,
): string {
  const x = BigInt('0x' + auth.x);
  const k = BigInt('0x' + kHex);
  const c = BigInt('0x' + cHex);
  const s = (((k - c * x) % Q) + Q) % Q;
  return s.toString(16);
}

// --- Voter: unblind to get the final credential ---
export function unblind(
  secret: VoterSecret,
  cPrimeHex: string,
  sHex: string,
): Credential {
  const alpha = BigInt('0x' + secret.alpha);
  const s = BigInt('0x' + sHex);
  const sPrime = (((s + alpha) % Q) + Q) % Q;
  return {
    commitment: secret.C,
    c: cPrimeHex,
    s: sPrime.toString(16),
    token: secret.t,
    r: secret.r,
  };
}

// Convenience: run the full 2-move protocol client-side (demo only — the
// authority key is available locally). Returns the board record (what the
// authority saw/produced) and the voter's credential.
export function blindSignAndUnblind(
  auth: AuthorityKey,
  _blinded: BlindedToken,
  secret: VoterSecret,
): { boardRecord: AuthorityPartial; credential: Credential } {
  // Move 1: authority → voter
  const { R, k } = authorityStart();
  // Move 2: voter → authority (compute challenge)
  const { c, cPrime } = voterComputeChallenge(auth, R, secret);
  // Move 3: authority → voter (sign)
  const s = authorityFinish(auth, k, c);
  // Voter unblinds
  const credential = unblind(secret, cPrime, s);
  return {
    boardRecord: { R, c, s },
    credential,
  };
}

// --- Anyone: verify a credential against the authority's public key ---
export function verifyCredential(auth: AuthorityKey, cred: Credential): boolean {
  const y = BigInt('0x' + auth.y);
  const C = BigInt('0x' + cred.commitment);
  const cPrime = BigInt('0x' + cred.c);
  const sPrime = BigInt('0x' + cred.s);
  // R' = G^{s'} · y^{c'}
  const RPrime = (modPow(G, sPrime, P) * modPow(y, cPrime, P)) % P;
  const expectedC = hashToScalarBig(C, RPrime);
  return expectedC === cPrime;
}

// Hash a credential to a string for double-vote detection. The commitment C
// is the unique, unblinded value — same credential always yields the same C.
export function credentialHash(cred: Credential): string {
  return cred.commitment;
}
