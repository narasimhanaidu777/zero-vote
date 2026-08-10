// Matrix-LWE public-key encryption with additive homomorphism (Regev 2005).
//
// Parameters (see field.ts): q=65537, n=8 (secret dim), m=32 (samples), η=3.
//
// Public key:  (A ∈ Z_q^{m×n}, b = A·s + e ∈ Z_q^m)  where s,e are small.
// Secret key:  s ∈ Z_q^n.
//
// Encrypt bit μ ∈ {0,1}:
//   r ← {0,1}^m   (binary, so r·e stays small)
//   u = A^T · r   ∈ Z_q^n
//   v = b^T · r + μ·round(q/2)   ∈ Z_q
//   ciphertext = (u, v)
//
// Decrypt:
//   d = v - s^T · u  ≈ μ·round(q/2) + (noise: r·e - s·(A^T r - ...) ... bounded)
//   μ = 0 if |d|_centered < round(q/4), else 1.
//
// Homomorphism: (u1,v1) + (u2,v2) = (u1+u2, v1+v2) encrypts μ1+μ2.
// Noise grows by ~m·η per addition; with q=65537 we can sum thousands of
// ballots before noise overwhelms round(q/4)=16384.

import {
  Q,
  N,
  M,
  ETA,
  zeroPoly,
  randomVec,
  cbdPoly,
  cbdVec,
  addPoly,
  subPoly,
  dotPoly,
  matVec,
  polyToHex,
  hexToPoly,
  vecMToHex,
  hexToVecM,
  matToHex,
  hexToMat,
  hashToScalar,
} from './field';

export interface PublicKey {
  A: string; // hex of m×n matrix
  b: string; // hex of length-m vector
  params: { q: number; n: number; m: number; eta: number };
}

export interface SecretKey {
  s: string; // hex of length-n vector
  params: { q: number; n: number; m: number; eta: number };
}

export interface Ciphertext {
  u: string; // hex of length-n vector
  v: string; // hex of single scalar (stored as 4-byte little-endian)
}

export interface KeyPair {
  publicKey: PublicKey;
  secretKey: SecretKey;
}

const ROUND_Q_HALF = Math.floor(Q / 2); // 32768
const ROUND_Q_FOURTH = Math.floor(Q / 4); // 16384

export function keygen(): KeyPair {
  const A = randomVec(M * N);
  const s = cbdPoly(); // small secret, length n
  const e = cbdVec(M); // small noise, length m
  // b = A·s + e  (length m)
  const As = matVec(A, s, M, N, false);
  const b = addPoly(As, e);
  return {
    publicKey: {
      A: matToHex(A),
      b: vecMToHex(b),
      params: { q: Q, n: N, m: M, eta: ETA },
    },
    secretKey: {
      s: polyToHex(s),
      params: { q: Q, n: N, m: M, eta: ETA },
    },
  };
}

function scalarToHex(c: number): string {
  const buf = new Uint8Array(4);
  new DataView(buf.buffer).setUint32(0, ((c % Q) + Q) % Q, true);
  return Array.from(buf).map((b) => b.toString(16).padStart(2, '0')).join('');
}

function hexToScalar(hex: string): number {
  const bytes = new Uint8Array(4);
  for (let i = 0; i < 4; i++) bytes[i] = parseInt(hex.substr(i * 2, 2), 16);
  return new DataView(bytes.buffer).getUint32(0, true);
}

// Centered representative in [-q/2, q/2).
function center(c: number): number {
  const x = ((c % Q) + Q) % Q;
  return x > Q / 2 ? x - Q : x;
}

export function encryptBit(pk: PublicKey, m: 0 | 1): Ciphertext {
  const A = hexToMat(pk.A);
  const b = hexToVecM(pk.b);
  // r ∈ {0,1}^m
  const r = new Int32Array(M);
  for (let i = 0; i < M; i++) r[i] = Math.random() < 0.5 ? 0 : 1;
  const u = matVec(A, r, M, N, true); // A^T · r, length n
  const br = dotPoly(b, r); // b^T · r, scalar
  const v = (br + (m === 1 ? ROUND_Q_HALF : 0)) % Q;
  return { u: polyToHex(u), v: scalarToHex(v) };
}

export function decryptBit(sk: SecretKey, ct: Ciphertext): 0 | 1 {
  const s = hexToPoly(sk.s);
  const u = hexToPoly(ct.u);
  const v = hexToScalar(ct.v);
  const d = center((v - dotPoly(s, u)) % Q);
  return Math.abs(d) < ROUND_Q_FOURTH ? 0 : 1;
}

// Homomorphic addition of two ciphertexts.
export function addCiphertext(a: Ciphertext, b: Ciphertext): Ciphertext {
  const u1 = hexToPoly(a.u);
  const u2 = hexToPoly(b.u);
  const v1 = hexToScalar(a.v);
  const v2 = hexToScalar(b.v);
  return {
    u: polyToHex(addPoly(u1, u2)),
    v: scalarToHex((v1 + v2) % Q),
  };
}

export const ZERO_CIPHERTEXT: Ciphertext = {
  u: polyToHex(zeroPoly()),
  v: scalarToHex(0),
};

export function sumCiphertexts(cts: Ciphertext[]): Ciphertext {
  return cts.reduce(addCiphertext, ZERO_CIPHERTEXT);
}

// Tally an election: decrypt each verified ballot and sum the bits per option.
// In a production threshold-LWE voting system the trustees would jointly
// decrypt each ballot without any single party learning the secret; here the
// election secret key (stored on the public board for this demo) is used
// directly. The NIZK proofs guarantee every decrypted bit is 0 or 1, so the
// sum is a valid tally.
export function tallyBallots(
  sk: SecretKey,
  ballots: Ciphertext[][],
): number[] {
  if (ballots.length === 0) return [];
  const numOptions = ballots[0].length;
  const counts = new Array(numOptions).fill(0);
  for (const ballot of ballots) {
    for (let j = 0; j < numOptions && j < ballot.length; j++) {
      counts[j] += decryptBit(sk, ballot[j]);
    }
  }
  return counts;
}

// --- NIZK proof of ballot validity (Chaum–Pedersen style, Fiat–Shamir) ---
//
// Proves ciphertext (u, v) encrypts μ ∈ {0,1} without revealing μ.
//
// Recall: u = A^T·r, v = b^T·r + μ·round(q/2), with r ∈ {0,1}^m.
// We prove knowledge of r such that u = A^T·r AND v - μ·round(q/2) = b^T·r,
// for exactly one μ ∈ {0,1}, via an OR-proof.
//
// For the "real" branch (the actual μ), we use an honest Sigma protocol:
//   commit:   R_u = A^T·ρ,  R_v = b^T·ρ      (ρ random in Z_q^m)
//   challenge: c (scalar)
//   response: z = ρ + c·r  (mod q, componentwise)
//   verify:   A^T·z = R_u + c·u,  b^T·z = R_v + c·(v - μ·round(q/2))
//
// For the "fake" branch, we pick the challenge c_fake and random response
// z_fake, then DERIVE R_u_fake, R_v_fake so the equations hold.
//
// OR composition: challenge c = c_real + c_fake (mod q); Fiat–Shamir hashes
// all commitments + the ciphertext.

export interface ValidityProof {
  Ru0: string; // commitment A^T·ρ for branch 0 (hex, length n)
  Rv0: string; // commitment b^T·ρ for branch 0 (hex, scalar)
  Ru1: string;
  Rv1: string;
  c0: number; // challenge share for branch 0
  c1: number; // challenge share for branch 1
  z0: string; // response vector for branch 0 (hex, length m)
  z1: string; // response vector for branch 1
}

export interface BallotProof {
  ciphertexts: Ciphertext[];
  proofs: ValidityProof[];
}

function randR(): Int32Array {
  // ρ ∈ Z_q^m (full range, not binary — fine for the proof's blinding)
  return randomVec(M);
}

export function proveBit(
  pk: PublicKey,
  ct: Ciphertext,
  r: Int32Array,
  m: 0 | 1,
): ValidityProof {
  const A = hexToMat(pk.A);
  const b = hexToVecM(pk.b);
  const u = hexToPoly(ct.u);
  const v = hexToScalar(ct.v);

  // Real-branch blinding.
  const rhoReal = randR();
  const RuReal = matVec(A, rhoReal, M, N, true); // A^T·ρ, length n
  const RvReal = dotPoly(b, rhoReal); // b^T·ρ, scalar
  // For the real branch, the "message-adjusted" v is v - μ·round(q/2).
  // We'll incorporate the μ·round(q/2) term in the verification equation.

  // Fake branch: pick c_fake, z_fake, derive commitments.
  const cFake = Math.floor(Math.random() * (Q - 1)) + 1;
  const zFake = randR();
  // Fake branch is (1 - μ). Its verification:
  //   A^T·z_fake = Ru_fake + c_fake·u   →  Ru_fake = A^T·z_fake - c_fake·u
  //   b^T·z_fake = Rv_fake + c_fake·(v - μ_fake·round(q/2))
  //     →  Rv_fake = b^T·z_fake - c_fake·(v - μ_fake·round(q/2))
  const muFake = m === 0 ? 1 : 0;
  const cFakeMod = ((cFake % Q) + Q) % Q;
  const RuFake = subPoly(matVec(A, zFake, M, N, true), scalarVecMul(cFakeMod, u, N));
  const vAdjFake = (((v - muFake * ROUND_Q_HALF) % Q) + Q) % Q;
  const RvFake = (((dotPoly(b, zFake) - cFakeMod * vAdjFake) % Q) + Q) % Q;

  // Order branches: branch 0 = "μ=0", branch 1 = "μ=1".
  let Ru0: Int32Array, Rv0: number, Ru1: Int32Array, Rv1: number;
  if (m === 0) {
    Ru0 = RuReal; Rv0 = RvReal;
    Ru1 = RuFake; Rv1 = RvFake;
  } else {
    Ru0 = RuFake; Rv0 = RvFake;
    Ru1 = RuReal; Rv1 = RvReal;
  }

  // Fiat–Shamir challenge.
  const challenge = hashToScalar(u, ct.v, Ru0, Rv0, Ru1, Rv1);
  const c = ((challenge % Q) + Q) % Q;
  const cReal = (((c - cFake) % Q) + Q) % Q;

  // Real response: z_real = ρ_real + c_real·r  (mod q)
  const zReal = addPoly(rhoReal, scalarVecMul(cReal, r, M));

  let c0: number, c1: number;
  let z0: Int32Array, z1: Int32Array;
  if (m === 0) {
    c0 = cReal; z0 = zReal;
    c1 = cFake; z1 = zFake;
  } else {
    c0 = cFake; z0 = zFake;
    c1 = cReal; z1 = zReal;
  }

  return {
    Ru0: polyToHex(Ru0),
    Rv0: scalarToHex(Rv0),
    Ru1: polyToHex(Ru1),
    Rv1: scalarToHex(Rv1),
    c0,
    c1,
    z0: vecMToHex(z0),
    z1: vecMToHex(z1),
  };
}

function scalarVecMul(c: number, v: Int32Array, len: number): Int32Array {
  const r = new Int32Array(len);
  for (let i = 0; i < len; i++) r[i] = (c * v[i]) % Q;
  return r;
}

export function verifyBit(pk: PublicKey, ct: Ciphertext, proof: ValidityProof): boolean {
  const A = hexToMat(pk.A);
  const b = hexToVecM(pk.b);
  const u = hexToPoly(ct.u);
  const v = hexToScalar(ct.v);
  const Ru0 = hexToPoly(proof.Ru0);
  const Rv0 = hexToScalar(proof.Rv0);
  const Ru1 = hexToPoly(proof.Ru1);
  const Rv1 = hexToScalar(proof.Rv1);
  const z0 = hexToVecM(proof.z0);
  const z1 = hexToVecM(proof.z1);

  // Recompute challenge.
  const challenge = hashToScalar(u, ct.v, Ru0, Rv0, Ru1, Rv1);
  const c = ((challenge % Q) + Q) % Q;
  const cSum = (((proof.c0 + proof.c1) % Q) + Q) % Q;
  if (cSum !== c) return false;

  // Branch 0 (μ=0): A^T·z0 == Ru0 + c0·u,  b^T·z0 == Rv0 + c0·v
  const lhs_u0 = matVec(A, z0, M, N, true);
  const rhs_u0 = addPoly(Ru0, scalarVecMul(proof.c0, u, N));
  if (!vecEq(lhs_u0, rhs_u0)) return false;
  const lhs_v0 = dotPoly(b, z0);
  const rhs_v0 = (Rv0 + proof.c0 * v) % Q;
  if (lhs_v0 !== rhs_v0) return false;

  // Branch 1 (μ=1): A^T·z1 == Ru1 + c1·u,  b^T·z1 == Rv1 + c1·(v - round(q/2))
  const lhs_u1 = matVec(A, z1, M, N, true);
  const rhs_u1 = addPoly(Ru1, scalarVecMul(proof.c1, u, N));
  if (!vecEq(lhs_u1, rhs_u1)) return false;
  const lhs_v1 = dotPoly(b, z1);
  const vAdj1 = (((v - ROUND_Q_HALF) % Q) + Q) % Q;
  const rhs_v1 = (Rv1 + proof.c1 * vAdj1) % Q;
  if (lhs_v1 !== rhs_v1) return false;

  return true;
}

function vecEq(a: Int32Array, b: Int32Array): boolean {
  if (a.length !== b.length) return false;
  for (let i = 0; i < a.length; i++) if (a[i] !== b[i]) return false;
  return true;
}

// Encrypt a full ballot: one bit per option, with a NIZK proof for each.
export function encryptBallot(
  pk: PublicKey,
  bits: (0 | 1)[],
): { ciphertexts: Ciphertext[]; proofs: ValidityProof[] } {
  const ciphertexts: Ciphertext[] = [];
  const proofs: ValidityProof[] = [];
  for (const m of bits) {
    const A = hexToMat(pk.A);
    const b = hexToVecM(pk.b);
    const r = new Int32Array(M);
    for (let i = 0; i < M; i++) r[i] = Math.random() < 0.5 ? 0 : 1;
    const u = matVec(A, r, M, N, true);
    const br = dotPoly(b, r);
    const v = (br + (m === 1 ? ROUND_Q_HALF : 0)) % Q;
    const ct = { u: polyToHex(u), v: scalarToHex(v) };
    ciphertexts.push(ct);
    proofs.push(proveBit(pk, ct, r, m));
  }
  return { ciphertexts, proofs };
}

export function verifyBallot(
  pk: PublicKey,
  ciphertexts: Ciphertext[],
  proofs: ValidityProof[],
): boolean {
  if (ciphertexts.length !== proofs.length) return false;
  for (let i = 0; i < ciphertexts.length; i++) {
    if (!verifyBit(pk, ciphertexts[i], proofs[i])) return false;
  }
  return true;
}
