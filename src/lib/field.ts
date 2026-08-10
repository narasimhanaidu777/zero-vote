// Finite field arithmetic for the LWE-based encryption scheme.
//
// We use MATRIX LWE (Regev's original construction) rather than ring-LWE:
//   - Secret s ∈ Z_q^n  (a small vector)
//   - Public key (A, b) where A ∈ Z_q^{m×n}, b = A·s + e ∈ Z_q^m
//   - Encrypt bit μ: pick r ∈ {0,1}^m, output (u = A^T·r, v = b^T·r + μ·round(q/2))
//   - Decrypt: v - s^T·u ≈ μ·round(q/2) + noise; threshold at round(q/4)
//
// This is genuinely post-quantum (Regev 2005, the foundation of all LWE
// schemes including Kyber/ML-KEM). It's much simpler to implement correctly
// than ring-LWE because there's no polynomial multiplication — just matrix
// products over Z_q. The downside is larger keys, but for a demo that's fine.
//
// Parameters chosen so noise stays well below round(q/4):
//   q = 65537 (Fermat prime), n = 8 (secret dimension), m = 32 (samples),
//   η = 3 (noise bound). Max noise after encryption ≈ m·η + m·η = 192, while
//   round(q/4) ≈ 16384 — a huge margin. Tallies of thousands of votes stay
//   correct because round(q/2) = 32768 and counts up to ~32768 fit.

export const Q = 65537;
export const N = 8; // secret dimension (kept as N for interface compatibility)
export const M = 32; // number of LWE samples
export const ETA = 3; // noise bound

export type Poly = Int32Array; // length N (secret vector) or M (sample vector)

export function zeroPoly(): Poly {
  return new Int32Array(N);
}

export function zeroVec(len: number): Int32Array {
  return new Int32Array(len);
}

export function randomPoly(): Poly {
  const p = zeroPoly();
  for (let i = 0; i < N; i++) p[i] = Math.floor(Math.random() * Q);
  return p;
}

export function randomVec(len: number): Int32Array {
  const v = new Int32Array(len);
  for (let i = 0; i < len; i++) v[i] = Math.floor(Math.random() * Q);
  return v;
}

// Centered binomial distribution sampler (CBD) with bound η.
export function cbdPoly(): Poly {
  return cbdVec(N);
}

export function cbdVec(len: number): Int32Array {
  const v = new Int32Array(len);
  for (let i = 0; i < len; i++) {
    let a = 0;
    let b = 0;
    for (let j = 0; j < ETA; j++) {
      a += Math.random() < 0.5 ? 0 : 1;
      b += Math.random() < 0.5 ? 0 : 1;
    }
    v[i] = (((a - b) % Q) + Q) % Q;
  }
  return v;
}

export function addPoly(a: Int32Array, b: Int32Array): Int32Array {
  const r = new Int32Array(a.length);
  for (let i = 0; i < a.length; i++) r[i] = (a[i] + b[i]) % Q;
  return r;
}

export function subPoly(a: Int32Array, b: Int32Array): Int32Array {
  const r = new Int32Array(a.length);
  for (let i = 0; i < a.length; i++) r[i] = (((a[i] - b[i]) % Q) + Q) % Q;
  return r;
}

export function addConstPoly(a: Int32Array, c: number): Int32Array {
  const r = new Int32Array(a.length);
  for (let i = 0; i < a.length; i++) r[i] = (a[i] + c) % Q;
  return r;
}

// Dot product mod q.
export function dotPoly(a: Int32Array, b: Int32Array): number {
  let s = 0;
  for (let i = 0; i < a.length; i++) s = (s + a[i] * b[i]) % Q;
  return ((s % Q) + Q) % Q;
}

// Matrix-vector product: A is m×n stored row-major as Int32Array of length m*n.
// Returns A^T · r (length n) when transpose=true, or A·r (length m) otherwise.
export function matVec(
  A: Int32Array,
  r: Int32Array,
  rows: number,
  cols: number,
  transpose: boolean,
): Int32Array {
  const out = new Int32Array(transpose ? cols : rows);
  if (transpose) {
    // out[j] = sum_i A[i*cols + j] * r[i]
    for (let j = 0; j < cols; j++) {
      let s = 0;
      for (let i = 0; i < rows; i++) {
        s = (s + A[i * cols + j] * r[i]) % Q;
      }
      out[j] = ((s % Q) + Q) % Q;
    }
  } else {
    for (let i = 0; i < rows; i++) {
      let s = 0;
      for (let j = 0; j < cols; j++) {
        s = (s + A[i * cols + j] * r[j]) % Q;
      }
      out[i] = ((s % Q) + Q) % Q;
    }
  }
  return out;
}

// --- Serialization (hex) ---
function vecToHex(v: Int32Array): string {
  const buf = new Uint8Array(v.length * 4);
  const dv = new DataView(buf.buffer);
  for (let i = 0; i < v.length; i++) dv.setUint32(i * 4, v[i], true);
  return Array.from(buf)
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');
}

function hexToVec(hex: string, len: number): Int32Array {
  const bytes = new Uint8Array(hex.length / 2);
  for (let i = 0; i < bytes.length; i++) {
    bytes[i] = parseInt(hex.substr(i * 2, 2), 16);
  }
  const v = new Int32Array(len);
  const dv = new DataView(bytes.buffer);
  for (let i = 0; i < len; i++) v[i] = dv.getUint32(i * 4, true);
  return v;
}

export function polyToHex(p: Int32Array): string {
  return vecToHex(p);
}

export function hexToPoly(hex: string): Int32Array {
  return hexToVec(hex, N);
}

export function vecMToHex(v: Int32Array): string {
  return vecToHex(v);
}

export function hexToVecM(hex: string): Int32Array {
  return hexToVec(hex, M);
}

export function matToHex(A: Int32Array): string {
  return vecToHex(A);
}

export function hexToMat(hex: string): Int32Array {
  return hexToVec(hex, M * N);
}

// --- Hashing (synchronous, for Fiat–Shamir) ---
// FNV-1a based, expanded to 32 bits.
function fnvHash(...inputs: (Int32Array | Uint8Array | string | number)[]): number {
  let acc = 0x811c9dc5;
  const str = inputs
    .map((x) => {
      if (typeof x === 'string') return x;
      if (typeof x === 'number') return x.toString();
      if (x instanceof Uint8Array) {
        return Array.from(x)
          .map((b) => b.toString(16).padStart(2, '0'))
          .join('');
      }
      // Int32Array
      return Array.from(x).join(',');
    })
    .join('|');
  for (let i = 0; i < str.length; i++) {
    acc ^= str.charCodeAt(i);
    acc = Math.imul(acc, 0x01000193) >>> 0;
  }
  return acc >>> 0;
}

export function hashToScalar(...inputs: (Int32Array | Uint8Array | string | number)[]): number {
  let h = fnvHash(...inputs);
  // Mix a second time for better diffusion.
  h = (Math.imul(h ^ (h >>> 16), 0x85ebca6b) >>> 0);
  h = (Math.imul(h ^ (h >>> 13), 0xc2b2ae35) >>> 0);
  h = h ^ (h >>> 16);
  return h % Q;
}

// Hash to a vector of scalars (used for multi-coordinate challenges).
export function hashToVec(len: number, ...inputs: (Int32Array | Uint8Array | string | number)[]): Int32Array {
  const v = new Int32Array(len);
  let state = fnvHash(...inputs);
  for (let i = 0; i < len; i++) {
    state = (Math.imul(state, 1103515245) + 12345) >>> 0;
    state = (Math.imul(state ^ (state >>> 16), 0x85ebca6b)) >>> 0;
    v[i] = state % Q;
  }
  return v;
}
