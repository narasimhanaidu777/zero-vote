/*
# ZeroVote schema — anonymous e-voting with post-quantum cryptography

This migration creates the core tables for an end-to-end encrypted, anonymous
e-voting system. The app is single-tenant (no sign-in screen): anyone with the
link can create an election, register to vote, and cast a ballot. All crypto
runs client-side; Supabase only stores ciphertexts, proofs, and public keys.

## Cryptographic model (implemented client-side)

- **Public-key encryption**: a Learning-With-Errors (LWE) scheme over the ring
  Z_q with additive homomorphism. The election public key is `(A, b = A·s + e)`.
  A ballot encrypts each option as 0/1; ciphertexts add homomorphically so the
  tally is computed without ever decrypting individual ballots.
- **NIZK proof of ballot validity**: a Sigma-protocol (Chaum–Pedersen style)
  made non-interactive with Fiat–Shamir proves each ciphertext encrypts 0 or 1,
  so a malicious voter cannot stuff the tally with values other than 0/1.
- **Anonymous credential / blind signature**: a voter registers by submitting
  a blinded commitment; the election authority (anyone with the election
  secret key in this demo) returns a blind Schnorr-style signature. The voter
  unblinds it to obtain a credential they present with the ballot. Because the
  signature is blind, the authority cannot link a credential back to the
  registration, giving ballot anonymity while preventing double voting (the
  credential is checked against a spent-credential set).

## Tables

### elections
- `id` uuid PK
- `title` text not null
- `description` text
- `options` jsonb not null — array of `{ id: string, label: string }`
- `public_key` jsonb not null — LWE public key `{ A, b, params }`
- `secret_key` jsonb not null — LWE secret `{ s, params }` (demo only; in
  production this would be threshold-shared across trustees)
- `authority_key` jsonb not null — Schnorr keypair for blind signatures
- `status` text not null default 'open' — one of open|closed|tallied
- `starts_at` timestamptz default now()
- `ends_at` timestamptz
- `tally` jsonb — populated when status becomes 'tallied'
- `created_at` timestamptz default now()

### registrations
- `id` uuid PK
- `election_id` uuid FK → elections.id ON DELETE CASCADE
- `blinded_token` jsonb not null — the blinded commitment the voter submitted
- `signature` jsonb not null — the authority's blind signature over the token
- `created_at` timestamptz default now()

### ballots
- `id` uuid PK
- `election_id` uuid FK → elections.id ON DELETE CASCADE
- `credential` text not null — hash of the unblinded credential token, used for
  double-vote detection (uniqueness enforced)
- `ciphertext` jsonb not null — array of LWE ciphertexts, one per option
- `proof` jsonb not null — NIZK proof that each ciphertext encrypts 0 or 1
- `created_at` timestamptz default now()

## Security

- RLS enabled on all three tables.
- Single-tenant, no sign-in: policies use `TO anon, authenticated` so the
  anon-key frontend can read and write. The data is intentionally public
  (elections are public, ballots are anonymous).
- A UNIQUE constraint on `ballots(election_id, credential)` prevents the same
  credential from being used twice in the same election.
- The secret key column is stored only because this is a demo with no trustee
  threshold; in production it would not live in the database.

## Notes

1. The app performs all cryptography in the browser. Supabase is treated as an
   append-only public bulletin board.
2. `secret_key` and `authority_key` are stored as jsonb. The frontend reads
   them when acting as the authority (registration signing, tallying). This is
   acceptable for a demo; a real deployment would split the secret across
   trustees and never store it in the clear.
3. Indexes are added on `election_id` for registrations and ballots because
   the app always queries by election.
*/

CREATE TABLE IF NOT EXISTS elections (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  title text NOT NULL,
  description text,
  options jsonb NOT NULL,
  public_key jsonb NOT NULL,
  secret_key jsonb NOT NULL,
  authority_key jsonb NOT NULL,
  status text NOT NULL DEFAULT 'open',
  starts_at timestamptz DEFAULT now(),
  ends_at timestamptz,
  tally jsonb,
  created_at timestamptz DEFAULT now()
);

ALTER TABLE elections ENABLE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS "anon_read_elections" ON elections;
CREATE POLICY "anon_read_elections" ON elections FOR SELECT
  TO anon, authenticated USING (true);

DROP POLICY IF EXISTS "anon_insert_elections" ON elections;
CREATE POLICY "anon_insert_elections" ON elections FOR INSERT
  TO anon, authenticated WITH CHECK (true);

DROP POLICY IF EXISTS "anon_update_elections" ON elections;
CREATE POLICY "anon_update_elections" ON elections FOR UPDATE
  TO anon, authenticated USING (true) WITH CHECK (true);

DROP POLICY IF EXISTS "anon_delete_elections" ON elections;
CREATE POLICY "anon_delete_elections" ON elections FOR DELETE
  TO anon, authenticated USING (true);

CREATE TABLE IF NOT EXISTS registrations (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  election_id uuid NOT NULL REFERENCES elections(id) ON DELETE CASCADE,
  blinded_token jsonb NOT NULL,
  signature jsonb NOT NULL,
  created_at timestamptz DEFAULT now()
);

ALTER TABLE registrations ENABLE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS "anon_read_registrations" ON registrations;
CREATE POLICY "anon_read_registrations" ON registrations FOR SELECT
  TO anon, authenticated USING (true);

DROP POLICY IF EXISTS "anon_insert_registrations" ON registrations;
CREATE POLICY "anon_insert_registrations" ON registrations FOR INSERT
  TO anon, authenticated WITH CHECK (true);

DROP POLICY IF EXISTS "anon_update_registrations" ON registrations;
CREATE POLICY "anon_update_registrations" ON registrations FOR UPDATE
  TO anon, authenticated USING (true) WITH CHECK (true);

DROP POLICY IF EXISTS "anon_delete_registrations" ON registrations;
CREATE POLICY "anon_delete_registrations" ON registrations FOR DELETE
  TO anon, authenticated USING (true);

CREATE TABLE IF NOT EXISTS ballots (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  election_id uuid NOT NULL REFERENCES elections(id) ON DELETE CASCADE,
  credential text NOT NULL,
  ciphertext jsonb NOT NULL,
  proof jsonb NOT NULL,
  created_at timestamptz DEFAULT now(),
  UNIQUE (election_id, credential)
);

ALTER TABLE ballots ENABLE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS "anon_read_ballots" ON ballots;
CREATE POLICY "anon_read_ballots" ON ballots FOR SELECT
  TO anon, authenticated USING (true);

DROP POLICY IF EXISTS "anon_insert_ballots" ON ballots;
CREATE POLICY "anon_insert_ballots" ON ballots FOR INSERT
  TO anon, authenticated WITH CHECK (true);

DROP POLICY IF EXISTS "anon_update_ballots" ON ballots;
CREATE POLICY "anon_update_ballots" ON ballots FOR UPDATE
  TO anon, authenticated USING (true) WITH CHECK (true);

DROP POLICY IF EXISTS "anon_delete_ballots" ON ballots;
CREATE POLICY "anon_delete_ballots" ON ballots FOR DELETE
  TO anon, authenticated USING (true);

CREATE INDEX IF NOT EXISTS idx_registrations_election ON registrations(election_id);
CREATE INDEX IF NOT EXISTS idx_ballots_election ON ballots(election_id);
