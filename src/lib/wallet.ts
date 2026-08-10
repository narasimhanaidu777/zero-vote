// Per-election local wallet. Stores the voter's blinded token, the authority's
// blind signature, and the unblinded credential in localStorage so the voter
// can register in one session and cast a ballot in another.

import type { Credential, VoterSecret } from './blind';

interface WalletEntry {
  electionId: string;
  blinded: { commitment: string };
  secret: VoterSecret;
  boardRecord: { R: string; c: string; s: string } | null;
  credential: Credential | null;
  voted: boolean;
}

const KEY = 'zerovote.wallet';

function load(): Record<string, WalletEntry> {
  try {
    return JSON.parse(localStorage.getItem(KEY) || '{}');
  } catch {
    return {};
  }
}

function save(w: Record<string, WalletEntry>) {
  localStorage.setItem(KEY, JSON.stringify(w));
}

export function getEntry(electionId: string): WalletEntry | null {
  return load()[electionId] || null;
}

export function saveBlindedToken(
  electionId: string,
  blinded: { commitment: string },
  secret: VoterSecret,
) {
  const w = load();
  w[electionId] = {
    electionId,
    blinded,
    secret,
    boardRecord: null,
    credential: null,
    voted: false,
  };
  save(w);
}

export function saveBoardRecord(
  electionId: string,
  record: { R: string; c: string; s: string },
) {
  const w = load();
  if (!w[electionId]) return;
  w[electionId].boardRecord = record;
  save(w);
}

export function saveCredential(electionId: string, credential: Credential) {
  const w = load();
  if (!w[electionId]) return;
  w[electionId].credential = credential;
  save(w);
}

export function markVoted(electionId: string) {
  const w = load();
  if (!w[electionId]) return;
  w[electionId].voted = true;
  save(w);
}

export function clearEntry(electionId: string) {
  const w = load();
  delete w[electionId];
  save(w);
}
