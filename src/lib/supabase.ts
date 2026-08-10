import { createClient } from '@supabase/supabase-js';

const url = import.meta.env.VITE_SUPABASE_URL as string;
const anonKey = import.meta.env.VITE_SUPABASE_ANON_KEY as string;

export const supabase = createClient(url, anonKey, {
  auth: { persistSession: false },
});

export interface Election {
  id: string;
  title: string;
  description: string | null;
  options: { id: string; label: string }[];
  public_key: {
    A: string;
    b: string;
    params: { q: number; n: number; m: number; eta: number };
  };
  secret_key: { s: string; params: { q: number; n: number; m: number; eta: number } };
  authority_key: { x: string; y: string };
  status: 'open' | 'closed' | 'tallied';
  starts_at: string;
  ends_at: string | null;
  tally: { counts: number[]; total: number } | null;
  created_at: string;
}

export interface Registration {
  id: string;
  election_id: string;
  blinded_token: { commitment: string };
  signature: { R: string; c: string; s: string };
  created_at: string;
}

export interface Ballot {
  id: string;
  election_id: string;
  credential: string;
  ciphertext: { u: string; v: string }[];
  proof: ValidityProof[];
  created_at: string;
}

export interface ValidityProof {
  Ru0: string;
  Rv0: string;
  Ru1: string;
  Rv1: string;
  c0: number;
  c1: number;
  z0: string;
  z1: string;
}

export async function listElections(): Promise<Election[]> {
  const { data, error } = await supabase
    .from('elections')
    .select('*')
    .order('created_at', { ascending: false });
  if (error) throw error;
  return data as Election[];
}

export async function getElection(id: string): Promise<Election | null> {
  const { data, error } = await supabase
    .from('elections')
    .select('*')
    .eq('id', id)
    .maybeSingle();
  if (error) throw error;
  return data as Election | null;
}

export async function createElection(
  payload: Omit<Election, 'id' | 'created_at' | 'status' | 'starts_at' | 'tally'>,
): Promise<Election> {
  const { data, error } = await supabase
    .from('elections')
    .insert({
      ...payload,
      status: 'open',
    })
    .select()
    .single();
  if (error) throw error;
  return data as Election;
}

export async function updateElection(
  id: string,
  patch: Partial<Election>,
): Promise<void> {
  const { error } = await supabase.from('elections').update(patch).eq('id', id);
  if (error) throw error;
}

export async function listRegistrations(electionId: string): Promise<Registration[]> {
  const { data, error } = await supabase
    .from('registrations')
    .select('*')
    .eq('election_id', electionId)
    .order('created_at', { ascending: true });
  if (error) throw error;
  return data as Registration[];
}

export async function submitRegistration(
  electionId: string,
  blindedToken: Registration['blinded_token'],
  signature: Registration['signature'],
): Promise<void> {
  const { error } = await supabase.from('registrations').insert({
    election_id: electionId,
    blinded_token: blindedToken,
    signature,
  });
  if (error) throw error;
}

export async function listBallots(electionId: string): Promise<Ballot[]> {
  const { data, error } = await supabase
    .from('ballots')
    .select('*')
    .eq('election_id', electionId)
    .order('created_at', { ascending: true });
  if (error) throw error;
  return data as Ballot[];
}

export async function submitBallot(
  electionId: string,
  credential: string,
  ciphertext: Ballot['ciphertext'],
  proof: Ballot['proof'],
): Promise<void> {
  const { error } = await supabase.from('ballots').insert({
    election_id: electionId,
    credential,
    ciphertext,
    proof,
  });
  if (error) throw error;
}
