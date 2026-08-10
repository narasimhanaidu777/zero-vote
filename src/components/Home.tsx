import { useEffect, useState } from 'react';
import {
  PlusCircle,
  ShieldCheck,
  KeyRound,
  Fingerprint,
  Vote,
  Lock,
  CheckCircle2,
  ArrowRight,
  Hash,
} from 'lucide-react';
import { listElections, type Election } from '../lib/supabase';

interface HomeProps {
  onOpenElection: (id: string) => void;
  onOpenCreate: () => void;
}

export function Home({ onOpenElection, onOpenCreate }: HomeProps) {
  const [elections, setElections] = useState<Election[] | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    listElections()
      .then(setElections)
      .catch((e) => setError(e.message));
  }, []);

  return (
    <div className="fade-in space-y-12">
      <Hero onOpenCreate={onOpenCreate} hasElections={(elections?.length ?? 0) > 0} />

      <section>
        <div className="flex items-center justify-between mb-5">
          <h2 className="text-xl font-semibold tracking-tight flex items-center gap-2">
            <Vote className="w-5 h-5 text-[var(--accent)]" />
            Active Elections
          </h2>
          <button
            onClick={onOpenCreate}
            className="btn-ghost rounded-lg px-3.5 py-2 text-sm flex items-center gap-1.5"
          >
            <PlusCircle className="w-4 h-4" />
            New Election
          </button>
        </div>

        {elections === null && !error && (
          <div className="grid sm:grid-cols-2 lg:grid-cols-3 gap-4">
            {[0, 1, 2].map((i) => (
              <div key={i} className="glass rounded-2xl h-44 shimmer" />
            ))}
          </div>
        )}
        {error && (
          <div className="glass rounded-2xl p-6 text-[var(--error)] text-sm">
            Failed to load elections: {error}
          </div>
        )}
        {elections && elections.length === 0 && (
          <div className="glass rounded-2xl p-10 text-center">
            <div className="w-12 h-12 mx-auto rounded-xl bg-[var(--panel-2)] flex items-center justify-center mb-3">
              <Vote className="w-6 h-6 text-[var(--text-faint)]" />
            </div>
            <p className="text-[var(--text-dim)] mb-4">
              No elections yet. Create the first one.
            </p>
            <button
              onClick={onOpenCreate}
              className="btn-primary rounded-lg px-4 py-2 text-sm inline-flex items-center gap-1.5"
            >
              <PlusCircle className="w-4 h-4" />
              Create Election
            </button>
          </div>
        )}
        {elections && elections.length > 0 && (
          <div className="grid sm:grid-cols-2 lg:grid-cols-3 gap-4">
            {elections.map((e) => (
              <ElectionCard key={e.id} election={e} onOpen={() => onOpenElection(e.id)} />
            ))}
          </div>
        )}
      </section>

      <Features />
    </div>
  );
}

function Hero({
  onOpenCreate,
  hasElections,
}: {
  onOpenCreate: () => void;
  hasElections: boolean;
}) {
  return (
    <section className="relative overflow-hidden glass rounded-3xl p-8 sm:p-12">
      <div className="absolute -top-20 -right-20 w-72 h-72 rounded-full bg-emerald-400/10 blur-3xl" />
      <div className="absolute -bottom-24 -left-10 w-72 h-72 rounded-full bg-cyan-400/10 blur-3xl" />
      <div className="relative max-w-3xl">
        <div className="chip mb-5">
          <ShieldCheck className="w-3 h-3 text-[var(--accent)]" />
          Quantum-Resistant · End-to-End Encrypted
        </div>
        <h1 className="text-4xl sm:text-5xl font-bold tracking-tight leading-[1.05]">
          Vote anonymously.
          <br />
          <span className="bg-gradient-to-r from-cyan-300 via-emerald-300 to-cyan-300 bg-clip-text text-transparent">
            Tally homomorphically.
          </span>
        </h1>
        <p className="mt-5 text-[var(--text-dim)] text-lg leading-relaxed max-w-2xl">
          ZeroVote encrypts every ballot with a Learning-With-Errors public key
          before it ever leaves your browser. Ciphertexts add up without
          decrypting — so the tally is computed without anyone seeing your
          vote. A blind-signature credential proves you're registered without
          revealing who you are.
        </p>
        <div className="mt-7 flex flex-wrap gap-3">
          <button
            onClick={onOpenCreate}
            className="btn-primary rounded-xl px-5 py-3 text-sm inline-flex items-center gap-2"
          >
            <PlusCircle className="w-4 h-4" />
            Create an Election
          </button>
          {hasElections && (
            <a
              href="#elections"
              onClick={(e) => e.preventDefault()}
              className="btn-ghost rounded-xl px-5 py-3 text-sm inline-flex items-center gap-2"
            >
              Browse Elections
              <ArrowRight className="w-4 h-4" />
            </a>
          )}
        </div>
        <div className="mt-8 grid grid-cols-2 sm:grid-cols-4 gap-3 text-xs">
          <Stat label="Modulus" value="q = 65537" />
          <Stat label="Secret dim" value="n = 8" />
          <Stat label="Samples" value="m = 32" />
          <Stat label="Credential" value="Blind Schnorr" />
        </div>
      </div>
    </section>
  );
}

function Stat({ label, value }: { label: string; value: string }) {
  return (
    <div className="glass-soft rounded-xl px-3 py-2.5">
      <div className="text-[10px] uppercase tracking-[0.14em] text-[var(--text-faint)]">
        {label}
      </div>
      <div className="font-mono text-[var(--accent-2)] mt-0.5">{value}</div>
    </div>
  );
}

function ElectionCard({
  election,
  onOpen,
}: {
  election: Election;
  onOpen: () => void;
}) {
  const status = election.status;
  const chipClass =
    status === 'open' ? 'chip-open' : status === 'closed' ? 'chip-closed' : 'chip-tallied';
  return (
    <button
      onClick={onOpen}
      className="glass card-hover rounded-2xl p-5 text-left flex flex-col gap-4"
    >
      <div className="flex items-start justify-between gap-3">
        <h3 className="font-semibold text-lg leading-tight tracking-tight line-clamp-2">
          {election.title}
        </h3>
        <span className={`chip ${chipClass} shrink-0`}>{status}</span>
      </div>
      {election.description && (
        <p className="text-sm text-[var(--text-dim)] line-clamp-2 leading-relaxed">
          {election.description}
        </p>
      )}
      <div className="flex items-center gap-3 text-xs text-[var(--text-faint)]">
        <span className="flex items-center gap-1.5">
          <Hash className="w-3 h-3" />
          {election.options.length} options
        </span>
        <span className="font-mono truncate">
          {election.id.slice(0, 8)}
        </span>
      </div>
      <div className="flex items-center justify-between pt-2 border-t border-[var(--border-soft)]">
        <span className="text-xs text-[var(--text-faint)]">
          {new Date(election.created_at).toLocaleDateString()}
        </span>
        <span className="text-[var(--accent-2)] text-xs flex items-center gap-1">
          Open <ArrowRight className="w-3.5 h-3.5" />
        </span>
      </div>
    </button>
  );
}

function Features() {
  const items = [
    {
      icon: KeyRound,
      title: 'LWE Public-Key Encryption',
      body: 'Each election generates a matrix-LWE keypair (Regev 2005, the foundation of Kyber/ML-KEM). Ballots are encrypted in-browser; the secret key never touches the network during voting.',
    },
    {
      icon: Lock,
      title: 'Verified Tally',
      body: 'Every ballot carries a NIZK proof that it encrypts 0 or 1. At close, all proofs are checked and each ballot is decrypted and summed — no ballot stuffing, no individual vote exposure during voting.',
    },
    {
      icon: Fingerprint,
      title: 'Blind-Signature Credentials',
      body: 'Register with a blinded token; the authority signs without seeing it. Unblind to get a credential you can spend once, anonymously.',
    },
    {
      icon: CheckCircle2,
      title: 'NIZK Ballot Validity',
      body: 'A Fiat–Shamir Chaum–Pedersen proof convinces the bulletin board each ciphertext encrypts 0 or 1 — no ballot stuffing.',
    },
  ];
  return (
    <section className="grid sm:grid-cols-2 lg:grid-cols-4 gap-4">
      {items.map((it) => (
        <div key={it.title} className="glass rounded-2xl p-5">
          <div className="w-10 h-10 rounded-xl bg-[var(--panel-2)] border border-[var(--border)] flex items-center justify-center mb-3">
            <it.icon className="w-5 h-5 text-[var(--accent)]" />
          </div>
          <h3 className="font-semibold mb-1.5">{it.title}</h3>
          <p className="text-sm text-[var(--text-dim)] leading-relaxed">{it.body}</p>
        </div>
      ))}
    </section>
  );
}

// (footer of file)
