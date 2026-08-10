import { useCallback, useEffect, useMemo, useState } from 'react';
import {
  ArrowLeft,
  ShieldCheck,
  KeyRound,
  Fingerprint,
  Vote,
  CheckCircle2,
  Lock,
  Unlock,
  Loader2,
  AlertTriangle,
  Hash,
  Calendar,
  Users,
  FileCheck2,
  Sparkles,
  Copy,
  Check,
} from 'lucide-react';
import {
  getElection,
  listBallots,
  listRegistrations,
  submitBallot,
  submitRegistration,
  updateElection,
  supabase,
  type Election,
  type Ballot,
  type Registration,
} from '../lib/supabase';
import {
  encryptBallot,
  verifyBallot,
  tallyBallots,
  type Ciphertext,
} from '../lib/lwe';
import {
  createBlindedToken,
  blindSignAndUnblind,
  verifyCredential,
  credentialHash,
  type AuthorityKey,
  type Credential,
} from '../lib/blind';
import {
  getEntry,
  saveBlindedToken,
  saveBoardRecord,
  saveCredential,
  markVoted,
  clearEntry,
} from '../lib/wallet';

interface Props {
  electionId: string;
  onBack: () => void;
}

type Phase = 'register' | 'vote' | 'submitted' | 'results';

export function ElectionDetail({ electionId, onBack }: Props) {
  const [election, setElection] = useState<Election | null>(null);
  const [ballots, setBallots] = useState<Ballot[]>([]);
  const [registrations, setRegistrations] = useState<Registration[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState<string | null>(null);
  const [selected, setSelected] = useState<number | null>(null);
  const [txHash, setTxHash] = useState<string | null>(null);
  const [tally, setTally] = useState<{ counts: number[]; total: number } | null>(null);

  const wallet = useMemo(() => getEntry(electionId), [electionId, txHash, busy]);

  const refresh = useCallback(async () => {
    const [e, b, r] = await Promise.all([
      getElection(electionId),
      listBallots(electionId),
      listRegistrations(electionId),
    ]);
    setElection(e);
    setBallots(b);
    setRegistrations(r);
  }, [electionId]);

  useEffect(() => {
    setLoading(true);
    refresh()
      .catch((err) => setError(err.message))
      .finally(() => setLoading(false));
  }, [refresh]);

  if (loading) {
    return (
      <div className="fade-in max-w-4xl mx-auto">
        <div className="glass rounded-3xl h-96 shimmer" />
      </div>
    );
  }
  if (error || !election) {
    return (
      <div className="fade-in max-w-3xl mx-auto">
        <button
          onClick={onBack}
          className="text-sm text-[var(--text-faint)] hover:text-[var(--text)] flex items-center gap-1.5 mb-5"
        >
          <ArrowLeft className="w-4 h-4" />
          Back
        </button>
        <div className="glass rounded-2xl p-8 text-[var(--error)] flex items-start gap-3">
          <AlertTriangle className="w-5 h-5 mt-0.5 shrink-0" />
          <div>
            <div className="font-semibold mb-1">Couldn't load election</div>
            <div className="text-sm opacity-90">{error || 'Not found.'}</div>
          </div>
        </div>
      </div>
    );
  }

  const status = election.status;
  const chipClass =
    status === 'open'
      ? 'chip-open'
      : status === 'closed'
      ? 'chip-closed'
      : 'chip-tallied';

  const phase: Phase = (() => {
    if (status === 'tallied') return 'results';
    if (wallet?.voted) return 'submitted';
    if (wallet?.credential) return 'vote';
    return 'register';
  })();

  async function handleRegister() {
    if (!election) return;
    setBusy('register');
    setError(null);
    try {
      const { blinded, secret } = createBlindedToken();
      saveBlindedToken(electionId, blinded, secret);
      // Submit the blinded token to the bulletin board (placeholder signature).
      await submitRegistration(electionId, blinded, { R: '0', c: '0', s: '0' });
      // Authority (anyone with the authority key — demo) runs the 2-move
      // blind-signature protocol. In production the authority would be a
      // separate service holding x privately.
      const auth: AuthorityKey = election.authority_key;
      const { boardRecord, credential } = blindSignAndUnblind(auth, blinded, secret);
      saveBoardRecord(electionId, boardRecord);
      saveCredential(electionId, credential);
      // Update the registration row with the real signature.
      const regs = await listRegistrations(electionId);
      const reg = regs[regs.length - 1];
      await supabase
        .from('registrations')
        .update({ signature: boardRecord })
        .eq('id', reg.id);
      setTxHash(credential.commitment.slice(0, 16));
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(null);
    }
  }

  async function handleVote() {
    if (!election || selected === null || !wallet?.credential) return;
    setBusy('vote');
    setError(null);
    try {
      const cred: Credential = wallet.credential;
      // Verify our own credential before submitting.
      if (!verifyCredential(election.authority_key, cred)) {
        throw new Error('Credential failed self-verification.');
      }
      // Build the ballot bits.
      const bits = election.options.map((_, i) =>
        i === selected ? (1 as 0 | 1) : (0 as 0 | 1),
      );
      const { ciphertexts, proofs } = encryptBallot(election.public_key, bits);
      // Self-verify the NIZK proofs.
      if (!verifyBallot(election.public_key, ciphertexts, proofs)) {
        throw new Error('Ballot proof failed self-verification.');
      }
      const credHash = credentialHash(cred);
      await submitBallot(electionId, credHash, ciphertexts, proofs);
      markVoted(electionId);
      setTxHash(credHash.slice(0, 16));
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(null);
    }
  }

  async function handleTally() {
    if (!election) return;
    setBusy('tally');
    setError(null);
    try {
      // Verify every ballot's NIZK proof before tallying.
      const validBallots: Ciphertext[][] = [];
      for (const b of ballots) {
        if (!verifyBallot(election.public_key, b.ciphertext, b.proof)) {
          throw new Error(`Ballot ${b.id} failed proof verification.`);
        }
        validBallots.push(b.ciphertext);
      }
      const counts = tallyBallots(election.secret_key, validBallots);
      const total = counts.reduce((a, b) => a + b, 0);
      setTally({ counts, total });
      await updateElection(electionId, {
        status: 'tallied',
        tally: { counts, total },
      });
      await refresh();
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(null);
    }
  }

  async function handleClose() {
    if (!election) return;
    setBusy('close');
    try {
      await updateElection(electionId, { status: 'closed' });
      await refresh();
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(null);
    }
  }

  async function handleReopen() {
    if (!election) return;
    setBusy('reopen');
    try {
      await updateElection(electionId, { status: 'open', tally: null });
      setTally(null);
      await refresh();
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(null);
    }
  }

  function handleResetWallet() {
    clearEntry(electionId);
    setTxHash(null);
  }

  const tallyData = tally || election.tally;

  return (
    <div className="fade-in max-w-5xl mx-auto space-y-6">
      <button
        onClick={onBack}
        className="text-sm text-[var(--text-faint)] hover:text-[var(--text)] flex items-center gap-1.5"
      >
        <ArrowLeft className="w-4 h-4" />
        All elections
      </button>

      <header className="glass rounded-3xl p-7 sm:p-9">
        <div className="flex items-start justify-between gap-4 flex-wrap">
          <div className="max-w-2xl">
            <div className="flex items-center gap-2 mb-3">
              <span className={`chip ${chipClass}`}>{status}</span>
              <span className="chip">
                <Hash className="w-3 h-3" />
                {election.id.slice(0, 8)}
              </span>
            </div>
            <h1 className="text-3xl font-bold tracking-tight leading-tight">
              {election.title}
            </h1>
            {election.description && (
              <p className="mt-2 text-[var(--text-dim)] leading-relaxed">
                {election.description}
              </p>
            )}
          </div>
          <div className="grid grid-cols-3 gap-2 text-xs">
            <Meta icon={Calendar} label="Created" value={new Date(election.created_at).toLocaleDateString()} />
            <Meta icon={Users} label="Registered" value={`${registrations.length}`} />
            <Meta icon={FileCheck2} label="Ballots" value={`${ballots.length}`} />
          </div>
        </div>
      </header>

      <div className="grid lg:grid-cols-3 gap-6">
        <div className="lg:col-span-2 space-y-6">
          {error && (
            <div className="glass rounded-2xl p-4 text-sm text-[var(--error)] flex items-start gap-2">
              <AlertTriangle className="w-4 h-4 mt-0.5 shrink-0" />
              <span>{error}</span>
            </div>
          )}

          {phase === 'register' && status === 'open' && (
            <RegisterPanel onRegister={handleRegister} busy={busy === 'register'} />
          )}
          {phase === 'vote' && status === 'open' && (
            <VotePanel
              election={election}
              selected={selected}
              onSelect={setSelected}
              onVote={handleVote}
              busy={busy === 'vote'}
            />
          )}
          {phase === 'submitted' && (
            <SubmittedPanel txHash={txHash} onReset={handleResetWallet} />
          )}
          {phase === 'results' && (
            <ResultsPanel
              election={election}
              tally={tallyData}
              ballots={ballots}
            />
          )}
          {(status === 'closed' || status === 'tallied') && phase !== 'results' && (
            <ClosedPanel
              status={status}
              onTally={handleTally}
              onReopen={handleReopen}
              busy={busy === 'tally' || busy === 'reopen'}
              ballots={ballots.length}
            />
          )}
          {status === 'open' && phase === 'submitted' && (
            <ClosedPanel
              status={status}
              onClose={handleClose}
              busy={busy === 'close'}
              ballots={ballots.length}
            />
          )}
        </div>

        <aside className="space-y-4">
          <PublicKeyCard election={election} />
          <ProgressCard
            phase={phase}
            registered={registrations.length > 0}
            hasCredential={!!wallet?.credential}
            voted={!!wallet?.voted}
          />
        </aside>
      </div>

      <BulletinBoard ballots={ballots} />
    </div>
  );
}

function Meta({
  icon: Icon,
  label,
  value,
}: {
  icon: React.ComponentType<{ className?: string }>;
  label: string;
  value: string;
}) {
  return (
    <div className="glass-soft rounded-xl px-3 py-2.5 min-w-[88px]">
      <div className="text-[10px] uppercase tracking-[0.14em] text-[var(--text-faint)] flex items-center gap-1">
        <Icon className="w-3 h-3" />
        {label}
      </div>
      <div className="font-mono text-[var(--text)] mt-0.5">{value}</div>
    </div>
  );
}

function RegisterPanel({
  onRegister,
  busy,
}: {
  onRegister: () => void;
  busy: boolean;
}) {
  return (
    <div className="glass rounded-2xl p-6 fade-in">
      <div className="flex items-center gap-2 mb-3">
        <div className="w-9 h-9 rounded-xl bg-[var(--panel-2)] border border-[var(--border)] flex items-center justify-center">
          <Fingerprint className="w-4.5 h-4.5 text-[var(--accent)]" />
        </div>
        <div>
          <h2 className="font-semibold">Step 1 · Register anonymously</h2>
          <p className="text-xs text-[var(--text-faint)]">
            Get a blind-signed credential
          </p>
        </div>
      </div>
      <p className="text-sm text-[var(--text-dim)] leading-relaxed mb-4">
        Your browser generates a random token and blinds it. The election
        authority signs the blinded token without seeing it. You unblind the
        signature to get a credential you can spend once — and the authority
        cannot link it back to this registration.
      </p>
      <button
        onClick={onRegister}
        disabled={busy}
        className="btn-primary rounded-lg px-4 py-2.5 text-sm inline-flex items-center gap-2"
      >
        {busy ? (
          <>
            <Loader2 className="w-4 h-4 animate-spin" />
            Issuing credential…
          </>
        ) : (
          <>
            <Fingerprint className="w-4 h-4" />
            Register & get credential
          </>
        )}
      </button>
    </div>
  );
}

function VotePanel({
  election,
  selected,
  onSelect,
  onVote,
  busy,
}: {
  election: Election;
  selected: number | null;
  onSelect: (i: number) => void;
  onVote: () => void;
  busy: boolean;
}) {
  return (
    <div className="glass rounded-2xl p-6 fade-in">
      <div className="flex items-center gap-2 mb-4">
        <div className="w-9 h-9 rounded-xl bg-[var(--panel-2)] border border-[var(--border)] flex items-center justify-center">
          <Vote className="w-4.5 h-4.5 text-[var(--accent)]" />
        </div>
        <div>
          <h2 className="font-semibold">Step 2 · Cast your encrypted ballot</h2>
          <p className="text-xs text-[var(--text-faint)]">
            Select one option. Your choice is encrypted before it leaves this device.
          </p>
        </div>
      </div>
      <div className="space-y-2.5">
        {election.options.map((opt, i) => {
          const active = selected === i;
          return (
            <button
              key={opt.id}
              onClick={() => onSelect(i)}
              className={`w-full text-left rounded-xl px-4 py-3.5 border transition-all flex items-center gap-3 ${
                active
                  ? 'border-[var(--accent)] bg-[rgba(74,222,128,0.08)]'
                  : 'border-[var(--border)] bg-[rgba(8,14,28,0.4)] hover:border-[rgba(34,211,238,0.4)]'
              }`}
            >
              <div
                className={`w-5 h-5 rounded-full border-2 flex items-center justify-center shrink-0 transition ${
                  active
                    ? 'border-[var(--accent)]'
                    : 'border-[var(--text-faint)]'
                }`}
              >
                {active && (
                  <div className="w-2.5 h-2.5 rounded-full bg-[var(--accent)]" />
                )}
              </div>
              <span className="font-medium">{opt.label}</span>
            </button>
          );
        })}
      </div>
      <div className="mt-5 flex items-center justify-between gap-3">
        <p className="text-xs text-[var(--text-faint)] flex items-center gap-1.5">
          <Lock className="w-3.5 h-3.5" />
          Encrypted with matrix-LWE · NIZK-proven
        </p>
        <button
          onClick={onVote}
          disabled={selected === null || busy}
          className="btn-primary rounded-lg px-5 py-2.5 text-sm inline-flex items-center gap-2"
        >
          {busy ? (
            <>
              <Loader2 className="w-4 h-4 animate-spin" />
              Encrypting & submitting…
            </>
          ) : (
            <>
              <ShieldCheck className="w-4 h-4" />
              Submit ballot
            </>
          )}
        </button>
      </div>
    </div>
  );
}

function SubmittedPanel({
  txHash,
  onReset,
}: {
  txHash: string | null;
  onReset: () => void;
}) {
  return (
    <div className="glass rounded-2xl p-7 fade-in text-center">
      <div className="w-14 h-14 mx-auto rounded-2xl bg-gradient-to-br from-emerald-400 to-cyan-400 flex items-center justify-center mb-4">
        <CheckCircle2 className="w-7 h-7 text-[#04101a]" strokeWidth={2.5} />
      </div>
      <h2 className="text-xl font-semibold mb-1.5">Ballot submitted</h2>
      <p className="text-sm text-[var(--text-dim)] max-w-md mx-auto">
        Your encrypted ballot is on the public bulletin board. It will be
        homomorphically summed with all others when the election is tallied —
        no one will ever see your individual vote.
      </p>
      {txHash && (
        <div className="mt-4 inline-flex items-center gap-2 glass-soft rounded-lg px-3 py-2 font-mono text-xs text-[var(--accent-2)]">
          <Hash className="w-3 h-3" />
          {txHash}…
        </div>
      )}
      <div className="mt-5">
        <button
          onClick={onReset}
          className="text-xs text-[var(--text-faint)] hover:text-[var(--text)] underline underline-offset-4"
        >
          Clear local wallet for this election
        </button>
      </div>
    </div>
  );
}

function ClosedPanel({
  status,
  onTally,
  onClose,
  onReopen,
  busy,
  ballots,
}: {
  status: 'open' | 'closed' | 'tallied';
  onTally?: () => void;
  onClose?: () => void;
  onReopen?: () => void;
  busy: boolean;
  ballots: number;
}) {
  return (
    <div className="glass rounded-2xl p-6 fade-in">
      <div className="flex items-center gap-2 mb-3">
        <div className="w-9 h-9 rounded-xl bg-[var(--panel-2)] border border-[var(--border)] flex items-center justify-center">
          {status === 'open' ? (
            <Unlock className="w-4.5 h-4.5 text-[var(--warn)]" />
          ) : (
            <Lock className="w-4.5 h-4.5 text-[var(--accent-2)]" />
          )}
        </div>
        <div>
          <h2 className="font-semibold">
            {status === 'open'
              ? 'Close voting'
              : status === 'closed'
              ? 'Tally the election'
              : 'Election tallied'}
          </h2>
          <p className="text-xs text-[var(--text-faint)]">
            {ballots} encrypted {ballots === 1 ? 'ballot' : 'ballots'} on the board
          </p>
        </div>
      </div>
      {status === 'open' && onClose && (
        <>
          <p className="text-sm text-[var(--text-dim)] mb-4">
            Closing the election freezes the bulletin board. After that, anyone
            can trigger the homomorphic tally.
          </p>
          <button
            onClick={onClose}
            disabled={busy}
            className="btn-ghost rounded-lg px-4 py-2.5 text-sm inline-flex items-center gap-2"
          >
            {busy ? (
              <Loader2 className="w-4 h-4 animate-spin" />
            ) : (
              <Lock className="w-4 h-4" />
            )}
            Close voting
          </button>
        </>
      )}
      {status === 'closed' && onTally && (
        <>
          <p className="text-sm text-[var(--text-dim)] mb-4">
            The bulletin board is frozen. Run the tally: verify every NIZK
            proof, then decrypt each ballot and sum the bits per option.
          </p>
          <button
            onClick={onTally}
            disabled={busy}
            className="btn-primary rounded-lg px-5 py-2.5 text-sm inline-flex items-center gap-2"
          >
            {busy ? (
              <>
                <Loader2 className="w-4 h-4 animate-spin" />
                Verifying & decrypting…
              </>
            ) : (
              <>
                <Sparkles className="w-4 h-4" />
                Tally & decrypt
              </>
            )}
          </button>
        </>
      )}
      {status === 'tallied' && onReopen && (
        <>
          <p className="text-sm text-[var(--text-dim)] mb-4">
            The election has been tallied. Reopen to allow more ballots (this
            clears the tally).
          </p>
          <button
            onClick={onReopen}
            disabled={busy}
            className="btn-ghost rounded-lg px-4 py-2.5 text-sm inline-flex items-center gap-2"
          >
            {busy ? <Loader2 className="w-4 h-4 animate-spin" /> : <Unlock className="w-4 h-4" />}
            Reopen election
          </button>
        </>
      )}
    </div>
  );
}

function ResultsPanel({
  election,
  tally,
  ballots,
}: {
  election: Election;
  tally: { counts: number[]; total: number } | null;
  ballots: Ballot[];
}) {
  if (!tally) {
    return (
      <div className="glass rounded-2xl p-6 text-sm text-[var(--text-dim)]">
        No tally available.
      </div>
    );
  }
  const max = Math.max(1, ...tally.counts);
  const winnerIdx = tally.counts.indexOf(Math.max(...tally.counts));
  const winner = election.options[winnerIdx];
  return (
    <div className="glass rounded-2xl p-6 fade-in">
      <div className="flex items-center gap-2 mb-5">
        <div className="w-9 h-9 rounded-xl bg-gradient-to-br from-cyan-400 to-emerald-400 flex items-center justify-center">
          <Sparkles className="w-4.5 h-4.5 text-[#04101a]" />
        </div>
        <div>
          <h2 className="font-semibold">Results</h2>
          <p className="text-xs text-[var(--text-faint)]">
            {tally.total} valid {tally.total === 1 ? 'vote' : 'votes'} ·{' '}
            {ballots.length} ballots on the board
          </p>
        </div>
      </div>
      {winner && tally.total > 0 && (
        <div className="glass-soft rounded-xl p-3 mb-5 flex items-center gap-3">
          <div className="w-8 h-8 rounded-lg bg-[rgba(74,222,128,0.15)] border border-[rgba(74,222,128,0.35)] flex items-center justify-center">
            <CheckCircle2 className="w-4 h-4 text-[var(--accent)]" />
          </div>
          <div>
            <div className="text-xs text-[var(--text-faint)] uppercase tracking-wider">
              Winner
            </div>
            <div className="font-semibold">{winner.label}</div>
          </div>
        </div>
      )}
      <div className="space-y-3">
        {election.options.map((opt, i) => {
          const count = tally.counts[i] ?? 0;
          const pct = tally.total > 0 ? (count / tally.total) * 100 : 0;
          const widthPct = (count / max) * 100;
          return (
            <div key={opt.id}>
              <div className="flex items-center justify-between text-sm mb-1.5">
                <span className="font-medium">{opt.label}</span>
                <span className="font-mono text-[var(--accent-2)]">
                  {count} <span className="text-[var(--text-faint)]">({pct.toFixed(1)}%)</span>
                </span>
              </div>
              <div className="h-2.5 rounded-full bg-[var(--panel-2)] overflow-hidden">
                <div
                  className="h-full bar-fill rounded-full"
                  style={{ width: `${widthPct}%` }}
                />
              </div>
            </div>
          );
        })}
      </div>
    </div>
  );
}

function PublicKeyCard({ election }: { election: Election }) {
  const [copied, setCopied] = useState(false);
  const pk = election.public_key;
  const aHash = pk.A.slice(0, 24);
  const bHash = pk.b.slice(0, 24);
  function copy() {
    navigator.clipboard.writeText(JSON.stringify(pk)).then(() => {
      setCopied(true);
      setTimeout(() => setCopied(false), 1500);
    });
  }
  return (
    <div className="glass rounded-2xl p-5">
      <div className="flex items-center justify-between mb-3">
        <div className="flex items-center gap-2">
          <KeyRound className="w-4 h-4 text-[var(--accent)]" />
          <h3 className="font-semibold text-sm">Election public key</h3>
        </div>
        <button
          onClick={copy}
          className="text-[var(--text-faint)] hover:text-[var(--accent-2)] transition"
          title="Copy full key"
        >
          {copied ? <Check className="w-3.5 h-3.5" /> : <Copy className="w-3.5 h-3.5" />}
        </button>
      </div>
      <div className="space-y-2 font-mono text-xs">
        <div>
          <div className="text-[var(--text-faint)] text-[10px] uppercase tracking-wider mb-0.5">
            A (sample)
          </div>
          <div className="text-[var(--text-dim)] truncate">{aHash}…</div>
        </div>
        <div>
          <div className="text-[var(--text-faint)] text-[10px] uppercase tracking-wider mb-0.5">
            b = A·s + e (sample)
          </div>
          <div className="text-[var(--text-dim)] truncate">{bHash}…</div>
        </div>
      </div>
      <div className="mt-3 pt-3 border-t border-[var(--border-soft)] text-[10px] text-[var(--text-faint)] font-mono">
        q={pk.params.q} · n={pk.params.n} · m={pk.params.m} · η={pk.params.eta}
      </div>
    </div>
  );
}

function ProgressCard({
  phase,
  registered,
  hasCredential,
  voted,
}: {
  phase: Phase;
  registered: boolean;
  hasCredential: boolean;
  voted: boolean;
}) {
  const steps = [
    { label: 'Register', done: registered || hasCredential, active: phase === 'register' },
    { label: 'Get credential', done: hasCredential, active: phase === 'register' && !hasCredential },
    { label: 'Cast ballot', done: voted, active: phase === 'vote' },
    { label: 'Tally', done: phase === 'results', active: phase === 'submitted' },
  ];
  return (
    <div className="glass rounded-2xl p-5">
      <h3 className="font-semibold text-sm mb-4">Your progress</h3>
      <div className="space-y-3">
        {steps.map((s, i) => (
          <div key={i} className="flex items-center gap-3">
            <div
              className={`w-6 h-6 rounded-full flex items-center justify-center text-[10px] font-mono shrink-0 transition ${
                s.done
                  ? 'bg-[var(--accent)] text-[#04101a]'
                  : s.active
                  ? 'bg-[var(--panel-2)] border border-[var(--accent-2)] text-[var(--accent-2)]'
                  : 'bg-[var(--panel-2)] border border-[var(--border)] text-[var(--text-faint)]'
              }`}
            >
              {s.done ? <Check className="w-3 h-3" /> : i + 1}
            </div>
            <span
              className={`text-sm ${
                s.done
                  ? 'text-[var(--text)]'
                  : s.active
                  ? 'text-[var(--accent-2)]'
                  : 'text-[var(--text-faint)]'
              }`}
            >
              {s.label}
            </span>
          </div>
        ))}
      </div>
    </div>
  );
}

function BulletinBoard({ ballots }: { ballots: Ballot[] }) {
  return (
    <div className="glass rounded-2xl p-6">
      <div className="flex items-center justify-between mb-4">
        <div className="flex items-center gap-2">
          <FileCheck2 className="w-4 h-4 text-[var(--accent-2)]" />
          <h3 className="font-semibold text-sm">Bulletin board</h3>
        </div>
        <span className="text-xs text-[var(--text-faint)] font-mono">
          {ballots.length} {ballots.length === 1 ? 'ciphertext' : 'ciphertexts'}
        </span>
      </div>
      {ballots.length === 0 ? (
        <p className="text-sm text-[var(--text-faint)] py-4 text-center">
          No ballots cast yet.
        </p>
      ) : (
        <div className="space-y-2 max-h-72 overflow-y-auto pr-1">
          {ballots.map((b) => (
            <div
              key={b.id}
              className="glass-soft rounded-lg px-3 py-2.5 flex items-center justify-between gap-3 text-xs"
            >
              <div className="flex items-center gap-2 min-w-0">
                <div className="w-6 h-6 rounded-md bg-[var(--panel-2)] border border-[var(--border)] flex items-center justify-center shrink-0">
                  <Lock className="w-3 h-3 text-[var(--accent)]" />
                </div>
                <div className="min-w-0">
                  <div className="font-mono text-[var(--text-dim)] truncate">
                    cred: {b.credential.slice(0, 18)}…
                  </div>
                  <div className="text-[10px] text-[var(--text-faint)]">
                    {b.ciphertext.length} ciphertexts · {b.proof.length} proofs
                  </div>
                </div>
              </div>
              <span className="text-[var(--text-faint)] font-mono shrink-0">
                {new Date(b.created_at).toLocaleTimeString()}
              </span>
            </div>
          ))}
        </div>
      )}
    </div>
  );
}
