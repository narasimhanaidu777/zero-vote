import { useState } from 'react';
import { ArrowLeft, Plus, Trash2, KeyRound, Loader2, ShieldCheck } from 'lucide-react';
import { createElection } from '../lib/supabase';
import { keygen } from '../lib/lwe';
import { authorityKeygen } from '../lib/blind';

interface CreateElectionProps {
  onCancel: () => void;
  onCreated: (id: string) => void;
}

interface OptionRow {
  id: string;
  label: string;
}

export function CreateElection({ onCancel, onCreated }: CreateElectionProps) {
  const [title, setTitle] = useState('');
  const [description, setDescription] = useState('');
  const [options, setOptions] = useState<OptionRow[]>([
    { id: 'opt-1', label: '' },
    { id: 'opt-2', label: '' },
  ]);
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);

  function addOption() {
    setOptions((o) => [...o, { id: `opt-${o.length + 1}-${Date.now()}`, label: '' }]);
  }
  function removeOption(id: string) {
    setOptions((o) => (o.length <= 2 ? o : o.filter((x) => x.id !== id)));
  }
  function updateOption(id: string, label: string) {
    setOptions((o) => o.map((x) => (x.id === id ? { ...x, label } : x)));
  }

  async function submit(e: React.FormEvent) {
    e.preventDefault();
    setError(null);
    const cleanOptions = options
      .map((o) => o.label.trim())
      .filter((x) => x.length > 0);
    if (!title.trim()) {
      setError('Title is required.');
      return;
    }
    if (cleanOptions.length < 2) {
      setError('At least two options are required.');
      return;
    }
    setSubmitting(true);
    try {
      const { publicKey, secretKey } = keygen();
      const authorityKey = authorityKeygen();
      const election = await createElection({
        title: title.trim(),
        description: description.trim() || null,
        options: cleanOptions.map((label, i) => ({
          id: `opt-${i + 1}`,
          label,
        })),
        public_key: publicKey,
        secret_key: secretKey,
        authority_key: authorityKey,
        ends_at: null,
      });
      onCreated(election.id);
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
      setSubmitting(false);
    }
  }

  return (
    <div className="fade-in max-w-3xl mx-auto">
      <button
        onClick={onCancel}
        className="text-sm text-[var(--text-faint)] hover:text-[var(--text)] flex items-center gap-1.5 mb-5"
      >
        <ArrowLeft className="w-4 h-4" />
        Back
      </button>

      <form onSubmit={submit} className="glass rounded-3xl p-7 sm:p-9 space-y-7">
        <div>
          <div className="chip mb-3">
            <ShieldCheck className="w-3 h-3 text-[var(--accent)]" />
            New Election
          </div>
          <h1 className="text-2xl font-bold tracking-tight">Configure a new election</h1>
          <p className="text-sm text-[var(--text-dim)] mt-1.5">
            A fresh matrix-LWE keypair and blind-signature authority key are generated
            in your browser the moment you submit. The public key is published; the
            secret key is stored only so the tally can be decrypted at the end.
          </p>
        </div>

        <div className="space-y-1.5">
          <label className="text-xs uppercase tracking-[0.14em] text-[var(--text-faint)]">
            Title
          </label>
          <input
            type="text"
            value={title}
            onChange={(e) => setTitle(e.target.value)}
            placeholder="e.g. Board Election 2026"
            maxLength={120}
          />
        </div>

        <div className="space-y-1.5">
          <label className="text-xs uppercase tracking-[0.14em] text-[var(--text-faint)]">
            Description (optional)
          </label>
          <textarea
            value={description}
            onChange={(e) => setDescription(e.target.value)}
            placeholder="A short description shown to voters."
            rows={3}
            maxLength={500}
          />
        </div>

        <div className="space-y-3">
          <div className="flex items-center justify-between">
            <label className="text-xs uppercase tracking-[0.14em] text-[var(--text-faint)]">
              Ballot Options
            </label>
            <button
              type="button"
              onClick={addOption}
              className="btn-ghost rounded-lg px-2.5 py-1.5 text-xs flex items-center gap-1.5"
            >
              <Plus className="w-3.5 h-3.5" />
              Add option
            </button>
          </div>
          <div className="space-y-2">
            {options.map((o, i) => (
              <div key={o.id} className="flex items-center gap-2">
                <div className="w-7 h-7 shrink-0 rounded-lg bg-[var(--panel-2)] border border-[var(--border)] flex items-center justify-center text-xs font-mono text-[var(--accent-2)]">
                  {i + 1}
                </div>
                <input
                  type="text"
                  value={o.label}
                  onChange={(e) => updateOption(o.id, e.target.value)}
                  placeholder={`Option ${i + 1}`}
                  maxLength={80}
                />
                <button
                  type="button"
                  onClick={() => removeOption(o.id)}
                  disabled={options.length <= 2}
                  className="w-9 h-9 shrink-0 rounded-lg flex items-center justify-center text-[var(--text-faint)] hover:text-[var(--error)] disabled:opacity-30 disabled:hover:text-[var(--text-faint)] transition"
                >
                  <Trash2 className="w-4 h-4" />
                </button>
              </div>
            ))}
          </div>
        </div>

        <div className="glass-soft rounded-xl p-4 flex items-start gap-3">
          <KeyRound className="w-4 h-4 text-[var(--accent)] mt-0.5 shrink-0" />
          <p className="text-xs text-[var(--text-dim)] leading-relaxed">
            On submit, ZeroVote runs <span className="font-mono text-[var(--accent-2)]">keygen()</span>{' '}
            to produce a matrix-LWE keypair (q=65537, n=8, m=32) and a Schnorr authority
            keypair. All three are stored on the public bulletin board; the secret
            key is required later to decrypt the homomorphic tally.
          </p>
        </div>

        {error && (
          <div className="text-sm text-[var(--error)] bg-[rgba(248,113,113,0.08)] border border-[rgba(248,113,113,0.25)] rounded-lg px-3 py-2">
            {error}
          </div>
        )}

        <div className="flex items-center justify-end gap-3 pt-1">
          <button
            type="button"
            onClick={onCancel}
            className="btn-ghost rounded-lg px-4 py-2.5 text-sm"
          >
            Cancel
          </button>
          <button
            type="submit"
            disabled={submitting}
            className="btn-primary rounded-lg px-5 py-2.5 text-sm inline-flex items-center gap-2"
          >
            {submitting ? (
              <>
                <Loader2 className="w-4 h-4 animate-spin" />
                Generating keys…
              </>
            ) : (
              <>
                <KeyRound className="w-4 h-4" />
                Generate & Publish
              </>
            )}
          </button>
        </div>
      </form>
    </div>
  );
}
