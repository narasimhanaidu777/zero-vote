import { ShieldCheck, Vote, Github, Lock } from 'lucide-react';
import type { ReactNode } from 'react';

interface LayoutProps {
  children: ReactNode;
  onNavigateHome: () => void;
}

export function Layout({ children, onNavigateHome }: LayoutProps) {
  return (
    <div className="relative min-h-screen">
      <div className="aurora" />
      <div className="grid-overlay" />
      <div className="relative z-10">
        <header className="border-b border-[var(--border)] bg-[rgba(6,10,20,0.6)] backdrop-blur-md sticky top-0 z-20">
          <div className="max-w-6xl mx-auto px-6 py-4 flex items-center justify-between">
            <button
              onClick={onNavigateHome}
              className="flex items-center gap-3 group"
            >
              <div className="relative">
                <div className="absolute inset-0 rounded-xl bg-gradient-to-br from-cyan-400 to-emerald-400 blur-md opacity-40 group-hover:opacity-70 transition" />
                <div className="relative w-10 h-10 rounded-xl bg-gradient-to-br from-cyan-400 to-emerald-400 flex items-center justify-center">
                  <ShieldCheck className="w-5 h-5 text-[#04101a]" strokeWidth={2.5} />
                </div>
              </div>
              <div className="text-left">
                <div className="font-bold text-lg tracking-tight leading-none">
                  ZeroVote
                </div>
                <div className="text-[10px] text-[var(--text-faint)] uppercase tracking-[0.18em] mt-1">
                  Post-Quantum E-Voting
                </div>
              </div>
            </button>
            <div className="flex items-center gap-4 text-sm">
              <span className="chip">
                <Lock className="w-3 h-3" />
                LWE · NIZK · Blind Schnorr
              </span>
              <a
                href="https://csrc.nist.gov/projects/post-quantum-cryptography"
                target="_blank"
                rel="noreferrer"
                className="hidden sm:flex items-center gap-1.5 text-[var(--text-faint)] hover:text-[var(--accent-2)] transition"
              >
                <Github className="w-4 h-4" />
                <span>NIST PQC</span>
              </a>
            </div>
          </div>
        </header>
        <main className="max-w-6xl mx-auto px-6 py-10">{children}</main>
        <footer className="border-t border-[var(--border)] mt-16">
          <div className="max-w-6xl mx-auto px-6 py-6 flex flex-col sm:flex-row items-center justify-between gap-3 text-xs text-[var(--text-faint)]">
            <div className="flex items-center gap-2">
              <Vote className="w-3.5 h-3.5" />
              <span>
                All cryptography runs in your browser. Supabase is an append-only
                bulletin board.
              </span>
            </div>
            <div className="font-mono">v1.0 · matrix-LWE over Z_65537</div>
          </div>
        </footer>
      </div>
    </div>
  );
}
