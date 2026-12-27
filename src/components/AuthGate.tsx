import { useState, type FormEvent } from 'react';
import { Lock, ShieldCheck } from 'lucide-react';
import { api, setAuthToken } from '../lib/api';

interface AuthGateProps {
  setupRequired: boolean;
  envSecretActive: boolean;
  onAuthenticated: () => void;
}

export function AuthGate({ setupRequired, envSecretActive, onAuthenticated }: AuthGateProps) {
  const [password, setPassword] = useState('');
  const [confirmPassword, setConfirmPassword] = useState('');
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const handleSubmit = async (e: FormEvent) => {
    e.preventDefault();
    setError(null);
    if (!password.trim()) {
      setError('Password is required.');
      return;
    }
    if (setupRequired && password.length < 8) {
      setError('Choose a password with at least 8 characters.');
      return;
    }
    if (setupRequired && password !== confirmPassword) {
      setError('Passwords do not match.');
      return;
    }

    setSubmitting(true);
    try {
      const res = setupRequired
        ? await api.setupAdmin(password)
        : await api.login(password);
      setAuthToken(res.token);
      onAuthenticated();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Authentication failed.');
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <main className="min-h-screen bg-[#060B14] flex items-center justify-center px-4 py-12">
      <div className="w-full max-w-md rounded-lg border border-slate-800/90 bg-[#0D1526] p-8">
        <div className="flex items-center gap-3 mb-6">
          <div className="flex h-10 w-10 items-center justify-center rounded-md bg-gradient-to-br from-cyan-500 to-blue-600 text-slate-950 font-bold text-base">
            AX
          </div>
          <div>
            <h1 className="text-xl font-semibold text-white">AX Proxy Gateway Ultimate</h1>
            <p className="text-xs text-slate-400">Cloud proxy control console</p>
          </div>
        </div>

        {setupRequired ? (
          <div className="mb-6 rounded-md border border-cyan-500/25 bg-cyan-500/5 px-4 py-3 text-xs text-cyan-200 leading-relaxed flex gap-2.5">
            <ShieldCheck className="h-4 w-4 shrink-0 mt-0.5 text-cyan-400" />
            <span>
              First-run setup: claim an admin password to lock dashboard controls. Set{' '}
              <span className="font-numeric text-cyan-100">ADMIN_SECRET</span> in your deployment environment to override this anytime.
            </span>
          </div>
        ) : (
          <div className="mb-6 flex items-center gap-2 text-xs text-slate-400">
            <Lock className="h-3.5 w-3.5 text-slate-500" />
            <span>
              {envSecretActive
                ? 'Protected by server ADMIN_SECRET environment variable.'
                : 'Enter your administrator password to continue.'}
            </span>
          </div>
        )}

        <form onSubmit={handleSubmit} className="space-y-4">
          <div>
            <label htmlFor="admin-password" className="block text-xs font-medium text-slate-300 mb-1.5">
              {setupRequired ? 'Create admin password' : 'Admin password'}
            </label>
            <input
              id="admin-password"
              type="password"
              autoComplete={setupRequired ? 'new-password' : 'current-password'}
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              placeholder={setupRequired ? 'Minimum 8 characters' : 'Enter password'}
              className="w-full rounded-md border border-slate-700 bg-[#080E1A] px-3.5 py-2.5 text-sm text-white placeholder-slate-500 focus:border-cyan-500 focus:outline-none"
            />
          </div>

          {setupRequired && (
            <div>
              <label htmlFor="admin-confirm-password" className="block text-xs font-medium text-slate-300 mb-1.5">
                Confirm password
              </label>
              <input
                id="admin-confirm-password"
                type="password"
                autoComplete="new-password"
                value={confirmPassword}
                onChange={(e) => setConfirmPassword(e.target.value)}
                placeholder="Re-enter password"
                className="w-full rounded-md border border-slate-700 bg-[#080E1A] px-3.5 py-2.5 text-sm text-white placeholder-slate-500 focus:border-cyan-500 focus:outline-none"
              />
            </div>
          )}

          {error && (
            <div role="alert" className="rounded-md border border-rose-500/30 bg-rose-500/10 px-3.5 py-2.5 text-xs text-rose-200">
              {error}
            </div>
          )}

          <button
            type="submit"
            disabled={submitting}
            className="w-full rounded-md bg-cyan-500 px-4 py-2.5 text-sm font-semibold text-slate-950 hover:bg-cyan-400 disabled:opacity-60 transition-colors"
          >
            {submitting
              ? setupRequired
                ? 'Claiming access...'
                : 'Signing in...'
              : setupRequired
                ? 'Claim Admin Access'
                : 'Sign In'}
          </button>
        </form>
      </div>
    </main>
  );
}
