import React, { useState } from 'react';
import { Link, useNavigate } from 'react-router-dom';
import { AlertCircle, CheckCircle2, Shield, UserPlus } from 'lucide-react';
import { useAuth } from '../context/AuthContext';
import { extractApiError } from '../services/api';

export const RegisterPage: React.FC = () => {
  const { register } = useAuth();
  const navigate = useNavigate();

  const [name, setName] = useState('');
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [touchedPwd, setTouchedPwd] = useState(false);
  const [error, setError] = useState('');
  const [submitting, setSubmitting] = useState(false);

  const rules = [
    { label: 'At least 8 characters', ok: password.length >= 8 },
    { label: 'Uppercase & lowercase letters', ok: /[A-Z]/.test(password) && /[a-z]/.test(password) },
    { label: 'At least one digit & special character', ok: /\d/.test(password) && /[^A-Za-z0-9]/.test(password) },
  ];
  const pwdValid = rules.every((r) => r.ok);

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setTouchedPwd(true);
    setError('');
    if (!pwdValid) {
      setError('Please meet all password strength requirements before registering.');
      return;
    }
    setSubmitting(true);
    try {
      await register(name.trim(), email.trim(), password);
      navigate('/dashboard');
    } catch (err) {
      setError(extractApiError(err, 'Registration failed.'));
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div className="flex min-h-screen items-center justify-center bg-[#080D1B] bg-[radial-gradient(ellipse_at_top,_var(--tw-gradient-stops))] from-purple-950/30 via-[#080D1B] to-[#080D1B] px-4 py-12">
      <div className="w-full max-w-md">
        <div className="mb-8 text-center">
          <div className="mx-auto mb-4 flex h-14 w-14 items-center justify-center rounded-2xl bg-gradient-to-br from-cyan-500 to-purple-600 shadow-lg shadow-purple-500/25">
            <Shield className="h-7 w-7 text-white" aria-hidden="true" />
          </div>
          <h1 className="text-2xl font-bold tracking-tight text-white">Create your AppShield AI account</h1>
          <p className="mt-1.5 text-sm text-slate-400">Monitor verified domains with real, non-invasive security checks</p>
        </div>

        <div className="cyber-card p-6 sm:p-8">
          {error && (
            <div role="alert" className="mb-5 flex items-start gap-2.5 rounded-xl border border-red-500/40 bg-red-500/10 p-3.5 text-sm text-red-300">
              <AlertCircle className="mt-0.5 h-4 w-4 shrink-0 text-red-400" aria-hidden="true" />
              <span>{error}</span>
            </div>
          )}

          <form onSubmit={handleSubmit} className="space-y-4">
            <div>
              <label htmlFor="reg-name" className="mb-1.5 block text-sm font-medium text-slate-200">
                Full name <span className="text-red-400">*</span>
              </label>
              <input
                id="reg-name"
                name="name"
                type="text"
                autoComplete="name"
                required
                minLength={2}
                value={name}
                onChange={(e) => setName(e.target.value)}
                placeholder="Jane Doe"
                className="w-full rounded-xl border border-slate-700 bg-[#080D1B] px-3.5 py-2.5 text-sm text-white placeholder-slate-500 focus:border-cyan-500 focus:outline-none"
              />
            </div>

            <div>
              <label htmlFor="reg-email" className="mb-1.5 block text-sm font-medium text-slate-200">
                Work email <span className="text-red-400">*</span>
              </label>
              <input
                id="reg-email"
                name="email"
                type="email"
                inputMode="email"
                autoComplete="email"
                required
                value={email}
                onChange={(e) => setEmail(e.target.value)}
                placeholder="jane@company.com"
                className="w-full rounded-xl border border-slate-700 bg-[#080D1B] px-3.5 py-2.5 text-sm text-white placeholder-slate-500 focus:border-cyan-500 focus:outline-none"
              />
            </div>

            <div>
              <label htmlFor="reg-password" className="mb-1.5 block text-sm font-medium text-slate-200">
                Password <span className="text-red-400">*</span>
              </label>
              <p id="reg-password-rules" className="mb-2 text-xs text-slate-400">
                Must contain 8+ chars, upper & lowercase letters, a digit, and a symbol.
              </p>
              <input
                id="reg-password"
                name="password"
                type="password"
                autoComplete="new-password"
                required
                minLength={8}
                aria-describedby="reg-password-rules"
                aria-invalid={touchedPwd && !pwdValid ? 'true' : undefined}
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                onBlur={() => setTouchedPwd(true)}
                placeholder="Create a strong password"
                className="w-full rounded-xl border border-slate-700 bg-[#080D1B] px-3.5 py-2.5 text-sm text-white placeholder-slate-500 focus:border-cyan-500 focus:outline-none"
              />
              <ul className="mt-2.5 space-y-1 text-xs">
                {rules.map((r) => (
                  <li key={r.label} className={`flex items-center gap-1.5 ${r.ok ? 'text-emerald-400' : 'text-slate-400'}`}>
                    <CheckCircle2 className="h-3.5 w-3.5" aria-hidden="true" />
                    <span>{r.label}</span>
                  </li>
                ))}
              </ul>
            </div>

            <button
              type="submit"
              disabled={submitting}
              className="flex w-full items-center justify-center gap-2 rounded-xl bg-gradient-to-r from-cyan-500 to-purple-600 px-4 py-2.5 text-sm font-semibold text-white shadow-lg shadow-purple-500/20 transition hover:brightness-110 disabled:opacity-60"
            >
              <UserPlus className="h-4 w-4" aria-hidden="true" />
              <span>{submitting ? 'Creating account...' : 'Create Account'}</span>
            </button>
          </form>

          <p className="mt-6 text-center text-sm text-slate-400">
            Already have an account?{' '}
            <Link to="/login" className="font-semibold text-cyan-400 hover:text-cyan-300">
              Sign in
            </Link>
          </p>
          <p className="mt-2.5 text-center text-xs">
            <Link to="/user-guide" className="font-medium text-cyan-400 hover:text-cyan-300">
              Need help getting started? Open User Guide &rarr;
            </Link>
          </p>
        </div>
      </div>
    </div>
  );
};
