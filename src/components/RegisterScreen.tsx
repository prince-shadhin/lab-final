import React, { useState } from 'react';
import { Check, KeyRound, Lock, Shield, UserPlus, LogIn, Sparkles, Eye, EyeOff } from 'lucide-react';
import { LocalKeyVaultEntry, Role, ServerUser } from '../types';
import { formatHexPreview } from '../crypto/bigIntMath';
import { saveLocalKeyEntry } from '../storage/localVault';

interface RegisterScreenProps {
  users: ServerUser[];
  activeUser: ServerUser | null;
  vault: Record<string, LocalKeyVaultEntry>;
  onUserAuthenticated: (user: ServerUser) => void;
  onRefreshUsers: () => Promise<void>;
  onNavigate: (tab: 'register' | 'upload' | 'inbox' | 'attacker' | 'python') => void;
}

const ROLE_LABELS: Record<Role, string> = {
  teacher: 'Teacher',
  controller: 'Exam Controller',
  attacker: 'Attacker',
};

export const RegisterScreen: React.FC<RegisterScreenProps> = ({
  users,
  activeUser,
  vault,
  onUserAuthenticated,
  onRefreshUsers,
  onNavigate,
}) => {
  const [mode, setMode] = useState<'register' | 'login'>('register');
  const [fullName, setFullName] = useState('');
  const [role, setRole] = useState<Role>('teacher');
  const [password, setPassword] = useState('');
  const [showPassword, setShowPassword] = useState(false);

  const [isWorking, setIsWorking] = useState(false);
  const [statusMessage, setStatusMessage] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  const [keyGenReport, setKeyGenReport] = useState<{
    rsaBits: number;
    rsaTestBits: number;
    rsaCandidates: number;
    rsaMs: number;
    elgamalBits: number;
    elgamalMs: number;
    userName: string;
  } | null>(null);

  const registerSingleAccount = async (
    name: string,
    targetRole: Role,
    pwd: string
  ): Promise<ServerUser> => {
    setStatusMessage(`Running Python Miller-Rabin RSA-2048 & ElGamal keygen for ${name}...`);
    const keyRes = await fetch('/api/python/keygen', { method: 'POST' });
    const keyData = await keyRes.json();
    if (!keyRes.ok) {
      throw new Error(keyData.error || 'Python key generation failed');
    }

    const { rsaReal, rsaTest, elgamal } = keyData;

    setStatusMessage(`Saving public keys for ${name} on server...`);
    const res = await fetch('/api/auth/register', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        fullName: name,
        role: targetRole,
        password: pwd,
        rsaPublicKey: rsaReal.publicKey,
        rsaTestPublicKey: rsaTest.publicKey,
        elgamalPublicKey: elgamal.publicKey,
      }),
    });

    const data = await res.json();
    if (!res.ok) {
      throw new Error(data.error || 'Registration failed');
    }

    const createdUser = data.user as ServerUser;
    saveLocalKeyEntry({
      userId: createdUser.id,
      fullName: createdUser.fullName,
      role: createdUser.role,
      rsaPrivateKey: rsaReal.privateKey,
      rsaTestPrivateKey: rsaTest.privateKey,
      elgamalPrivateKey: elgamal.privateKey,
    });

    setKeyGenReport({
      rsaBits: rsaReal.publicKey.bits,
      rsaTestBits: rsaTest.publicKey.bits,
      rsaCandidates: rsaReal.candidatesTested,
      rsaMs: rsaReal.generationMs,
      elgamalBits: elgamal.publicKey.bits,
      elgamalMs: elgamal.generationMs,
      userName: createdUser.fullName,
    });

    return createdUser;
  };

  const handleRegister = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    if (fullName.trim().length < 2) {
      setError('Please enter a full name (at least 2 characters).');
      return;
    }
    if (password.length < 4) {
      setError('Please enter a password (at least 4 characters).');
      return;
    }

    setIsWorking(true);
    try {
      const created = await registerSingleAccount(fullName.trim(), role, password);
      await onRefreshUsers();
      onUserAuthenticated(created);
      setFullName('');
      setPassword('');
      setStatusMessage(null);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Account creation failed.');
      setStatusMessage(null);
    } finally {
      setIsWorking(false);
    }
  };

  const handleQuickSetupTrio = async () => {
    setError(null);
    setIsWorking(true);
    try {
      const specs: Array<{ name: string; role: Role; pwd: string }> = [
        { name: 'Dr. Rahman', role: 'teacher', pwd: 'demo-password' },
        { name: 'Prof. Karim', role: 'controller', pwd: 'demo-password' },
        { name: 'Eve (Attacker)', role: 'attacker', pwd: 'demo-password' },
      ];

      let lastCreated: ServerUser | null = null;
      for (const spec of specs) {
        const exists = users.find(
          (u) => u.fullName.toLowerCase() === spec.name.toLowerCase() && u.role === spec.role
        );
        if (!exists) {
          const created = await registerSingleAccount(spec.name, spec.role, spec.pwd);
          if (spec.role === 'teacher') lastCreated = created;
        }
      }

      await onRefreshUsers();
      if (lastCreated) {
        onUserAuthenticated(lastCreated);
      }
      setStatusMessage(null);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Demo setup failed.');
      setStatusMessage(null);
    } finally {
      setIsWorking(false);
    }
  };

  const handleLogin = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    setIsWorking(true);
    try {
      const res = await fetch('/api/auth/login', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ fullName: fullName.trim(), role, password }),
      });
      const data = await res.json();
      if (!res.ok) {
        throw new Error(data.error || 'Sign in failed');
      }
      onUserAuthenticated(data.user as ServerUser);
      setPassword('');
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Sign in failed.');
    } finally {
      setIsWorking(false);
    }
  };

  const activeVault = activeUser ? vault[activeUser.id] : null;

  return (
    <div className="space-y-8">
      <div className="max-w-2xl">
        <p className="text-xs font-semibold tracking-wide text-[#147A5B]">Step 1</p>
        <h1 className="mt-1 text-3xl font-bold tracking-tight text-[#0D1F33] text-balance">
          Register and get your keys
        </h1>
        <p className="mt-2 text-sm text-[#526071] leading-relaxed">
          Create accounts for Teacher, Exam Controller, and Attacker roles. RSA and ElGamal key pairs are generated locally in your browser using a Miller-Rabin primality test.
        </p>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-12 gap-8 items-start">
        {/* Main Window Card */}
        <div className="lg:col-span-7 bg-white border border-[#DCE1E8] rounded-xl shadow-[0_8px_24px_rgba(13,31,51,0.05)] overflow-hidden">
          <div className="bg-[#EEF2F6] border-b border-[#DCE1E8] px-4 py-2.5 flex items-center justify-between">
            <div className="flex items-center gap-3">
              <div className="flex items-center gap-1.5" aria-hidden="true">
                <span className="w-2.5 h-2.5 rounded-full bg-[#CBD5E1]" />
                <span className="w-2.5 h-2.5 rounded-full bg-[#CBD5E1]" />
                <span className="w-2.5 h-2.5 rounded-full bg-[#CBD5E1]" />
              </div>
              <span className="text-xs font-semibold text-[#475569]">
                SecureExam — {mode === 'register' ? 'Create account' : 'Sign in'}
              </span>
            </div>

            <div className="flex items-center gap-1 bg-white/80 p-0.5 rounded-md border border-[#DCE1E8]">
              <button
                type="button"
                onClick={() => {
                  setMode('register');
                  setError(null);
                }}
                className={`px-2.5 py-1 text-xs font-medium rounded whitespace-nowrap shrink-0 transition-colors ${
                  mode === 'register'
                    ? 'bg-[#0D1F33] text-white'
                    : 'text-[#526071] hover:text-[#0D1F33]'
                }`}
              >
                Create account
              </button>
              <button
                type="button"
                onClick={() => {
                  setMode('login');
                  setError(null);
                }}
                className={`px-2.5 py-1 text-xs font-medium rounded whitespace-nowrap shrink-0 transition-colors ${
                  mode === 'login'
                    ? 'bg-[#0D1F33] text-white'
                    : 'text-[#526071] hover:text-[#0D1F33]'
                }`}
              >
                Sign in
              </button>
            </div>
          </div>

          <div className="p-6 space-y-6">
            <form onSubmit={mode === 'register' ? handleRegister : handleLogin} className="space-y-4">
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
                <div>
                  <label className="block text-xs font-semibold text-[#0D1F33] mb-1.5">
                    Full name
                  </label>
                  <input
                    type="text"
                    value={fullName}
                    onChange={(e) => setFullName(e.target.value)}
                    placeholder="Dr. Rahman"
                    disabled={isWorking}
                    className="w-full px-3.5 py-2.5 text-sm bg-[#F8FAFC] border border-[#DCE1E8] rounded-lg text-[#0D1F33] placeholder:text-[#94A3B8] focus:outline-none focus:ring-2 focus:ring-[#147A5B]/30 focus:border-[#147A5B]"
                  />
                </div>

                <div>
                  <label className="block text-xs font-semibold text-[#0D1F33] mb-1.5">
                    Role
                  </label>
                  <select
                    value={role}
                    onChange={(e) => setRole(e.target.value as Role)}
                    disabled={isWorking}
                    className="w-full px-3.5 py-2.5 text-sm bg-[#F8FAFC] border border-[#DCE1E8] rounded-lg text-[#0D1F33] focus:outline-none focus:ring-2 focus:ring-[#147A5B]/30 focus:border-[#147A5B]"
                  >
                    <option value="teacher">Teacher</option>
                    <option value="controller">Exam Controller</option>
                    <option value="attacker">Attacker</option>
                  </select>
                </div>
              </div>

              <div>
                <label className="block text-xs font-semibold text-[#0D1F33] mb-1.5">
                  Password
                </label>
                <div className="relative">
                  <input
                    type={showPassword ? 'text' : 'password'}
                    value={password}
                    onChange={(e) => setPassword(e.target.value)}
                    placeholder="Enter password (min 4 chars)"
                    disabled={isWorking}
                    className="w-full px-3.5 py-2.5 pr-10 text-sm bg-[#F8FAFC] border border-[#DCE1E8] rounded-lg text-[#0D1F33] placeholder:text-[#94A3B8] focus:outline-none focus:ring-2 focus:ring-[#147A5B]/30 focus:border-[#147A5B]"
                  />
                  <button
                    type="button"
                    onClick={() => setShowPassword((v) => !v)}
                    aria-label={showPassword ? 'Hide password' : 'Show password'}
                    className="absolute right-2.5 top-1/2 -translate-y-1/2 p-1 text-[#64748B] hover:text-[#0D1F33]"
                  >
                    {showPassword ? <EyeOff className="w-4 h-4" /> : <Eye className="w-4 h-4" />}
                  </button>
                </div>
              </div>

              {error && (
                <div className="text-xs text-[#DC2626] bg-[#FEF2F2] border border-[#FECACA] rounded-lg px-3.5 py-2.5">
                  {error}
                </div>
              )}

              {statusMessage && (
                <div className="text-xs font-mono text-[#0D1F33] bg-[#F1F5F9] border border-[#DCE1E8] rounded-lg px-3.5 py-2.5">
                  {statusMessage}
                </div>
              )}

              <div className="flex flex-wrap items-center gap-3 pt-1">
                <button
                  type="submit"
                  disabled={isWorking}
                  className="inline-flex items-center gap-2 px-5 py-2.5 text-sm font-semibold text-white bg-[#147A5B] hover:bg-[#0F6349] disabled:opacity-60 rounded-lg transition-colors whitespace-nowrap shrink-0 cursor-pointer"
                >
                  {mode === 'register' ? (
                    <UserPlus className="w-4 h-4" />
                  ) : (
                    <LogIn className="w-4 h-4" />
                  )}
                  {isWorking
                    ? 'Generating keys...'
                    : mode === 'register'
                      ? 'Create account'
                      : 'Sign in'}
                </button>

                {mode === 'register' && (
                  <button
                    type="button"
                    disabled={isWorking}
                    onClick={handleQuickSetupTrio}
                    className="inline-flex items-center gap-2 px-4 py-2.5 text-sm font-medium text-[#0D1F33] bg-[#F8FAFC] hover:bg-[#EEF2F6] border border-[#DCE1E8] disabled:opacity-60 rounded-lg transition-colors whitespace-nowrap shrink-0 cursor-pointer"
                  >
                    <Sparkles className="w-4 h-4 text-[#147A5B]" />
                    Quick-Setup 3 Roles
                  </button>
                )}
              </div>
            </form>

            {/* Key Generation Checklist matching Screen 1 */}
            <div className="border border-[#DCE1E8] rounded-lg divide-y divide-[#E8ECF2] bg-[#FAFBFD]">
              <div className="px-4 py-3 flex items-center justify-between gap-4">
                <div className="flex items-center gap-2.5 text-sm text-[#0D1F33]">
                  <Check
                    className={`w-4 h-4 shrink-0 ${
                      keyGenReport || activeUser ? 'text-[#147A5B]' : 'text-[#94A3B8]'
                    }`}
                  />
                  <span>RSA key pair generated (primes checked with Miller-Rabin)</span>
                </div>
                {(keyGenReport || activeUser) && (
                  <span className="font-mono text-xs text-[#526071] tabular-nums whitespace-nowrap shrink-0">
                    {keyGenReport
                      ? `${keyGenReport.rsaBits}b + ${keyGenReport.rsaTestBits}b test (${keyGenReport.rsaMs} ms)`
                      : `${activeUser?.rsaPublicKey.bits}b + ${activeUser?.rsaTestPublicKey.bits}b test`}
                  </span>
                )}
              </div>

              <div className="px-4 py-3 flex items-center justify-between gap-4">
                <div className="flex items-center gap-2.5 text-sm text-[#0D1F33]">
                  <Check
                    className={`w-4 h-4 shrink-0 ${
                      keyGenReport || activeUser ? 'text-[#147A5B]' : 'text-[#94A3B8]'
                    }`}
                  />
                  <span>ElGamal key pair generated for signing</span>
                </div>
                {(keyGenReport || activeUser) && (
                  <span className="font-mono text-xs text-[#526071] tabular-nums whitespace-nowrap shrink-0">
                    {keyGenReport
                      ? `${keyGenReport.elgamalBits}-bit (${keyGenReport.elgamalMs} ms)`
                      : `${activeUser?.elgamalPublicKey.bits}-bit`}
                  </span>
                )}
              </div>

              <div className="px-4 py-3 flex items-center justify-between gap-4">
                <div className="flex items-center gap-2.5 text-sm text-[#0D1F33]">
                  <Check
                    className={`w-4 h-4 shrink-0 ${
                      activeVault ? 'text-[#147A5B]' : 'text-[#94A3B8]'
                    }`}
                  />
                  <span>Public keys saved on server; private keys stored locally</span>
                </div>
                {activeUser && (
                  <span className="font-mono text-xs text-[#147A5B] whitespace-nowrap shrink-0">
                    {activeVault ? 'Private keys local' : 'Public only'}
                  </span>
                )}
              </div>
            </div>
          </div>
        </div>

        {/* Right Side: Numbered Architectural Guide */}
        <div className="lg:col-span-5 space-y-6">
          <ol className="space-y-4">
            <li className="flex items-start gap-3.5">
              <span className="w-7 h-7 rounded-full bg-[#0D1F33] text-white text-xs font-bold flex items-center justify-center shrink-0 mt-0.5 tabular-nums">
                1
              </span>
              <p className="text-sm text-[#475569] leading-relaxed">
                Create <strong className="text-[#0D1F33] font-semibold">three roles</strong>: Teacher, Exam Controller, and Attacker (for testing).
              </p>
            </li>
            <li className="flex items-start gap-3.5">
              <span className="w-7 h-7 rounded-full bg-[#0D1F33] text-white text-xs font-bold flex items-center justify-center shrink-0 mt-0.5 tabular-nums">
                2
              </span>
              <p className="text-sm text-[#475569] leading-relaxed">
                Make <strong className="text-[#0D1F33] font-semibold">RSA keys</strong> with a custom Miller-Rabin prime generator (2048-bit real + 48-bit test key).
              </p>
            </li>
            <li className="flex items-start gap-3.5">
              <span className="w-7 h-7 rounded-full bg-[#0D1F33] text-white text-xs font-bold flex items-center justify-center shrink-0 mt-0.5 tabular-nums">
                3
              </span>
              <p className="text-sm text-[#475569] leading-relaxed">
                Give each teacher an <strong className="text-[#0D1F33] font-semibold">ElGamal key pair</strong> for signing papers.
              </p>
            </li>
            <li className="flex items-start gap-3.5">
              <span className="w-7 h-7 rounded-full bg-[#0D1F33] text-white text-xs font-bold flex items-center justify-center shrink-0 mt-0.5 tabular-nums">
                4
              </span>
              <p className="text-sm text-[#475569] leading-relaxed">
                Save public keys on the server; keep private keys strictly with the user.
              </p>
            </li>
          </ol>

          {/* Key Boundary Inspector */}
          {activeUser && (
            <div className="bg-white border border-[#DCE1E8] rounded-xl p-5 space-y-4">
              <div className="flex items-center justify-between">
                <h2 className="text-sm font-semibold text-[#0D1F33] flex items-center gap-2">
                  <KeyRound className="w-4 h-4 text-[#147A5B]" />
                  Active Key Boundary ({activeUser.fullName})
                </h2>
                <span className="text-xs text-[#526071]">{ROLE_LABELS[activeUser.role]}</span>
              </div>

              <div className="space-y-3 text-xs">
                <div className="p-3 bg-[#F8FAFC] border border-[#E2E7EE] rounded-lg space-y-1.5">
                  <div className="font-semibold text-[#0D1F33] flex items-center gap-1.5">
                    <Shield className="w-3.5 h-3.5 text-[#147A5B]" />
                    Stored on Server (Public Only)
                  </div>
                  <div className="font-mono text-[#526071] flex justify-between gap-2">
                    <span>RSA n (2048b):</span>
                    <span>{formatHexPreview(activeUser.rsaPublicKey.n, 8, 6)}</span>
                  </div>
                  <div className="font-mono text-[#526071] flex justify-between gap-2">
                    <span>Test n (48b):</span>
                    <span>0x{activeUser.rsaTestPublicKey.n}</span>
                  </div>
                  <div className="font-mono text-[#526071] flex justify-between gap-2">
                    <span>ElGamal y:</span>
                    <span>{formatHexPreview(activeUser.elgamalPublicKey.y, 8, 6)}</span>
                  </div>
                </div>

                <div className="p-3 bg-[#F8FAFC] border border-[#E2E7EE] rounded-lg space-y-1.5">
                  <div className="font-semibold text-[#0D1F33] flex items-center gap-1.5">
                    <Lock className="w-3.5 h-3.5 text-[#0D1F33]" />
                    Stored in Browser Only (Private Keys)
                  </div>
                  {activeVault ? (
                    <>
                      <div className="font-mono text-[#526071] flex justify-between gap-2">
                        <span>RSA p, q, d:</span>
                        <span>{formatHexPreview(activeVault.rsaPrivateKey.d, 8, 6)}</span>
                      </div>
                      <div className="font-mono text-[#526071] flex justify-between gap-2">
                        <span>CRT (dp, dq, qinv):</span>
                        <span>{formatHexPreview(activeVault.rsaPrivateKey.qinv, 8, 6)}</span>
                      </div>
                      <div className="font-mono text-[#526071] flex justify-between gap-2">
                        <span>ElGamal x:</span>
                        <span>{formatHexPreview(activeVault.elgamalPrivateKey.x, 8, 6)}</span>
                      </div>
                    </>
                  ) : (
                    <p className="text-[#DC2626]">
                      Private keys not present in this browser session (registered elsewhere).
                    </p>
                  )}
                </div>
              </div>
            </div>
          )}
        </div>
      </div>

      {/* Registered Directory for Instant Role Switching */}
      <div className="bg-white border border-[#DCE1E8] rounded-xl overflow-hidden">
        <div className="px-6 py-4 border-b border-[#E2E7EE] flex flex-wrap items-center justify-between gap-4">
          <div>
            <h2 className="text-base font-semibold text-[#0D1F33]">
              Registered Accounts Directory
            </h2>
            <p className="text-xs text-[#526071]">
              Switch active identity to test Teacher upload, Exam Controller verification, and Attacker interception.
            </p>
          </div>
          {activeUser && (
            <button
              type="button"
              onClick={() => {
                if (activeUser.role === 'teacher') onNavigate('upload');
                else if (activeUser.role === 'controller') onNavigate('inbox');
                else onNavigate('attacker');
              }}
              className="px-4 py-2 text-xs font-semibold text-white bg-[#0D1F33] hover:bg-[#1E293B] rounded-lg transition-colors whitespace-nowrap shrink-0 cursor-pointer"
            >
              Open {ROLE_LABELS[activeUser.role]} Workspace
            </button>
          )}
        </div>

        {users.length === 0 ? (
          <div className="p-8 text-center text-sm text-[#526071]">
            No accounts registered yet. Create a Teacher, Exam Controller, and Attacker above or click Quick-Setup 3 Roles.
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse">
              <thead>
                <tr className="bg-[#F8FAFC] border-b border-[#E2E7EE] text-xs font-semibold text-[#475569]">
                  <th className="py-3 px-6">Name</th>
                  <th className="py-3 px-4">Role</th>
                  <th className="py-3 px-4">RSA Public Key</th>
                  <th className="py-3 px-4">ElGamal Public Key</th>
                  <th className="py-3 px-4">Local Private Vault</th>
                  <th className="py-3 px-6 text-right">Session</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#E8ECF2] text-sm">
                {users.map((u) => {
                  const hasLocal = Boolean(vault[u.id]);
                  const isActive = activeUser?.id === u.id;
                  return (
                    <tr key={u.id} className="hover:bg-[#FAFBFD] transition-colors">
                      <td className="py-3 px-6 font-medium text-[#0D1F33]">{u.fullName}</td>
                      <td className="py-3 px-4 text-[#475569]">{ROLE_LABELS[u.role]}</td>
                      <td className="py-3 px-4 font-mono text-xs text-[#526071] tabular-nums">
                        {u.rsaPublicKey.bits}b · {formatHexPreview(u.rsaPublicKey.n, 6, 4)}
                      </td>
                      <td className="py-3 px-4 font-mono text-xs text-[#526071] tabular-nums">
                        {u.elgamalPublicKey.bits}b · {formatHexPreview(u.elgamalPublicKey.y, 6, 4)}
                      </td>
                      <td className="py-3 px-4 text-xs">
                        {hasLocal ? (
                          <span className="text-[#147A5B] font-medium">Unlocked locally</span>
                        ) : (
                          <span className="text-[#94A3B8]">Public only</span>
                        )}
                      </td>
                      <td className="py-3 px-6 text-right">
                        {isActive ? (
                          <span className="text-xs font-semibold text-[#147A5B]">Active</span>
                        ) : (
                          <button
                            type="button"
                            onClick={() => onUserAuthenticated(u)}
                            className="px-3 py-1.5 text-xs font-medium text-[#0D1F33] bg-[#F1F5F9] hover:bg-[#E2E8F0] rounded-md transition-colors whitespace-nowrap shrink-0 cursor-pointer"
                          >
                            Use account
                          </button>
                        )}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </div>
  );
};
