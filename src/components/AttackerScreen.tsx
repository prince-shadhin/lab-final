import React, { useEffect, useRef, useState } from 'react';
import { KeyRound, ShieldAlert, Square, Unlock } from 'lucide-react';
import { EncryptedPaperRecord, ServerUser } from '../types';
import { formatHexPreview } from '../crypto/bigIntMath';

interface AttackerScreenProps {
  users: ServerUser[];
  papers: EncryptedPaperRecord[];
  activeUser: ServerUser | null;
  onSwitchUser: (user: ServerUser) => void;
  onPaperTampered: (updated: EncryptedPaperRecord) => void;
  onNavigate: (tab: 'register' | 'upload' | 'inbox' | 'attacker') => void;
}

interface AttackState {
  running: boolean;
  testKey: {
    status: 'idle' | 'running' | 'broken';
    elapsedSec?: number;
    p?: string;
    q?: string;
    d?: string;
    aesKeyHex?: string;
    recoveredText?: string;
    recoveredBytes?: number;
  };
  realKey: {
    status: 'idle' | 'running' | 'secure';
    elapsedSec: number;
    iterations: number;
  };
}

export const AttackerScreen: React.FC<AttackerScreenProps> = ({
  users,
  papers,
  activeUser,
  onSwitchUser,
  onPaperTampered,
  onNavigate,
}) => {
  const attackers = users.filter((u) => u.role === 'attacker');
  const activeAttacker =
    activeUser?.role === 'attacker' ? activeUser : attackers[0] ?? null;

  const [selectedPaperId, setSelectedPaperId] = useState<string>(papers[0]?.id ?? '');
  const [attack, setAttack] = useState<AttackState>({
    running: false,
    testKey: { status: 'idle' },
    realKey: { status: 'idle', elapsedSec: 0, iterations: 0 },
  });
  const [isTampering, setIsTampering] = useState(false);

  const abortRef = useRef<AbortController | null>(null);

  useEffect(() => {
    if (papers.length > 0 && !papers.some((p) => p.id === selectedPaperId)) {
      setSelectedPaperId(papers[0].id);
    }
  }, [papers, selectedPaperId]);

  useEffect(() => {
    return () => {
      abortRef.current?.abort();
    };
  }, []);

  const targetPaper = papers.find((p) => p.id === selectedPaperId) ?? papers[0] ?? null;

  const handleTryToBreak = async () => {
    if (!targetPaper) return;
    abortRef.current?.abort();
    const controller = new AbortController();
    abortRef.current = controller;

    setAttack({
      running: true,
      testKey: { status: 'running' },
      realKey: { status: 'running', elapsedSec: 0, iterations: 0 },
    });

    try {
      // 1. Instant 48-bit Test Key break & paper recovery in Python
      const testRes = await fetch('/api/python/attack/break-test', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ paper: targetPaper }),
        signal: controller.signal,
      });
      const testData = await testRes.json();
      if (controller.signal.aborted) return;

      if (testRes.ok && testData.testKey) {
        setAttack((prev) => ({
          ...prev,
          testKey: testData.testKey,
        }));
      }

      // 2. Bounded 2-second Python Pollard's rho slices up to 60s (Vercel serverless-safe)
      let totalElapsedMs = 0;
      let totalIterations = 0;
      const targetMaxMs = 60000;

      while (totalElapsedMs < targetMaxMs && !controller.signal.aborted) {
        const remainingSec = Math.min(2.0, (targetMaxMs - totalElapsedMs) / 1000);
        const probeRes = await fetch('/api/python/attack/probe-real', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            publicKey: targetPaper.receiverPublicKeySnapshot,
            maxSeconds: remainingSec,
          }),
          signal: controller.signal,
        });

        if (!probeRes.ok || controller.signal.aborted) break;
        const probe = await probeRes.json();
        totalElapsedMs += Number(probe.elapsedMs ?? remainingSec * 1000);
        totalIterations += Number(probe.iterations ?? 0);

        setAttack((prev) => ({
          ...prev,
          realKey: {
            status: 'running',
            elapsedSec: Math.min(60, Number((totalElapsedMs / 1000).toFixed(1))),
            iterations: totalIterations,
          },
        }));
      }

      setAttack((prev) => ({
        ...prev,
        running: false,
        realKey: {
          status: 'secure',
          elapsedSec: Math.min(60, Math.round(totalElapsedMs / 1000)),
          iterations: totalIterations,
        },
      }));
    } catch {
      if (!controller.signal.aborted) {
        setAttack((prev) => ({
          ...prev,
          running: false,
          realKey: { ...prev.realKey, status: 'secure' },
        }));
      }
    }
  };

  const handleStopBenchmark = () => {
    abortRef.current?.abort();
    setAttack((prev) => ({
      ...prev,
      running: false,
      realKey: {
        ...prev.realKey,
        status: 'secure',
      },
    }));
  };

  const handleTamperCiphertext = async () => {
    if (!targetPaper) return;
    setIsTampering(true);
    try {
      const res = await fetch(`/api/papers/${targetPaper.id}/tamper`, { method: 'POST' });
      const data = await res.json();
      if (res.ok && data.paper) {
        onPaperTampered(data.paper as EncryptedPaperRecord);
      }
    } finally {
      setIsTampering(false);
    }
  };

  return (
    <div className="space-y-8">
      <div className="max-w-2xl">
        <p className="text-xs font-semibold tracking-wide text-[#147A5B]">Step 4</p>
        <h1 className="mt-1 text-3xl font-bold tracking-tight text-[#0D1F33] text-balance">
          The Attacker's screen
        </h1>
        <p className="mt-2 text-sm text-[#526071] leading-relaxed">
          Log in as the third role (Attacker) who intercepts only encrypted payloads and public keys, then attempt to factor both a 48-bit test key and the real 2048-bit key.
        </p>
      </div>

      {!activeAttacker ? (
        <div className="bg-white border border-[#DCE1E8] rounded-xl p-8 max-w-2xl space-y-4">
          <h2 className="text-base font-semibold text-[#0D1F33]">
            Attacker account required
          </h2>
          <p className="text-sm text-[#526071]">
            Create an Attacker account in Register & Keys (or use Quick-Setup 3 Roles) to test breaking intercepted papers.
          </p>
          <button
            type="button"
            onClick={() => onNavigate('register')}
            className="px-4 py-2.5 text-sm font-semibold text-white bg-[#147A5B] hover:bg-[#0F6349] rounded-lg transition-colors cursor-pointer"
          >
            Go to Register & Keys
          </button>
        </div>
      ) : (
        <div className="grid grid-cols-1 lg:grid-cols-12 gap-8 items-start">
          {/* Main Attacker Window Card */}
          <div className="lg:col-span-7 bg-white border border-[#DCE1E8] rounded-xl shadow-[0_8px_24px_rgba(13,31,51,0.05)] overflow-hidden">
            <div className="bg-[#EEF2F6] border-b border-[#DCE1E8] px-4 py-2.5 flex items-center justify-between gap-4">
              <div className="flex items-center gap-3 min-w-0">
                <div className="flex items-center gap-1.5 shrink-0" aria-hidden="true">
                  <span className="w-2.5 h-2.5 rounded-full bg-[#CBD5E1]" />
                  <span className="w-2.5 h-2.5 rounded-full bg-[#CBD5E1]" />
                  <span className="w-2.5 h-2.5 rounded-full bg-[#CBD5E1]" />
                </div>
                <span className="text-xs font-semibold text-[#475569] truncate">
                  Attacker view — intercepted: {targetPaper ? targetPaper.title : 'None'}
                </span>
              </div>

              {attackers.length > 1 ? (
                <select
                  value={activeAttacker.id}
                  onChange={(e) => {
                    const found = attackers.find((a) => a.id === e.target.value);
                    if (found) onSwitchUser(found);
                  }}
                  className="text-xs bg-white border border-[#DCE1E8] rounded px-2 py-1 text-[#0D1F33]"
                >
                  {attackers.map((a) => (
                    <option key={a.id} value={a.id}>
                      {a.fullName}
                    </option>
                  ))}
                </select>
              ) : (
                <span className="text-xs text-[#526071] whitespace-nowrap shrink-0">
                  {activeAttacker.fullName}
                </span>
              )}
            </div>

            <div className="p-6 space-y-5">
              {papers.length === 0 || !targetPaper ? (
                <div className="py-10 text-center border border-dashed border-[#DCE1E8] rounded-lg space-y-3">
                  <p className="text-sm text-[#526071]">
                    No encrypted papers have been transmitted yet. Upload a paper as a Teacher first.
                  </p>
                  <button
                    type="button"
                    onClick={() => onNavigate('upload')}
                    className="px-4 py-2 text-xs font-semibold text-white bg-[#147A5B] hover:bg-[#0F6349] rounded-lg cursor-pointer"
                  >
                    Go to Teacher Upload
                  </button>
                </div>
              ) : (
                <>
                  {papers.length > 1 && (
                    <div>
                      <label className="block text-xs font-semibold text-[#0D1F33] mb-1.5">
                        Intercepted transmission
                      </label>
                      <select
                        value={targetPaper.id}
                        onChange={(e) => {
                          abortRef.current?.abort();
                          setSelectedPaperId(e.target.value);
                          setAttack({
                            running: false,
                            testKey: { status: 'idle' },
                            realKey: { status: 'idle', elapsedSec: 0, iterations: 0 },
                          });
                        }}
                        className="w-full px-3.5 py-2 text-sm bg-[#F8FAFC] border border-[#DCE1E8] rounded-lg text-[#0D1F33]"
                      >
                        {papers.map((p) => (
                          <option key={p.id} value={p.id}>
                            {p.title} ({p.senderName} → {p.receiverName})
                          </option>
                        ))}
                      </select>
                    </div>
                  )}

                  {/* Intercepted Values Readout matching Screen 4 */}
                  <div className="border border-[#DCE1E8] rounded-lg divide-y divide-[#E8ECF2] bg-[#FAFBFD]">
                    <div className="px-4 py-3 flex items-center justify-between gap-4">
                      <span className="text-sm text-[#0D1F33]">Encrypted paper</span>
                      <span className="font-mono text-xs text-[#526071] tabular-nums">
                        {formatHexPreview(targetPaper.encryptedPaperHex, 6, 4)}
                      </span>
                    </div>
                    <div className="px-4 py-3 flex items-center justify-between gap-4">
                      <span className="text-sm text-[#0D1F33]">Encrypted AES key</span>
                      <span className="font-mono text-xs text-[#526071] tabular-nums">
                        0x{formatHexPreview(targetPaper.encryptedAesKeyHex, 6, 4)}
                      </span>
                    </div>
                    <div className="px-4 py-3 flex items-center justify-between gap-4">
                      <span className="text-sm text-[#0D1F33]">Controller public key</span>
                      <span className="font-mono text-xs text-[#526071] tabular-nums">
                        n ({targetPaper.receiverPublicKeySnapshot.bits} bits), e = 65537
                      </span>
                    </div>
                    <div className="px-4 py-3 flex items-center justify-between gap-4">
                      <span className="text-sm text-[#0D1F33]">ElGamal signature (r, s)</span>
                      <span className="font-mono text-xs text-[#526071] tabular-nums">
                        ({formatHexPreview(targetPaper.elgamalSignature.r, 4, 4)},{' '}
                        {formatHexPreview(targetPaper.elgamalSignature.s, 4, 4)})
                      </span>
                    </div>
                  </div>

                  <div className="flex flex-wrap items-center justify-between gap-3">
                    <div className="flex items-center gap-3">
                      <button
                        type="button"
                        disabled={attack.running}
                        onClick={handleTryToBreak}
                        className="inline-flex items-center gap-2 px-5 py-2.5 text-sm font-semibold text-white bg-[#147A5B] hover:bg-[#0F6349] disabled:opacity-60 rounded-lg transition-colors whitespace-nowrap shrink-0 cursor-pointer"
                      >
                        <KeyRound className="w-4 h-4" />
                        {attack.running ? 'Factoring RSA keys...' : 'Try to break'}
                      </button>

                      {attack.running && (
                        <button
                          type="button"
                          onClick={handleStopBenchmark}
                          className="inline-flex items-center gap-1.5 px-3.5 py-2.5 text-xs font-medium text-[#0D1F33] bg-[#F1F5F9] hover:bg-[#E2E8F0] rounded-lg transition-colors whitespace-nowrap shrink-0 cursor-pointer"
                        >
                          <Square className="w-3.5 h-3.5" />
                          Stop 2048-bit run
                        </button>
                      )}
                    </div>

                    <button
                      type="button"
                      disabled={isTampering}
                      onClick={handleTamperCiphertext}
                      className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-medium text-[#DC2626] bg-[#FEF2F2] hover:bg-[#FEE2E2] border border-[#FECACA] rounded-lg transition-colors whitespace-nowrap shrink-0 cursor-pointer"
                    >
                      <ShieldAlert className="w-3.5 h-3.5" />
                      Flip 1 Bit (Tamper Test)
                    </button>
                  </div>

                  {/* Attack Result Comparison Table matching Screen 4 */}
                  <div className="border border-[#DCE1E8] rounded-lg overflow-hidden">
                    <table className="w-full text-left border-collapse">
                      <thead>
                        <tr className="bg-[#EEF2F6] border-b border-[#DCE1E8] text-xs font-semibold text-[#475569]">
                          <th className="py-2.5 px-4">Target key</th>
                          <th className="py-2.5 px-4">n size</th>
                          <th className="py-2.5 px-4">Factored?</th>
                          <th className="py-2.5 px-4">Result</th>
                        </tr>
                      </thead>
                      <tbody className="divide-y divide-[#E8ECF2] text-sm">
                        <tr>
                          <td className="py-3 px-4 font-medium text-[#0D1F33]">Test key</td>
                          <td className="py-3 px-4 font-mono text-xs text-[#475569] tabular-nums">
                            {targetPaper.receiverTestPublicKeySnapshot.bits} bits
                          </td>
                          <td className="py-3 px-4 text-[#475569] tabular-nums">
                            {attack.testKey.status === 'idle' && 'Not tested yet'}
                            {attack.testKey.status === 'running' && 'Running Pollard rho...'}
                            {attack.testKey.status === 'broken' &&
                              `Yes, in ${attack.testKey.elapsedSec} s`}
                          </td>
                          <td className="py-3 px-4 font-semibold">
                            {attack.testKey.status === 'broken' ? (
                              <span className="text-[#DC2626]">Broken</span>
                            ) : (
                              <span className="text-[#94A3B8]">Pending</span>
                            )}
                          </td>
                        </tr>
                        <tr>
                          <td className="py-3 px-4 font-medium text-[#0D1F33]">Real key</td>
                          <td className="py-3 px-4 font-mono text-xs text-[#475569] tabular-nums">
                            {targetPaper.receiverPublicKeySnapshot.bits} bits
                          </td>
                          <td className="py-3 px-4 text-[#475569] tabular-nums">
                            {attack.realKey.status === 'idle' && 'Not tested yet'}
                            {attack.realKey.status === 'running' &&
                              `Testing... ${attack.realKey.elapsedSec}s / 60s (${attack.realKey.iterations.toLocaleString()} ops)`}
                            {attack.realKey.status === 'secure' &&
                              `No, stopped at ${attack.realKey.elapsedSec} s`}
                          </td>
                          <td className="py-3 px-4 font-semibold">
                            {attack.realKey.status === 'secure' ? (
                              <span className="text-[#147A5B]">Secure</span>
                            ) : attack.realKey.status === 'running' ? (
                              <span className="text-[#D97706]">Resisting</span>
                            ) : (
                              <span className="text-[#94A3B8]">Pending</span>
                            )}
                          </td>
                        </tr>
                      </tbody>
                    </table>
                  </div>

                  {/* Step-by-step Recovery Readout for Broken Test Key */}
                  {attack.testKey.status === 'broken' && (
                    <div className="border border-[#DCE1E8] rounded-lg p-4 bg-[#FAFBFD] space-y-3">
                      <div className="flex items-center gap-2 text-xs font-semibold text-[#DC2626]">
                        <Unlock className="w-3.5 h-3.5" />
                        48-bit Test Key Factorization & Recovery Steps
                      </div>
                      <div className="space-y-2 text-xs font-mono">
                        <div className="flex flex-wrap justify-between gap-2">
                          <span className="text-[#526071]">1. Factored p & q:</span>
                          <span className="text-[#0D1F33]">
                            p = 0x{attack.testKey.p}, q = 0x{attack.testKey.q}
                          </span>
                        </div>
                        <div className="flex flex-wrap justify-between gap-2">
                          <span className="text-[#526071]">2. Private exponent d:</span>
                          <span className="text-[#0D1F33]">0x{attack.testKey.d}</span>
                        </div>
                        <div className="flex flex-wrap justify-between gap-2">
                          <span className="text-[#526071]">3. Recovered AES key:</span>
                          <span className="text-[#0D1F33]">
                            {formatHexPreview(attack.testKey.aesKeyHex ?? '', 10, 8)}
                          </span>
                        </div>
                      </div>
                      <div className="pt-1 space-y-1">
                        <div className="text-xs font-semibold text-[#0D1F33]">
                          4. Recovered paper (via broken 48-bit key):
                        </div>
                        <pre className="p-3 bg-white border border-[#DCE1E8] rounded-md text-xs font-mono text-[#0D1F33] whitespace-pre-wrap max-h-44 overflow-y-auto">
                          {attack.testKey.recoveredText}
                        </pre>
                      </div>
                    </div>
                  )}
                </>
              )}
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
                  Add a <strong className="text-[#0D1F33] font-semibold">third role</strong>, Attacker, with its own login.
                </p>
              </li>
              <li className="flex items-start gap-3.5">
                <span className="w-7 h-7 rounded-full bg-[#0D1F33] text-white text-xs font-bold flex items-center justify-center shrink-0 mt-0.5 tabular-nums">
                  2
                </span>
                <p className="text-sm text-[#475569] leading-relaxed">
                  Show <strong className="text-[#0D1F33] font-semibold">only what the teacher sent</strong>: encrypted values and the public key.
                </p>
              </li>
              <li className="flex items-start gap-3.5">
                <span className="w-7 h-7 rounded-full bg-[#0D1F33] text-white text-xs font-bold flex items-center justify-center shrink-0 mt-0.5 tabular-nums">
                  3
                </span>
                <p className="text-sm text-[#475569] leading-relaxed">
                  Run the attack on the <strong className="text-[#0D1F33] font-semibold">test key</strong> (48-bit) and on the{' '}
                  <strong className="text-[#0D1F33] font-semibold">real key</strong> (2048-bit).
                </p>
              </li>
              <li className="flex items-start gap-3.5">
                <span className="w-7 h-7 rounded-full bg-[#0D1F33] text-white text-xs font-bold flex items-center justify-center shrink-0 mt-0.5 tabular-nums">
                  4
                </span>
                <p className="text-sm text-[#475569] leading-relaxed">
                  Display every step: <span className="font-mono text-xs text-[#0D1F33]">p</span> and{' '}
                  <span className="font-mono text-xs text-[#0D1F33]">q</span>,{' '}
                  <span className="font-mono text-xs text-[#0D1F33]">d</span>, the AES key, and the recovered paper.
                </p>
              </li>
            </ol>
          </div>
        </div>
      )}
    </div>
  );
};
