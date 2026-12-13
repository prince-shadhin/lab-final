import React, { useEffect, useState } from 'react';
import { Check, Download, FileText, Lock, ShieldAlert, X } from 'lucide-react';
import { EncryptedPaperRecord, LocalKeyVaultEntry, ServerUser } from '../types';
import { formatHexPreview } from '../crypto/bigIntMath';

interface ControllerInboxScreenProps {
  users: ServerUser[];
  papers: EncryptedPaperRecord[];
  activeUser: ServerUser | null;
  vault: Record<string, LocalKeyVaultEntry>;
  onSwitchUser: (user: ServerUser) => void;
  onPaperTampered: (updated: EncryptedPaperRecord) => void;
  onNavigate: (tab: 'register' | 'upload' | 'inbox' | 'attacker' | 'python') => void;
}

interface VerificationOutcome {
  paperId: string;
  status: 'verified' | 'tampered' | 'unreadable';
  crtDurationMs: number;
  aesDecrypted: boolean;
  signatureValid: boolean;
  computedHashHex?: string;
  plaintextBytes?: Uint8Array;
  reason?: string;
}

function base64ToUint8(b64: string): Uint8Array {
  const binary = atob(b64);
  const out = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    out[i] = binary.charCodeAt(i);
  }
  return out;
}

export const ControllerInboxScreen: React.FC<ControllerInboxScreenProps> = ({
  users,
  papers,
  activeUser,
  vault,
  onSwitchUser,
  onPaperTampered,
  onNavigate,
}) => {
  const controllers = users.filter((u) => u.role === 'controller' && vault[u.id]);
  const activeController =
    activeUser?.role === 'controller' && vault[activeUser.id]
      ? activeUser
      : controllers[0] ?? null;

  const controllerPapers = activeController
    ? papers.filter((p) => p.receiverId === activeController.id)
    : [];

  const [outcomes, setOutcomes] = useState<Record<string, VerificationOutcome>>({});
  const [selectedPaperId, setSelectedPaperId] = useState<string | null>(null);
  const [openedPaperId, setOpenedPaperId] = useState<string | null>(null);
  const [isTampering, setIsTampering] = useState(false);

  // Run Python CRT decryption + AES decryption + SHA-256 + ElGamal verification
  useEffect(() => {
    let cancelled = false;
    async function verifyAll() {
      if (!activeController) return;
      const controllerKeys = vault[activeController.id];
      if (!controllerKeys) return;

      const next: Record<string, VerificationOutcome> = {};

      for (const paper of controllerPapers) {
        const sender = users.find((u) => u.id === paper.senderId);
        if (!sender) {
          next[paper.id] = {
            paperId: paper.id,
            status: 'tampered',
            crtDurationMs: 0,
            aesDecrypted: false,
            signatureValid: false,
            reason: 'Sender public key not found on server.',
          };
          continue;
        }

        try {
          const res = await fetch('/api/python/decrypt-verify', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({
              paper,
              controllerRsaPrivateKey: controllerKeys.rsaPrivateKey,
              senderElgamalPublicKey: sender.elgamalPublicKey,
            }),
          });
          const data = await res.json();

          next[paper.id] = {
            paperId: paper.id,
            status: data.status === 'verified' ? 'verified' : 'tampered',
            crtDurationMs: data.crtDurationMs ?? 0,
            aesDecrypted: Boolean(data.aesDecrypted),
            signatureValid: Boolean(data.signatureValid),
            computedHashHex: data.computedHashHex,
            plaintextBytes:
              data.status === 'verified' && data.plaintextBase64
                ? base64ToUint8(data.plaintextBase64)
                : undefined,
            reason: data.reason ?? undefined,
          };
        } catch (err) {
          next[paper.id] = {
            paperId: paper.id,
            status: 'tampered',
            crtDurationMs: 0,
            aesDecrypted: false,
            signatureValid: false,
            reason:
              err instanceof Error
                ? err.message
                : 'Decryption or signature check failed.',
          };
        }
      }

      if (!cancelled) {
        setOutcomes(next);
      }
    }

    verifyAll();
    return () => {
      cancelled = true;
    };
  }, [activeController?.id, papers, users, vault]);

  useEffect(() => {
    if (controllerPapers.length > 0 && !controllerPapers.some((p) => p.id === selectedPaperId)) {
      setSelectedPaperId(controllerPapers[0].id);
      setOpenedPaperId(null);
    } else if (controllerPapers.length === 0) {
      setSelectedPaperId(null);
      setOpenedPaperId(null);
    }
  }, [controllerPapers, selectedPaperId]);

  const selectedPaper = controllerPapers.find((p) => p.id === selectedPaperId) ?? null;
  const selectedOutcome = selectedPaper ? outcomes[selectedPaper.id] : undefined;

  const handleSimulateTamper = async (paperId: string) => {
    setIsTampering(true);
    try {
      const res = await fetch(`/api/papers/${paperId}/tamper`, { method: 'POST' });
      const data = await res.json();
      if (res.ok && data.paper) {
        onPaperTampered(data.paper as EncryptedPaperRecord);
        if (openedPaperId === paperId) {
          setOpenedPaperId(null);
        }
      }
    } finally {
      setIsTampering(false);
    }
  };

  const handleDownloadPaper = (paper: EncryptedPaperRecord, bytes: Uint8Array) => {
    const copy = new Uint8Array(bytes);
    const blob = new Blob([copy.buffer], { type: paper.mimeType || 'application/octet-stream' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = paper.fileName;
    a.click();
    URL.revokeObjectURL(url);
  };

  const renderPaperContent = (paper: EncryptedPaperRecord, bytes: Uint8Array) => {
    const isTextLike =
      paper.mimeType.startsWith('text/') ||
      /\.(txt|md|csv|json)$/i.test(paper.fileName);

    if (isTextLike) {
      const text = new TextDecoder().decode(bytes);
      return (
        <pre className="p-4 bg-[#FAF9F5] border border-[#DCE1E8] rounded-lg text-xs font-mono text-[#0D1F33] whitespace-pre-wrap leading-relaxed max-h-80 overflow-y-auto">
          {text}
        </pre>
      );
    }

    return (
      <div className="p-4 bg-[#FAF9F5] border border-[#DCE1E8] rounded-lg flex items-center justify-between gap-4">
        <div className="text-xs text-[#475569]">
          <p className="font-semibold text-[#0D1F33]">{paper.fileName}</p>
          <p className="mt-0.5 tabular-nums">
            Verified binary document ({bytes.length.toLocaleString()} bytes)
          </p>
        </div>
        <button
          type="button"
          onClick={() => handleDownloadPaper(paper, bytes)}
          className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-semibold text-white bg-[#147A5B] hover:bg-[#0F6349] rounded-md cursor-pointer whitespace-nowrap shrink-0"
        >
          <Download className="w-3.5 h-3.5" />
          Download Paper
        </button>
      </div>
    );
  };

  return (
    <div className="space-y-8">
      <div className="max-w-2xl">
        <p className="text-xs font-semibold tracking-wide text-[#147A5B]">Step 3</p>
        <h1 className="mt-1 text-3xl font-bold tracking-tight text-[#0D1F33] text-balance">
          Exam controller opens and checks a paper
        </h1>
        <p className="mt-2 text-sm text-[#526071] leading-relaxed">
          Decrypt the AES key using RSA with the Chinese Remainder Theorem (CRT), decrypt the paper, and verify the teacher's ElGamal signature before opening.
        </p>
      </div>

      {!activeController ? (
        <div className="bg-white border border-[#DCE1E8] rounded-xl p-8 max-w-2xl space-y-4">
          <h2 className="text-base font-semibold text-[#0D1F33]">
            Exam Controller account required
          </h2>
          <p className="text-sm text-[#526071]">
            Register or unlock an Exam Controller account to verify and decrypt received question papers.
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
          {/* Main Controller Window Card */}
          <div className="lg:col-span-7 bg-white border border-[#DCE1E8] rounded-xl shadow-[0_8px_24px_rgba(13,31,51,0.05)] overflow-hidden">
            <div className="bg-[#EEF2F6] border-b border-[#DCE1E8] px-4 py-2.5 flex items-center justify-between gap-4">
              <div className="flex items-center gap-3">
                <div className="flex items-center gap-1.5" aria-hidden="true">
                  <span className="w-2.5 h-2.5 rounded-full bg-[#CBD5E1]" />
                  <span className="w-2.5 h-2.5 rounded-full bg-[#CBD5E1]" />
                  <span className="w-2.5 h-2.5 rounded-full bg-[#CBD5E1]" />
                </div>
                <span className="text-xs font-semibold text-[#475569]">
                  Exam Controller — Received papers
                </span>
              </div>

              {controllers.length > 1 ? (
                <select
                  value={activeController.id}
                  onChange={(e) => {
                    const found = controllers.find((c) => c.id === e.target.value);
                    if (found) onSwitchUser(found);
                  }}
                  className="text-xs bg-white border border-[#DCE1E8] rounded px-2 py-1 text-[#0D1F33]"
                >
                  {controllers.map((c) => (
                    <option key={c.id} value={c.id}>
                      Inbox: {c.fullName}
                    </option>
                  ))}
                </select>
              ) : (
                <span className="text-xs text-[#526071] whitespace-nowrap">
                  Controller: {activeController.fullName}
                </span>
              )}
            </div>

            <div className="p-6 space-y-6">
              {controllerPapers.length === 0 ? (
                <div className="py-10 text-center border border-dashed border-[#DCE1E8] rounded-lg space-y-3">
                  <p className="text-sm text-[#526071]">
                    No question papers have been sent to {activeController.fullName} yet.
                  </p>
                  <button
                    type="button"
                    onClick={() => onNavigate('upload')}
                    className="px-4 py-2 text-xs font-semibold text-white bg-[#147A5B] hover:bg-[#0F6349] rounded-lg cursor-pointer"
                  >
                    Send a paper as Teacher
                  </button>
                </div>
              ) : (
                <>
                  {/* Received Papers Table matching Screen 3 */}
                  <div className="border border-[#DCE1E8] rounded-lg overflow-hidden">
                    <table className="w-full text-left border-collapse">
                      <thead>
                        <tr className="bg-[#EEF2F6] border-b border-[#DCE1E8] text-xs font-semibold text-[#475569]">
                          <th className="py-2.5 px-4">Paper</th>
                          <th className="py-2.5 px-4">From</th>
                          <th className="py-2.5 px-4">Status</th>
                        </tr>
                      </thead>
                      <tbody className="divide-y divide-[#E8ECF2] text-sm">
                        {controllerPapers.map((paper) => {
                          const out = outcomes[paper.id];
                          const isSelected = paper.id === selectedPaperId;
                          return (
                            <tr
                              key={paper.id}
                              onClick={() => {
                                setSelectedPaperId(paper.id);
                                setOpenedPaperId(null);
                              }}
                              className={`cursor-pointer transition-colors ${
                                isSelected ? 'bg-[#F4F8F6]' : 'hover:bg-[#FAFBFD]'
                              }`}
                            >
                              <td className="py-3 px-4 font-medium text-[#0D1F33]">
                                {paper.title}
                              </td>
                              <td className="py-3 px-4 text-[#475569]">
                                {paper.senderName}
                              </td>
                              <td className="py-3 px-4 font-medium whitespace-nowrap">
                                {!out ? (
                                  <span className="text-xs text-[#64748B]">Checking...</span>
                                ) : out.status === 'verified' ? (
                                  <span className="inline-flex items-center gap-1.5 text-xs font-semibold text-[#147A5B]">
                                    <Check className="w-3.5 h-3.5" />
                                    Verified
                                  </span>
                                ) : (
                                  <span className="inline-flex items-center gap-1.5 text-xs font-semibold text-[#DC2626]">
                                    <X className="w-3.5 h-3.5" />
                                    Tampered
                                  </span>
                                )}
                              </td>
                            </tr>
                          );
                        })}
                      </tbody>
                    </table>
                  </div>

                  {/* Selected Paper Verification Panel matching Screen 3 */}
                  {selectedPaper && selectedOutcome && (
                    <div className="space-y-4">
                      <div className="flex flex-wrap items-center justify-between gap-3">
                        <h2 className="text-sm font-bold text-[#0D1F33]">
                          Opening {selectedPaper.title}
                        </h2>
                        <span className="text-xs text-[#526071] font-mono tabular-nums">
                          {selectedPaper.fileName} · {selectedPaper.fileSize} bytes
                        </span>
                      </div>

                      <div className="border border-[#DCE1E8] rounded-lg divide-y divide-[#E8ECF2] bg-[#FAFBFD]">
                        <div className="px-4 py-3 flex items-center justify-between gap-4">
                          <div className="flex items-center gap-2.5 text-sm text-[#0D1F33]">
                            <Check className="w-4 h-4 text-[#147A5B] shrink-0" />
                            <span>AES key decrypted with RSA (using CRT)</span>
                          </div>
                          <span className="font-mono text-xs text-[#526071] tabular-nums whitespace-nowrap shrink-0">
                            {selectedOutcome.crtDurationMs} ms
                          </span>
                        </div>

                        <div className="px-4 py-3 flex items-center justify-between gap-4">
                          <div className="flex items-center gap-2.5 text-sm text-[#0D1F33]">
                            {selectedOutcome.aesDecrypted ? (
                              <Check className="w-4 h-4 text-[#147A5B] shrink-0" />
                            ) : (
                              <X className="w-4 h-4 text-[#DC2626] shrink-0" />
                            )}
                            <span>Paper decrypted with AES</span>
                          </div>
                          <span className="font-mono text-xs text-[#526071] whitespace-nowrap shrink-0">
                            AES-256-CTR
                          </span>
                        </div>

                        <div className="px-4 py-3 flex items-center justify-between gap-4">
                          <div className="flex items-center gap-2.5 text-sm text-[#0D1F33]">
                            {selectedOutcome.signatureValid ? (
                              <Check className="w-4 h-4 text-[#147A5B] shrink-0" />
                            ) : (
                              <X className="w-4 h-4 text-[#DC2626] shrink-0" />
                            )}
                            <span
                              className={
                                selectedOutcome.signatureValid
                                  ? 'text-[#0D1F33]'
                                  : 'text-[#DC2626] font-medium'
                              }
                            >
                              {selectedOutcome.signatureValid
                                ? 'Hash matches and ElGamal signature is valid'
                                : 'Hash or ElGamal signature failed — marked Tampered'}
                            </span>
                          </div>
                          {selectedOutcome.computedHashHex && (
                            <span className="font-mono text-xs text-[#526071] tabular-nums whitespace-nowrap shrink-0">
                              {formatHexPreview(selectedOutcome.computedHashHex, 4, 4)}
                            </span>
                          )}
                        </div>
                      </div>

                      <div className="flex flex-wrap items-center justify-between gap-3 pt-1">
                        <div className="flex items-center gap-3">
                          {selectedOutcome.status === 'verified' ? (
                            <button
                              type="button"
                              onClick={() =>
                                setOpenedPaperId(
                                  openedPaperId === selectedPaper.id ? null : selectedPaper.id
                                )
                              }
                              className="inline-flex items-center gap-2 px-5 py-2.5 text-sm font-semibold text-white bg-[#147A5B] hover:bg-[#0F6349] rounded-lg transition-colors whitespace-nowrap shrink-0 cursor-pointer"
                            >
                              <FileText className="w-4 h-4" />
                              {openedPaperId === selectedPaper.id ? 'Hide paper' : 'Open paper'}
                            </button>
                          ) : (
                            <button
                              type="button"
                              disabled
                              className="inline-flex items-center gap-2 px-5 py-2.5 text-sm font-semibold text-[#94A3B8] bg-[#F1F5F9] border border-[#DCE1E8] rounded-lg cursor-not-allowed whitespace-nowrap shrink-0"
                            >
                              <Lock className="w-4 h-4" />
                              Blocked (Tampered)
                            </button>
                          )}

                          {selectedOutcome.status === 'verified' &&
                            selectedOutcome.plaintextBytes && (
                              <button
                                type="button"
                                onClick={() =>
                                  handleDownloadPaper(
                                    selectedPaper,
                                    selectedOutcome.plaintextBytes!
                                  )
                                }
                                className="inline-flex items-center gap-1.5 px-3.5 py-2.5 text-xs font-medium text-[#0D1F33] bg-[#F8FAFC] hover:bg-[#EEF2F6] border border-[#DCE1E8] rounded-lg transition-colors whitespace-nowrap shrink-0 cursor-pointer"
                              >
                                <Download className="w-3.5 h-3.5" />
                                Download
                              </button>
                            )}
                        </div>

                        <button
                          type="button"
                          disabled={isTampering}
                          onClick={() => handleSimulateTamper(selectedPaper.id)}
                          className="inline-flex items-center gap-1.5 px-3 py-2 text-xs font-medium text-[#DC2626] bg-[#FEF2F2] hover:bg-[#FEE2E2] border border-[#FECACA] rounded-lg transition-colors whitespace-nowrap shrink-0 cursor-pointer"
                        >
                          <ShieldAlert className="w-3.5 h-3.5" />
                          {selectedOutcome.status === 'tampered'
                            ? 'Flip Bit Again (Restore/Test)'
                            : 'Simulate Tampering (Flip 1 Bit)'}
                        </button>
                      </div>

                      {selectedOutcome.status === 'tampered' && (
                        <div className="p-3.5 bg-[#FEF2F2] border border-[#FECACA] rounded-lg text-xs text-[#991B1B]">
                          Security policy enforced: Verification failed ({selectedOutcome.reason}). SecureExam refuses to open tampered papers.
                        </div>
                      )}

                      {openedPaperId === selectedPaper.id &&
                        selectedOutcome.status === 'verified' &&
                        selectedOutcome.plaintextBytes && (
                          <div className="pt-2 space-y-2">
                            <div className="flex items-center justify-between text-xs text-[#526071]">
                              <span className="font-semibold text-[#0D1F33]">
                                Decrypted Question Paper
                              </span>
                              <span>Signed by {selectedPaper.senderName}</span>
                            </div>
                            {renderPaperContent(selectedPaper, selectedOutcome.plaintextBytes)}
                          </div>
                        )}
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
                  List every paper sent to the controller with a{' '}
                  <strong className="text-[#0D1F33] font-semibold">Verified</strong> or{' '}
                  <strong className="text-[#0D1F33] font-semibold">Tampered</strong> label.
                </p>
              </li>
              <li className="flex items-start gap-3.5">
                <span className="w-7 h-7 rounded-full bg-[#0D1F33] text-white text-xs font-bold flex items-center justify-center shrink-0 mt-0.5 tabular-nums">
                  2
                </span>
                <p className="text-sm text-[#475569] leading-relaxed">
                  Use <strong className="text-[#0D1F33] font-semibold">CRT</strong> (Chinese Remainder Theorem) to make RSA decryption faster.
                </p>
              </li>
              <li className="flex items-start gap-3.5">
                <span className="w-7 h-7 rounded-full bg-[#0D1F33] text-white text-xs font-bold flex items-center justify-center shrink-0 mt-0.5 tabular-nums">
                  3
                </span>
                <p className="text-sm text-[#475569] leading-relaxed">
                  If the hash or ElGamal signature fails, mark the paper{' '}
                  <strong className="text-[#0D1F33] font-semibold">Tampered</strong> and do not open it.
                </p>
              </li>
            </ol>
          </div>
        </div>
      )}
    </div>
  );
};
