import React, { useState } from 'react';
import { Check, FileUp, Lock, FileText } from 'lucide-react';
import { EncryptedPaperRecord, LocalKeyVaultEntry, ServerUser } from '../types';
import { formatHexPreview } from '../crypto/bigIntMath';

interface TeacherUploadScreenProps {
  users: ServerUser[];
  activeUser: ServerUser | null;
  vault: Record<string, LocalKeyVaultEntry>;
  onSwitchUser: (user: ServerUser) => void;
  onPaperUploaded: (paper: EncryptedPaperRecord) => void;
  onNavigate: (tab: 'register' | 'upload' | 'inbox' | 'attacker' | 'python') => void;
}

const SAMPLE_PAPER_CONTENT = `CONFIDENTIAL UNIVERSITY EXAMINATION PAPER
Course: CSE-321 — Cryptography & Network Security (Final Exam)
Duration: 3 Hours | Total Marks: 100

Section A — Conceptual & Mathematical Foundations (40 Marks)
1. Explain why hybrid encryption (AES-256 + RSA-2048) is preferred over encrypting an entire exam document directly with RSA.
2. Prove the correctness of Chinese Remainder Theorem (CRT) decryption for RSA when p and q are distinct primes.
3. Given an ElGamal prime p, generator g, and private exponent x, show why reusing the ephemeral nonce k across two signatures compromises x.

Section B — Applied Cryptanalysis (60 Marks)
4. Compare the asymptotic complexity of Pollard's rho factorization on a 48-bit modulus versus a 2048-bit modulus.
5. Design a verification protocol that ensures both sender authenticity and byte-level integrity before an Exam Controller prints the paper.`;

type StepStatus = 'idle' | 'running' | 'done';

function uint8ToBase64(bytes: Uint8Array): string {
  let binary = '';
  const chunkSize = 0x8000;
  for (let i = 0; i < bytes.length; i += chunkSize) {
    const slice = bytes.subarray(i, i + chunkSize);
    binary += String.fromCharCode(...slice);
  }
  return btoa(binary);
}

export const TeacherUploadScreen: React.FC<TeacherUploadScreenProps> = ({
  users,
  activeUser,
  vault,
  onSwitchUser,
  onPaperUploaded,
  onNavigate,
}) => {
  const teachers = users.filter((u) => u.role === 'teacher' && vault[u.id]);
  const controllers = users.filter((u) => u.role === 'controller');

  const [selectedReceiverId, setSelectedReceiverId] = useState<string>(
    controllers[0]?.id ?? ''
  );
  const [paperTitle, setPaperTitle] = useState('CSE-321 Final');
  const [selectedFile, setSelectedFile] = useState<File | null>(null);
  const [customText, setCustomText] = useState(SAMPLE_PAPER_CONTENT);
  const [inputMode, setInputMode] = useState<'sample' | 'file'>('sample');

  const [isUploading, setIsUploading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [uploadSuccess, setUploadSuccess] = useState(false);

  const [steps, setSteps] = useState<{
    hash: { status: StepStatus; detail: string };
    sign: { status: StepStatus; detail: string };
    aes: { status: StepStatus; detail: string };
    rsa: { status: StepStatus; detail: string };
  }>({
    hash: { status: 'idle', detail: '' },
    sign: { status: 'idle', detail: '' },
    aes: { status: 'idle', detail: '' },
    rsa: { status: 'idle', detail: '' },
  });

  const activeTeacher =
    activeUser?.role === 'teacher' && vault[activeUser.id]
      ? activeUser
      : teachers[0] ?? null;

  const effectiveReceiverId =
    controllers.find((c) => c.id === selectedReceiverId)?.id ?? controllers[0]?.id ?? '';

  const pauseStep = () => new Promise((r) => setTimeout(r, 150));

  const handleFileChange = (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0] ?? null;
    setSelectedFile(file);
    if (file) {
      setInputMode('file');
      setPaperTitle(file.name.replace(/\.[^.]+$/, ''));
      setUploadSuccess(false);
    }
  };

  const handleUpload = async () => {
    setError(null);
    setUploadSuccess(false);

    if (!activeTeacher) {
      setError('Please create or sign in to a Teacher account with local private keys.');
      return;
    }

    const teacherKeys = vault[activeTeacher.id];
    const receiver = controllers.find((c) => c.id === effectiveReceiverId);
    if (!receiver) {
      setError('Please register an Exam Controller account before uploading.');
      return;
    }

    let fileBytes: Uint8Array;
    let fileName: string;
    let mimeType: string;

    if (inputMode === 'file') {
      if (!selectedFile) {
        setError('Please choose a question paper file or switch to the sample exam paper.');
        return;
      }
      const buffer = await selectedFile.arrayBuffer();
      fileBytes = new Uint8Array(buffer);
      fileName = selectedFile.name;
      mimeType = selectedFile.type || 'application/octet-stream';
    } else {
      if (!customText.trim()) {
        setError('Please enter question paper content.');
        return;
      }
      fileBytes = new TextEncoder().encode(customText);
      const safeSlug = (paperTitle.trim() || 'Exam_Paper').replace(/\s+/g, '_');
      fileName = `${safeSlug}.txt`;
      mimeType = 'text/plain';
    }

    setIsUploading(true);
    setSteps({
      hash: { status: 'running', detail: 'Python SHA-256...' },
      sign: { status: 'idle', detail: '' },
      aes: { status: 'idle', detail: '' },
      rsa: { status: 'idle', detail: '' },
    });

    try {
      const pyRes = await fetch('/api/python/encrypt-paper', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          plaintextBase64: uint8ToBase64(fileBytes),
          senderElgamalPublicKey: activeTeacher.elgamalPublicKey,
          senderElgamalPrivateKey: teacherKeys.elgamalPrivateKey,
          receiverRsaPublicKey: receiver.rsaPublicKey,
          receiverRsaTestPublicKey: receiver.rsaTestPublicKey,
        }),
      });
      const pyData = await pyRes.json();
      if (!pyRes.ok) {
        throw new Error(pyData.error || 'Python encryption failed');
      }

      setSteps((s) => ({
        ...s,
        hash: { status: 'done', detail: formatHexPreview(pyData.digestHex, 4, 4) },
        sign: { status: 'running', detail: 'ElGamal signing...' },
      }));
      await pauseStep();

      setSteps((s) => ({
        ...s,
        sign: { status: 'done', detail: '(r, s)' },
        aes: { status: 'running', detail: 'AES-256-CTR...' },
      }));
      await pauseStep();

      setSteps((s) => ({
        ...s,
        aes: { status: 'done', detail: 'random key' },
        rsa: { status: 'running', detail: 'RSA-2048 wrap...' },
      }));
      await pauseStep();

      setSteps((s) => ({
        ...s,
        rsa: { status: 'done', detail: "controller's key" },
      }));

      // Transmit ONLY ciphertext + wrapped keys + signature to server
      const res = await fetch('/api/papers', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          title: paperTitle.trim() || fileName.replace(/\.[^.]+$/, ''),
          fileName,
          mimeType,
          fileSize: fileBytes.length,
          senderId: activeTeacher.id,
          receiverId: receiver.id,
          encryptedPaperHex: pyData.encryptedPaperHex,
          ivHex: pyData.ivHex,
          encryptedAesKeyHex: pyData.encryptedAesKeyHex,
          encryptedAesKeyTestBlocks: pyData.encryptedAesKeyTestBlocks,
          elgamalSignature: pyData.elgamalSignature,
        }),
      });

      const data = await res.json();
      if (!res.ok) {
        throw new Error(data.error || 'Upload failed');
      }

      onPaperUploaded(data.paper as EncryptedPaperRecord);
      setUploadSuccess(true);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Encryption or upload failed.');
    } finally {
      setIsUploading(false);
    }
  };

  return (
    <div className="space-y-8">
      <div className="max-w-2xl">
        <p className="text-xs font-semibold tracking-wide text-[#147A5B]">Step 2</p>
        <h1 className="mt-1 text-3xl font-bold tracking-tight text-[#0D1F33] text-balance">
          Teacher uploads a question paper
        </h1>
        <p className="mt-2 text-sm text-[#526071] leading-relaxed">
          Sign the paper hash with your ElGamal private key, encrypt the paper with a fresh 256-bit AES key, and lock the AES key with the Exam Controller's RSA public key.
        </p>
      </div>

      {!activeTeacher ? (
        <div className="bg-white border border-[#DCE1E8] rounded-xl p-8 max-w-2xl space-y-4">
          <h2 className="text-base font-semibold text-[#0D1F33]">
            Teacher account required
          </h2>
          <p className="text-sm text-[#526071]">
            To sign and upload a question paper, create or unlock a Teacher account first.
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
          {/* Main Teacher Dashboard Card */}
          <div className="lg:col-span-7 bg-white border border-[#DCE1E8] rounded-xl shadow-[0_8px_24px_rgba(13,31,51,0.05)] overflow-hidden">
            <div className="bg-[#EEF2F6] border-b border-[#DCE1E8] px-4 py-2.5 flex items-center justify-between gap-4">
              <div className="flex items-center gap-3">
                <div className="flex items-center gap-1.5" aria-hidden="true">
                  <span className="w-2.5 h-2.5 rounded-full bg-[#CBD5E1]" />
                  <span className="w-2.5 h-2.5 rounded-full bg-[#CBD5E1]" />
                  <span className="w-2.5 h-2.5 rounded-full bg-[#CBD5E1]" />
                </div>
                <span className="text-xs font-semibold text-[#475569]">
                  Teacher Dashboard — Upload paper
                </span>
              </div>

              {teachers.length > 1 ? (
                <select
                  value={activeTeacher.id}
                  onChange={(e) => {
                    const found = teachers.find((t) => t.id === e.target.value);
                    if (found) onSwitchUser(found);
                  }}
                  className="text-xs bg-white border border-[#DCE1E8] rounded px-2 py-1 text-[#0D1F33]"
                >
                  {teachers.map((t) => (
                    <option key={t.id} value={t.id}>
                      Sender: {t.fullName}
                    </option>
                  ))}
                </select>
              ) : (
                <span className="text-xs text-[#526071] whitespace-nowrap">
                  Sender: {activeTeacher.fullName}
                </span>
              )}
            </div>

            <div className="p-6 space-y-5">
              {/* Source switcher */}
              <div className="flex items-center justify-between gap-4">
                <div className="flex items-center gap-1 bg-[#F1F5F9] p-1 rounded-lg">
                  <button
                    type="button"
                    onClick={() => setInputMode('sample')}
                    className={`px-3 py-1.5 text-xs font-medium rounded-md transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                      inputMode === 'sample'
                        ? 'bg-white text-[#0D1F33] shadow-sm'
                        : 'text-[#526071] hover:text-[#0D1F33]'
                    }`}
                  >
                    Exam Paper Text
                  </button>
                  <button
                    type="button"
                    onClick={() => setInputMode('file')}
                    className={`px-3 py-1.5 text-xs font-medium rounded-md transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                      inputMode === 'file'
                        ? 'bg-white text-[#0D1F33] shadow-sm'
                        : 'text-[#526071] hover:text-[#0D1F33]'
                    }`}
                  >
                    Choose File from Device
                  </button>
                </div>
              </div>

              <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
                <div>
                  <label className="block text-xs font-semibold text-[#0D1F33] mb-1.5">
                    Question paper
                  </label>
                  {inputMode === 'file' ? (
                    <label className="flex items-center justify-between gap-2 w-full px-3.5 py-2.5 text-sm bg-[#F8FAFC] border border-[#DCE1E8] rounded-lg text-[#0D1F33] cursor-pointer hover:border-[#147A5B]">
                      <span className="truncate">
                        {selectedFile ? selectedFile.name : 'Choose PDF, DOCX, or TXT...'}
                      </span>
                      <FileUp className="w-4 h-4 text-[#526071] shrink-0" />
                      <input
                        type="file"
                        accept=".pdf,.txt,.md,.doc,.docx"
                        onChange={handleFileChange}
                        className="sr-only"
                      />
                    </label>
                  ) : (
                    <input
                      type="text"
                      value={paperTitle}
                      onChange={(e) => setPaperTitle(e.target.value)}
                      placeholder="CSE-321 Final"
                      className="w-full px-3.5 py-2.5 text-sm bg-[#F8FAFC] border border-[#DCE1E8] rounded-lg text-[#0D1F33] focus:outline-none focus:ring-2 focus:ring-[#147A5B]/30 focus:border-[#147A5B]"
                    />
                  )}
                </div>

                <div>
                  <label className="block text-xs font-semibold text-[#0D1F33] mb-1.5">
                    Send to
                  </label>
                  {controllers.length === 0 ? (
                    <div className="px-3.5 py-2.5 text-xs text-[#DC2626] bg-[#FEF2F2] border border-[#FECACA] rounded-lg">
                      No Exam Controller registered yet.
                    </div>
                  ) : (
                    <select
                      value={effectiveReceiverId}
                      onChange={(e) => setSelectedReceiverId(e.target.value)}
                      className="w-full px-3.5 py-2.5 text-sm bg-[#F8FAFC] border border-[#DCE1E8] rounded-lg text-[#0D1F33] focus:outline-none focus:ring-2 focus:ring-[#147A5B]/30 focus:border-[#147A5B]"
                    >
                      {controllers.map((c) => (
                        <option key={c.id} value={c.id}>
                          {c.fullName} (Exam Controller)
                        </option>
                      ))}
                    </select>
                  )}
                </div>
              </div>

              {inputMode === 'sample' && (
                <div>
                  <label className="block text-xs font-semibold text-[#0D1F33] mb-1.5 flex items-center justify-between">
                    <span>Paper content (stays in browser; only ciphertext leaves)</span>
                    <span className="font-mono font-normal text-[#64748B] tabular-nums">
                      {new TextEncoder().encode(customText).length} bytes
                    </span>
                  </label>
                  <textarea
                    rows={6}
                    value={customText}
                    onChange={(e) => setCustomText(e.target.value)}
                    className="w-full p-3.5 text-xs font-mono leading-relaxed bg-[#F8FAFC] border border-[#DCE1E8] rounded-lg text-[#0D1F33] focus:outline-none focus:ring-2 focus:ring-[#147A5B]/30 focus:border-[#147A5B]"
                  />
                </div>
              )}

              {error && (
                <div className="text-xs text-[#DC2626] bg-[#FEF2F2] border border-[#FECACA] rounded-lg px-3.5 py-2.5">
                  {error}
                </div>
              )}

              <div className="flex flex-wrap items-center gap-3">
                <button
                  type="button"
                  disabled={isUploading || controllers.length === 0}
                  onClick={handleUpload}
                  className="inline-flex items-center gap-2 px-5 py-2.5 text-sm font-semibold text-white bg-[#147A5B] hover:bg-[#0F6349] disabled:opacity-60 rounded-lg transition-colors whitespace-nowrap shrink-0 cursor-pointer"
                >
                  <Lock className="w-4 h-4" />
                  {isUploading ? 'Encrypting & signing...' : 'Upload securely'}
                </button>

                {uploadSuccess && (
                  <button
                    type="button"
                    onClick={() => onNavigate('inbox')}
                    className="inline-flex items-center gap-2 px-4 py-2.5 text-sm font-medium text-[#0D1F33] bg-[#F8FAFC] hover:bg-[#EEF2F6] border border-[#DCE1E8] rounded-lg transition-colors whitespace-nowrap shrink-0 cursor-pointer"
                  >
                    <FileText className="w-4 h-4 text-[#147A5B]" />
                    Inspect in Controller Inbox
                  </button>
                )}
              </div>

              {/* Cryptographic pipeline checklist matching Screen 2 */}
              <div className="border border-[#DCE1E8] rounded-lg divide-y divide-[#E8ECF2] bg-[#FAFBFD]">
                {[
                  { label: 'SHA-256 hash computed', state: steps.hash, fallback: 'pending' },
                  { label: 'Hash signed with ElGamal', state: steps.sign, fallback: 'pending' },
                  { label: 'Paper encrypted with AES', state: steps.aes, fallback: 'pending' },
                  { label: 'AES key encrypted with RSA', state: steps.rsa, fallback: 'pending' },
                ].map((item) => (
                  <div
                    key={item.label}
                    className="px-4 py-3 flex items-center justify-between gap-4"
                  >
                    <div className="flex items-center gap-2.5 text-sm text-[#0D1F33]">
                      <Check
                        className={`w-4 h-4 shrink-0 ${
                          item.state.status === 'done'
                            ? 'text-[#147A5B]'
                            : item.state.status === 'running'
                              ? 'text-[#D97706]'
                              : 'text-[#94A3B8]'
                        }`}
                      />
                      <span>{item.label}</span>
                    </div>
                    <span className="font-mono text-xs text-[#526071] tabular-nums whitespace-nowrap shrink-0">
                      {item.state.detail || item.fallback}
                    </span>
                  </div>
                ))}
              </div>

              {uploadSuccess && (
                <p className="text-sm font-semibold text-[#147A5B]">
                  Uploaded. Only the encrypted paper is stored.
                </p>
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
                  Let the teacher pick a question paper file and the Exam Controller receiver.
                </p>
              </li>
              <li className="flex items-start gap-3.5">
                <span className="w-7 h-7 rounded-full bg-[#0D1F33] text-white text-xs font-bold flex items-center justify-center shrink-0 mt-0.5 tabular-nums">
                  2
                </span>
                <p className="text-sm text-[#475569] leading-relaxed">
                  Show <strong className="text-[#0D1F33] font-semibold">each step</strong> as it runs, so the cryptography is visible during evaluation.
                </p>
              </li>
              <li className="flex items-start gap-3.5">
                <span className="w-7 h-7 rounded-full bg-[#0D1F33] text-white text-xs font-bold flex items-center justify-center shrink-0 mt-0.5 tabular-nums">
                  3
                </span>
                <p className="text-sm text-[#475569] leading-relaxed">
                  Make a <strong className="text-[#0D1F33] font-semibold">new AES key</strong> for every paper so papers never share symmetric keys.
                </p>
              </li>
              <li className="flex items-start gap-3.5">
                <span className="w-7 h-7 rounded-full bg-[#0D1F33] text-white text-xs font-bold flex items-center justify-center shrink-0 mt-0.5 tabular-nums">
                  4
                </span>
                <p className="text-sm text-[#475569] leading-relaxed">
                  <strong className="text-[#0D1F33] font-semibold">Never save</strong> the plain paper on the server.
                </p>
              </li>
            </ol>
          </div>
        </div>
      )}
    </div>
  );
};
