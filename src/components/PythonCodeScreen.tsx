import React, { useEffect, useState } from 'react';
import { Check, Copy, FileCode2 } from 'lucide-react';

interface PythonSourceFile {
  name: string;
  content: string;
}

export const PythonCodeScreen: React.FC = () => {
  const [files, setFiles] = useState<PythonSourceFile[]>([]);
  const [selectedName, setSelectedName] = useState<string>('');
  const [copied, setCopied] = useState(false);
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    fetch('/api/python/sources')
      .then((res) => res.json())
      .then((data) => {
        const list: PythonSourceFile[] = Array.isArray(data.files) ? data.files : [];
        setFiles(list);
        if (list.length > 0) setSelectedName(list[0].name);
      })
      .finally(() => setLoading(false));
  }, []);

  const currentFile = files.find((f) => f.name === selectedName) ?? files[0] ?? null;

  const handleCopy = async () => {
    if (!currentFile) return;
    await navigator.clipboard.writeText(currentFile.content);
    setCopied(true);
    setTimeout(() => setCopied(false), 1800);
  };

  return (
    <div className="space-y-8">
      <div className="max-w-2xl">
        <p className="text-xs font-semibold tracking-wide text-[#147A5B]">Python 3.11 Engine</p>
        <h1 className="mt-1 text-3xl font-bold tracking-tight text-[#0D1F33] text-balance">
          Python cryptographic source modules
        </h1>
        <p className="mt-2 text-sm text-[#526071] leading-relaxed">
          All key generation, Miller-Rabin primality testing, RSA-CRT, ElGamal signing, AES-256-CTR, and Pollard's rho factorization run on these Python 3.11 modules. You can also run <span className="font-mono text-xs text-[#0D1F33]">python3 python/demo_cli.py</span> directly.
        </p>
      </div>

      {loading ? (
        <div className="h-96 bg-white border border-[#DCE1E8] rounded-xl animate-pulse" />
      ) : (
        <div className="bg-white border border-[#DCE1E8] rounded-xl shadow-[0_8px_24px_rgba(13,31,51,0.05)] overflow-hidden">
          <div className="bg-[#EEF2F6] border-b border-[#DCE1E8] px-4 py-2.5 flex flex-wrap items-center justify-between gap-3">
            <div className="flex items-center gap-2 overflow-x-auto">
              {files.map((file) => {
                const active = file.name === currentFile?.name;
                return (
                  <button
                    key={file.name}
                    type="button"
                    onClick={() => setSelectedName(file.name)}
                    className={`inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-mono rounded-md transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                      active
                        ? 'bg-[#0D1F33] text-white'
                        : 'bg-white/70 text-[#475569] hover:text-[#0D1F33]'
                    }`}
                  >
                    <FileCode2 className="w-3.5 h-3.5" />
                    {file.name.replace('python/', '')}
                  </button>
                );
              })}
            </div>

            {currentFile && (
              <button
                type="button"
                onClick={handleCopy}
                className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium text-[#0D1F33] bg-white border border-[#DCE1E8] hover:bg-[#F8FAFC] rounded-md transition-colors whitespace-nowrap shrink-0 cursor-pointer"
              >
                {copied ? (
                  <>
                    <Check className="w-3.5 h-3.5 text-[#147A5B]" />
                    Copied
                  </>
                ) : (
                  <>
                    <Copy className="w-3.5 h-3.5" />
                    Copy Python code
                  </>
                )}
              </button>
            )}
          </div>

          {currentFile && (
            <pre className="p-6 text-xs font-mono leading-relaxed text-[#0D1F33] bg-[#FAFBFD] overflow-x-auto max-h-[620px] overflow-y-auto">
              {currentFile.content}
            </pre>
          )}
        </div>
      )}
    </div>
  );
};
