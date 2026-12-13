import { useCallback, useEffect, useState } from 'react';
import { EncryptedPaperRecord, LocalKeyVaultEntry, ServerUser } from './types';
import {
  getLocalVault,
  getSavedActiveUserId,
  setSavedActiveUserId,
} from './storage/localVault';
import { RegisterScreen } from './components/RegisterScreen';
import { TeacherUploadScreen } from './components/TeacherUploadScreen';
import { ControllerInboxScreen } from './components/ControllerInboxScreen';
import { AttackerScreen } from './components/AttackerScreen';
import { PythonCodeScreen } from './components/PythonCodeScreen';

type ScreenTab = 'register' | 'upload' | 'inbox' | 'attacker' | 'python';

export default function App() {
  const [activeTab, setActiveTab] = useState<ScreenTab>('register');
  const [users, setUsers] = useState<ServerUser[]>([]);
  const [papers, setPapers] = useState<EncryptedPaperRecord[]>([]);
  const [vault, setVault] = useState<Record<string, LocalKeyVaultEntry>>({});
  const [activeUser, setActiveUser] = useState<ServerUser | null>(null);
  const [loading, setLoading] = useState(true);

  const loadData = useCallback(async () => {
    try {
      const [usersRes, papersRes] = await Promise.all([
        fetch('/api/users'),
        fetch('/api/papers'),
      ]);
      const usersJson = await usersRes.json();
      const papersJson = await papersRes.json();
      const fetchedUsers: ServerUser[] = Array.isArray(usersJson.users)
        ? usersJson.users
        : [];
      const fetchedPapers: EncryptedPaperRecord[] = Array.isArray(papersJson.papers)
        ? papersJson.papers
        : [];

      setUsers(fetchedUsers);
      setPapers(fetchedPapers);
      setVault(getLocalVault());

      const savedId = getSavedActiveUserId();
      if (savedId) {
        const match = fetchedUsers.find((u) => u.id === savedId) ?? null;
        setActiveUser(match);
      } else if (fetchedUsers.length > 0) {
        setActiveUser(fetchedUsers[0]);
        setSavedActiveUserId(fetchedUsers[0].id);
      }
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    loadData();
  }, [loadData]);

  const handleUserAuthenticated = (user: ServerUser) => {
    setVault(getLocalVault());
    setActiveUser(user);
    setSavedActiveUserId(user.id);
  };

  const handlePaperUploaded = (paper: EncryptedPaperRecord) => {
    setPapers((prev) => [paper, ...prev]);
  };

  const handlePaperTampered = (updated: EncryptedPaperRecord) => {
    setPapers((prev) => prev.map((p) => (p.id === updated.id ? updated : p)));
  };

  const navItems: Array<{ id: ScreenTab; label: string }> = [
    { id: 'register', label: 'Register & Keys' },
    { id: 'upload', label: 'Teacher Upload' },
    { id: 'inbox', label: 'Controller Inbox' },
    { id: 'attacker', label: 'Attacker Lab' },
    { id: 'python', label: 'Python Code' },
  ];

  return (
    <div className="min-h-screen flex flex-col bg-[#FAF9F5] text-[#0D1F33]">
      {/* Strict 3-Zone Top Bar */}
      <header className="bg-white border-b border-[#DCE1E8] sticky top-0 z-30">
        <div className="max-w-6xl mx-auto px-6 h-16 flex items-center justify-between gap-8">
          {/* Zone 1: Brand Wordmark */}
          <a
            href="#register"
            onClick={(e) => {
              e.preventDefault();
              setActiveTab('register');
            }}
            className="text-lg font-bold tracking-tight text-[#0D1F33] whitespace-nowrap shrink-0"
            style={{ fontFamily: 'var(--font-display)' }}
          >
            SecureExam
          </a>

          {/* Zone 2: Single-line Navigation Links */}
          <nav className="flex items-center gap-6 overflow-x-auto">
            {navItems.map((item) => {
              const isActive = activeTab === item.id;
              return (
                <button
                  key={item.id}
                  type="button"
                  onClick={() => setActiveTab(item.id)}
                  className={`py-5 text-sm font-medium border-b-2 transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                    isActive
                      ? 'border-[#147A5B] text-[#0D1F33]'
                      : 'border-transparent text-[#526071] hover:text-[#0D1F33]'
                  }`}
                >
                  {item.label}
                </button>
              );
            })}
          </nav>

          {/* Zone 3: Single Primary Action */}
          <div className="shrink-0">
            <button
              type="button"
              onClick={() => setActiveTab('register')}
              className="px-4 py-2 text-xs font-semibold text-white bg-[#0D1F33] hover:bg-[#1E293B] rounded-lg transition-colors whitespace-nowrap shrink-0 cursor-pointer"
            >
              {activeUser ? activeUser.fullName : 'Create Account'}
            </button>
          </div>
        </div>
      </header>

      <main className="flex-1 max-w-6xl w-full mx-auto px-6 py-10">
        {loading ? (
          <div className="space-y-4 max-w-2xl">
            <div className="h-6 w-48 bg-[#E8ECF2] rounded animate-pulse" />
            <div className="h-10 w-80 bg-[#E8ECF2] rounded animate-pulse" />
            <div className="h-64 w-full bg-white border border-[#DCE1E8] rounded-xl animate-pulse" />
          </div>
        ) : (
          <>
            {activeTab === 'register' && (
              <RegisterScreen
                users={users}
                activeUser={activeUser}
                vault={vault}
                onUserAuthenticated={handleUserAuthenticated}
                onRefreshUsers={loadData}
                onNavigate={setActiveTab}
              />
            )}

            {activeTab === 'upload' && (
              <TeacherUploadScreen
                users={users}
                activeUser={activeUser}
                vault={vault}
                onSwitchUser={handleUserAuthenticated}
                onPaperUploaded={handlePaperUploaded}
                onNavigate={setActiveTab}
              />
            )}

            {activeTab === 'inbox' && (
              <ControllerInboxScreen
                users={users}
                papers={papers}
                activeUser={activeUser}
                vault={vault}
                onSwitchUser={handleUserAuthenticated}
                onPaperTampered={handlePaperTampered}
                onNavigate={setActiveTab}
              />
            )}

            {activeTab === 'attacker' && (
              <AttackerScreen
                users={users}
                papers={papers}
                activeUser={activeUser}
                onSwitchUser={handleUserAuthenticated}
                onPaperTampered={handlePaperTampered}
                onNavigate={setActiveTab}
              />
            )}

            {activeTab === 'python' && <PythonCodeScreen />}
          </>
        )}
      </main>
    </div>
  );
}
