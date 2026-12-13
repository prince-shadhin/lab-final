import { LocalKeyVaultEntry } from '../types';

const VAULT_STORAGE_KEY = 'secureexam_private_key_vault_v1';
const ACTIVE_USER_KEY = 'secureexam_active_user_id_v1';

export function getLocalVault(): Record<string, LocalKeyVaultEntry> {
  try {
    const raw = localStorage.getItem(VAULT_STORAGE_KEY);
    if (!raw) return {};
    return JSON.parse(raw) as Record<string, LocalKeyVaultEntry>;
  } catch {
    return {};
  }
}

export function saveLocalKeyEntry(entry: LocalKeyVaultEntry): void {
  const vault = getLocalVault();
  vault[entry.userId] = entry;
  localStorage.setItem(VAULT_STORAGE_KEY, JSON.stringify(vault));
}

export function getLocalKeyEntry(userId: string): LocalKeyVaultEntry | null {
  const vault = getLocalVault();
  return vault[userId] ?? null;
}

export function clearLocalVault(): void {
  localStorage.removeItem(VAULT_STORAGE_KEY);
  localStorage.removeItem(ACTIVE_USER_KEY);
}

export function getSavedActiveUserId(): string | null {
  return localStorage.getItem(ACTIVE_USER_KEY);
}

export function setSavedActiveUserId(userId: string | null): void {
  if (!userId) {
    localStorage.removeItem(ACTIVE_USER_KEY);
  } else {
    localStorage.setItem(ACTIVE_USER_KEY, userId);
  }
}
