export type Role = 'teacher' | 'controller' | 'attacker';

export interface RsaPublicKey {
  n: string; // hex
  e: string; // hex
  bits: number;
}

export interface RsaPrivateKey {
  p: string; // hex
  q: string; // hex
  d: string; // hex
  dp: string; // hex
  dq: string; // hex
  qinv: string; // hex
}

export interface ElGamalPublicKey {
  p: string; // hex (512-bit prime)
  q: string; // hex (264-bit prime subgroup order)
  g: string; // hex (generator of order q)
  y: string; // hex (g^x mod p)
  bits: number;
}

export interface ElGamalPrivateKey {
  x: string; // hex
}

export interface ServerUser {
  id: string;
  fullName: string;
  role: Role;
  rsaPublicKey: RsaPublicKey;
  rsaTestPublicKey: RsaPublicKey;
  elgamalPublicKey: ElGamalPublicKey;
  createdAt: string;
}

export interface LocalKeyVaultEntry {
  userId: string;
  fullName: string;
  role: Role;
  rsaPrivateKey: RsaPrivateKey;
  rsaTestPrivateKey: RsaPrivateKey;
  elgamalPrivateKey: ElGamalPrivateKey;
}

export interface ElGamalSignature {
  r: string; // hex
  s: string; // hex
}

export interface EncryptedPaperRecord {
  id: string;
  title: string;
  fileName: string;
  mimeType: string;
  fileSize: number;
  senderId: string;
  senderName: string;
  receiverId: string;
  receiverName: string;
  encryptedPaperHex: string;
  ivHex: string;
  encryptedAesKeyHex: string;
  encryptedAesKeyTestBlocks: string[];
  elgamalSignature: ElGamalSignature;
  receiverPublicKeySnapshot: RsaPublicKey;
  receiverTestPublicKeySnapshot: RsaPublicKey;
  createdAt: string;
  tamperedCount?: number;
}
