import { bytesToHex, hexToBytes, randomBytes } from './bigIntMath';

export async function sha256Digest(data: Uint8Array): Promise<Uint8Array> {
  const copy = new Uint8Array(data);
  const digest = await globalThis.crypto.subtle.digest('SHA-256', copy.buffer);
  return new Uint8Array(digest);
}

export function generateAes256Key(): Uint8Array {
  return randomBytes(32);
}

export async function aes256CtrEncrypt(
  plaintext: Uint8Array,
  keyBytes: Uint8Array
): Promise<{ ciphertextHex: string; ivHex: string }> {
  const iv = randomBytes(16);
  const ivBuffer = new Uint8Array(iv).buffer;
  const keyCopy = new Uint8Array(keyBytes);
  const plainCopy = new Uint8Array(plaintext);

  const cryptoKey = await globalThis.crypto.subtle.importKey(
    'raw',
    keyCopy.buffer,
    { name: 'AES-CTR' },
    false,
    ['encrypt']
  );

  const encryptedBuffer = await globalThis.crypto.subtle.encrypt(
    { name: 'AES-CTR', counter: ivBuffer, length: 64 },
    cryptoKey,
    plainCopy.buffer
  );

  return {
    ciphertextHex: bytesToHex(new Uint8Array(encryptedBuffer)),
    ivHex: bytesToHex(iv),
  };
}

export async function aes256CtrDecrypt(
  ciphertextHex: string,
  keyBytes: Uint8Array,
  ivHex: string
): Promise<Uint8Array> {
  const ciphertext = hexToBytes(ciphertextHex);
  const iv = hexToBytes(ivHex);
  const ivBuffer = new Uint8Array(iv).buffer;
  const keyCopy = new Uint8Array(keyBytes);
  const cipherCopy = new Uint8Array(ciphertext);

  const cryptoKey = await globalThis.crypto.subtle.importKey(
    'raw',
    keyCopy.buffer,
    { name: 'AES-CTR' },
    false,
    ['decrypt']
  );

  const decryptedBuffer = await globalThis.crypto.subtle.decrypt(
    { name: 'AES-CTR', counter: ivBuffer, length: 64 },
    cryptoKey,
    cipherCopy.buffer
  );

  return new Uint8Array(decryptedBuffer);
}
