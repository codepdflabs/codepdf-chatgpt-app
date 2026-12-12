/**
 * Zero-Knowledge Double Encryption for CodePDF Plugins.
 *
 * Produces encrypted share records 100% compatible with CodePDF's browser
 * decryption layer (src/lib/fileCrypto.ts + src/lib/shareService.ts):
 *   Layer 1: CODEPDF1 header + AES-GCM (static app integrity key)
 *   Layer 2: AES-GCM with 100,000-iteration PBKDF2-SHA256 passcode key
 */

const MAGIC = 'CODEPDF1';
const STATIC_KEY_MATERIAL = 'codepdf-static-v1-key';
const STATIC_SALT = 'codepdf-salt';
const LAYER1_PBKDF2_ITERATIONS = 100_000;
const SHARE_PBKDF2_ITERATIONS = 600_000;
export const MIN_PASSCODE_LEN = 12;
export const MAX_SHARE_TEMPLATE_BYTES = 900 * 1024;
const MAX_SHARE_COMPONENTS = 500;
const PASSCODE_ALPHABET =
  'ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789';
const UNBIASED_CUTOFF = Math.floor(256 / PASSCODE_ALPHABET.length) * PASSCODE_ALPHABET.length; // 228

export interface EncryptedShareRecord {
  id: string;
  title: string;
  ciphertextHex: string;
  saltHex: string;
  ivHex: string;
  authSaltHex: string;
  passcodeHashHex: string;
  revision: number;
  createdAt: string;
  updatedAt: string;
  expiresAt: string;
  elementCount: number;
}

function toHex(buffer: ArrayBuffer): string {
  return Array.from(new Uint8Array(buffer))
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');
}

/** Provisional 192-bit id (32 chars). The CodePDF server assigns the final id on upload. */
export function generateShareId(): string {
  const bytes = globalThis.crypto.getRandomValues(new Uint8Array(24));
  let binary = '';
  for (let i = 0; i < bytes.length; i++) {
    binary += String.fromCharCode(bytes[i]);
  }
  return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

export function generateSecurePasscode(): string {
  let chars = '';
  while (chars.length < 16) {
    const bytes = globalThis.crypto.getRandomValues(new Uint8Array(32));
    for (let i = 0; i < bytes.length && chars.length < 16; i++) {
      if (bytes[i] < UNBIASED_CUTOFF) {
        chars += PASSCODE_ALPHABET[bytes[i] % PASSCODE_ALPHABET.length];
      }
    }
  }
  return `Craft-${chars.slice(0, 8)}-${chars.slice(8, 16)}`;
}

async function deriveAesKey(
  secret: string,
  salt: Uint8Array,
  iterations: number
): Promise<{ aesKey: CryptoKey; verifierKeyBytes: Uint8Array }> {
  const encoder = new TextEncoder();
  const keyMaterial = await globalThis.crypto.subtle.importKey(
    'raw',
    encoder.encode(secret),
    'PBKDF2',
    false,
    ['deriveBits']
  );
  let bits: ArrayBuffer;
  try {
    bits = await globalThis.crypto.subtle.deriveBits(
      {
        name: 'PBKDF2',
        salt: salt.buffer.slice(salt.byteOffset, salt.byteOffset + salt.byteLength) as ArrayBuffer,
        iterations,
        hash: 'SHA-256',
      },
      keyMaterial,
      512
    );
  } catch (err) {
    if (iterations > LAYER1_PBKDF2_ITERATIONS) {
      bits = await globalThis.crypto.subtle.deriveBits(
        {
          name: 'PBKDF2',
          salt: salt.buffer.slice(salt.byteOffset, salt.byteOffset + salt.byteLength) as ArrayBuffer,
          iterations: LAYER1_PBKDF2_ITERATIONS,
          hash: 'SHA-256',
        },
        keyMaterial,
        512
      );
    } else {
      throw err;
    }
  }
  const all = new Uint8Array(bits);
  const aesKey = await globalThis.crypto.subtle.importKey(
    'raw',
    all.slice(0, 32),
    { name: 'AES-GCM' },
    false,
    ['encrypt']
  );
  return { aesKey, verifierKeyBytes: all.slice(32, 64) };
}

async function encryptLayer1(project: object): Promise<ArrayBuffer> {
  const encoder = new TextEncoder();
  const { aesKey: key } = await deriveAesKey(
    STATIC_KEY_MATERIAL,
    encoder.encode(STATIC_SALT),
    LAYER1_PBKDF2_ITERATIONS
  );
  const iv = globalThis.crypto.getRandomValues(new Uint8Array(12));
  const plaintext = encoder.encode(JSON.stringify(project, null, 2));
  const ciphertext = await globalThis.crypto.subtle.encrypt(
    { name: 'AES-GCM', iv },
    key,
    plaintext
  );
  const magicBytes = encoder.encode(MAGIC);
  const out = new Uint8Array(magicBytes.length + iv.length + ciphertext.byteLength);
  out.set(magicBytes, 0);
  out.set(iv, magicBytes.length);
  out.set(new Uint8Array(ciphertext), magicBytes.length + iv.length);
  return out.buffer;
}

export async function doubleEncryptProject(
  project: Record<string, unknown>,
  passcode: string
): Promise<{
  ciphertextHex: string;
  saltHex: string;
  ivHex: string;
  authSaltHex: string;
  passcodeHashHex: string;
}> {
  const layer1 = await encryptLayer1(project);
  const salt = globalThis.crypto.getRandomValues(new Uint8Array(16));
  const iv = globalThis.crypto.getRandomValues(new Uint8Array(12));
  const { aesKey: key, verifierKeyBytes } = await deriveAesKey(
    passcode,
    salt,
    SHARE_PBKDF2_ITERATIONS
  );

  const ciphertext = await globalThis.crypto.subtle.encrypt(
    { name: 'AES-GCM', iv: iv.buffer as ArrayBuffer },
    key,
    layer1
  );

  const authSalt = globalThis.crypto.getRandomValues(new Uint8Array(16));
  const authInput = new Uint8Array(authSalt.length + verifierKeyBytes.length);
  authInput.set(authSalt, 0);
  authInput.set(verifierKeyBytes, authSalt.length);
  const authHash = await globalThis.crypto.subtle.digest(
    'SHA-256',
    authInput.buffer as ArrayBuffer
  );

  return {
    ciphertextHex: toHex(ciphertext),
    saltHex: toHex(salt.buffer as ArrayBuffer),
    ivHex: toHex(iv.buffer as ArrayBuffer),
    authSaltHex: toHex(authSalt.buffer as ArrayBuffer),
    passcodeHashHex: toHex(authHash),
  };
}

export async function createEncryptedSharePayload(
  project: Record<string, unknown>,
  passcode: string,
  ttlDays = 7
): Promise<EncryptedShareRecord> {
  if (!passcode || passcode.length < MIN_PASSCODE_LEN) {
    throw new Error(`Passcode must be at least ${MIN_PASSCODE_LEN} characters.`);
  }
  const components = (project.components || {}) as Record<string, { type?: string }>;
  const keys = Object.keys(components);
  if (keys.length > MAX_SHARE_COMPONENTS) {
    throw new Error(`Project exceeds maximum allowed component count (${MAX_SHARE_COMPONENTS}).`);
  }
  const elementCount = Object.values(components).filter(
    (n) => n && n.type !== 'Document' && n.type !== 'Page'
  ).length;
  if (elementCount < 2) {
    throw new Error('Project must contain at least two content elements to share.');
  }
  const serializedBytes = new TextEncoder().encode(JSON.stringify(project, null, 2)).byteLength;
  if (serializedBytes > MAX_SHARE_TEMPLATE_BYTES) {
    throw new Error(
      `Template size (${Math.round(serializedBytes / 1024)} KB) exceeds the 900 KB limit for URL sharing.`
    );
  }

  const id = generateShareId();
  const now = new Date();
  const clampedDays = Math.min(30, Math.max(1, Math.round(ttlDays)));
  const expiresAt = new Date(now.getTime() + clampedDays * 86_400_000).toISOString();
  const encrypted = await doubleEncryptProject(project, passcode);

  return {
    id,
    title:
      typeof project.projectName === 'string' && project.projectName.trim()
        ? project.projectName.trim()
        : 'Generated PDF Design',
    ...encrypted,
    revision: 1,
    createdAt: now.toISOString(),
    updatedAt: now.toISOString(),
    expiresAt,
    elementCount,
  };
}

export interface ShareUploadResult {
  /** Final share id: the server-assigned id when the upload succeeded, otherwise the provisional id. */
  id: string;
  expiresAt: string;
  remoteSynced: boolean;
}

/**
 * Uploads an encrypted share to CodePDF. Share records are create-only and the server
 * assigns the id, so callers must build share URLs from the returned `id`.
 */
export async function uploadShareRecord<
  T extends { id: string; expiresAt: string; authSaltHex?: string; passcodeHashHex?: string }
>(
  fetchImpl: typeof fetch,
  baseUrl: string,
  record: T,
  headers: Record<string, string> = { 'Content-Type': 'application/json' }
): Promise<ShareUploadResult> {
  const { id: provisionalId, authSaltHex: _as, passcodeHashHex: _ph, ...payload } = record;
  void _as;
  void _ph;
  try {
    const res = await fetchImpl(`${baseUrl}/api/share`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', ...headers },
      body: JSON.stringify(payload),
    });
    if (res.ok) {
      const body = (await res.json().catch(() => null)) as { id?: unknown; expiresAt?: unknown } | null;
      if (body && typeof body.id === 'string' && /^[A-Za-z0-9_-]{16,64}$/.test(body.id)) {
        return {
          id: body.id,
          expiresAt: typeof body.expiresAt === 'string' ? body.expiresAt : record.expiresAt,
          remoteSynced: true,
        };
      }
    }
  } catch {
    /* offline */
  }
  return { id: provisionalId, expiresAt: record.expiresAt, remoteSynced: false };
}
