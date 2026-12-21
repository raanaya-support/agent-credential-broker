// KeePass (KDBX 3.1 / 4) vault adapter, read-only, for files made by KeePassXC.
//
//  - Unlocks with a key file and/or a password given at construction; nothing is written back.
//  - Reloads the file when its modification time changes, so logins the human adds in KeePassXC
//    are picked up without restarting the broker.
//  - Origins come from the entry's URL field plus KeePassXC's extra "KP2A_URL*" attributes,
//    normalised with normalizeOrigin (exact-origin rule, unparseable URLs dropped).
//  - Tags: "agent-auto" = the human's standing authorisation for automatic filling on the entry's
//    exact origins; "agent-block" = never fill. Entries in the recycle bin are ignored.
//  - TOTP: KeePassXC's "otp" attribute (otpauth:// URI) or the legacy "TOTP Seed" /
//    "TOTP Settings" pair. The current code is computed only inside getSecret().
//  - Errors carry fixed text only; nothing from the file is ever put in a message.

import { readFile, stat } from 'node:fs/promises';
import { normalizeOrigin, Secret } from '@acb/core';
import type { Origin, SecretMaterial, VaultAdapter, VaultItemRef, VaultStatus } from '@acb/core';
import { argon2d, argon2id } from 'hash-wasm';
import kdbxweb from 'kdbxweb';
import * as OTPAuth from 'otpauth';

export const AUTO_TAG = 'agent-auto';
export const BLOCK_TAG = 'agent-block';

export class VaultError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'VaultError';
  }
}

let argonInstalled = false;
// Installed at import time so that both loading and saving (tests) work.
/** kdbxweb has no built-in Argon2; KDBX4 files from KeePassXC use Argon2d or Argon2id. */
function installArgon2(): void {
  if (argonInstalled) return;
  kdbxweb.CryptoEngine.setArgon2Impl(async (password, salt, memory, iterations, length, parallelism, type) => {
    const opts = {
      password: new Uint8Array(password),
      salt: new Uint8Array(salt),
      memorySize: memory, // KiB, as kdbxweb passes it
      iterations,
      hashLength: length,
      parallelism,
      outputType: 'binary' as const,
    };
    const out = type === kdbxweb.CryptoEngine.Argon2TypeArgon2id ? await argon2id(opts) : await argon2d(opts);
    return out.buffer.slice(out.byteOffset, out.byteOffset + out.byteLength) as ArrayBuffer;
  });
  argonInstalled = true;
}

installArgon2();

export interface KeePassVaultOptions {
  /** Path to the .kdbx file. */
  dbPath: string;
  /** Path to the key file (KeePassXC .keyx / .key). */
  keyFilePath?: string;
  /** Database password, when the database has one. Kept only in memory. */
  password?: string;
  now?: () => number;
}

interface Entry {
  ref: VaultItemRef;
  username: string;
  password: kdbxweb.ProtectedValue | string;
  otp: string | null;
}

export class KeePassVault implements VaultAdapter {
  readonly id = 'keepass';
  private readonly opts: KeePassVaultOptions;
  private readonly now: () => number;
  private loaded: { mtimeMs: number; size: number; entries: Map<string, Entry> } | null = null;
  private failed = false;

  constructor(opts: KeePassVaultOptions) {
    if (!opts.keyFilePath && opts.password === undefined) throw new VaultError('keepass needs a key file or a password');
    this.opts = opts;
    this.now = opts.now ?? Date.now;
    installArgon2();
  }

  /** Loads (or reloads after a change) the database. Throws VaultError with fixed text. */
  private async entries(): Promise<Map<string, Entry>> {
    let st;
    try {
      st = await stat(this.opts.dbPath);
    } catch {
      throw new VaultError('keepass database not found');
    }
    if (this.loaded && this.loaded.mtimeMs === st.mtimeMs && this.loaded.size === st.size) return this.loaded.entries;
    let db: kdbxweb.Kdbx;
    try {
      const data = await readFile(this.opts.dbPath);
      const keyFile = this.opts.keyFilePath ? new Uint8Array(await readFile(this.opts.keyFilePath)) : null;
      const pw = this.opts.password !== undefined ? kdbxweb.ProtectedValue.fromString(this.opts.password) : null;
      const creds = new kdbxweb.Credentials(pw, keyFile);
      db = await kdbxweb.Kdbx.load(toArrayBuffer(data), creds);
    } catch {
      this.failed = true;
      throw new VaultError('keepass database could not be opened');
    }
    this.failed = false;
    const entries = new Map<string, Entry>();
    const bin = db.meta.recycleBinUuid;
    const walk = (g: kdbxweb.KdbxGroup) => {
      if (bin && g.uuid.equals(bin)) return;
      for (const e of g.entries) {
        const parsed = toEntry(e);
        if (parsed) entries.set(parsed.ref.itemId, parsed);
      }
      for (const sub of g.groups) walk(sub);
    };
    walk(db.getDefaultGroup());
    this.loaded = { mtimeMs: st.mtimeMs, size: st.size, entries };
    return entries;
  }

  async status(): Promise<VaultStatus> {
    try {
      await this.entries();
      return 'unlocked';
    } catch {
      return this.failed ? 'locked' : 'unavailable';
    }
  }

  async find(hint: string | undefined, site: Origin): Promise<VaultItemRef[]> {
    const matches = [...(await this.entries()).values()].map((e) => e.ref).filter((r) => r.origins.includes(site));
    const h = hint?.trim().toLowerCase();
    if (!h) return matches;
    // The hint only reorders (stable); it never adds or removes items.
    const hit = (r: VaultItemRef) => r.name.toLowerCase().includes(h);
    return [...matches.filter(hit), ...matches.filter((r) => !hit(r))];
  }

  async getItem(itemId: string): Promise<VaultItemRef | null> {
    return (await this.entries()).get(itemId)?.ref ?? null;
  }

  async getSecret(itemId: string): Promise<SecretMaterial> {
    const e = (await this.entries()).get(itemId);
    if (!e) throw new VaultError('keepass item not found');
    const password = typeof e.password === 'string' ? e.password : e.password.getText();
    if (!e.username && !password) throw new VaultError('keepass item has no login credentials');
    let totp: string | undefined;
    if (e.otp) {
      try {
        totp = totpNow(e.otp, this.now());
      } catch {
        throw new VaultError('keepass item has an unreadable one-time code setting');
      }
    }
    return new Secret(e.username, password, totp);
  }
}

function toArrayBuffer(b: Uint8Array): ArrayBuffer {
  return b.buffer.slice(b.byteOffset, b.byteOffset + b.byteLength) as ArrayBuffer;
}

function text(v: kdbxweb.KdbxEntryField | undefined): string {
  if (v === undefined) return '';
  return typeof v === 'string' ? v : v.getText();
}

function toEntry(e: kdbxweb.KdbxEntry): Entry | null {
  const origins: Origin[] = [];
  const addUrl = (u: string) => {
    const o = u ? normalizeOrigin(u.trim()) : null;
    if (o && !origins.includes(o)) origins.push(o);
  };
  addUrl(text(e.fields.get('URL')));
  for (const [k, v] of e.fields) if (/^KP2A_URL(_\d+)?$/.test(k)) addUrl(text(v));

  const tags = e.tags.map((t) => t.trim().toLowerCase());
  const password = e.fields.get('Password') ?? '';
  const otpField = text(e.fields.get('otp'));
  const legacySeed = text(e.fields.get('TOTP Seed'));
  let otp: string | null = null;
  if (otpField) otp = otpField;
  else if (legacySeed) otp = legacyToUri(legacySeed, text(e.fields.get('TOTP Settings')));

  const ref: VaultItemRef = {
    itemId: e.uuid.id,
    name: text(e.fields.get('Title')) || '(untitled)',
    origins,
  };
  if (tags.includes(BLOCK_TAG)) ref.blocked = true;
  else if (tags.includes(AUTO_TAG)) ref.autoFill = true;
  return { ref, username: text(e.fields.get('UserName')), password, otp };
}

/** KeePassXC's legacy pair: seed (base32) + "period;digits" (digits may be "S" for Steam, unsupported). */
function legacyToUri(seed: string, settings: string): string {
  const [periodS, digitsS] = settings.split(';');
  const period = Number(periodS) || 30;
  const digits = Number(digitsS) || 6;
  return `otpauth://totp/acb?secret=${encodeURIComponent(seed.replace(/\s+/g, ''))}&period=${period}&digits=${digits}`;
}

/** Current TOTP code at `nowMs`. Accepts an otpauth:// URI or a bare base32 secret. */
export function totpNow(spec: string, nowMs: number): string {
  const s = spec.trim();
  const otp = s.startsWith('otpauth://')
    ? OTPAuth.URI.parse(s)
    : new OTPAuth.TOTP({ secret: OTPAuth.Secret.fromBase32(s.replace(/\s+/g, '')) });
  if (!(otp instanceof OTPAuth.TOTP)) throw new Error('only TOTP is supported');
  return otp.generate({ timestamp: nowMs });
}
