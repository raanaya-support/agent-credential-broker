import { execFileSync } from 'node:child_process';
import { existsSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import kdbxweb from 'kdbxweb';
import { KeePassVault, totpNow, VaultError } from '../src/index.js';

// RFC 6238 test secret "12345678901234567890" (SHA-1).
const RFC_SECRET = 'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ';
const PW = 'fixture-password-not-real';

let dir: string;
let dbPath: string;
let keyPath: string;

async function makeDb(kdf: string, build: (db: kdbxweb.Kdbx) => void): Promise<void> {
  const key = await kdbxweb.Credentials.createRandomKeyFile(2);
  writeFileSync(keyPath, key);
  const db = kdbxweb.Kdbx.create(new kdbxweb.Credentials(null, key), 'test');
  db.setKdf(kdf);
  // Keep the KDF cheap for tests.
  const p = db.header.kdfParameters!;
  if (kdf !== kdbxweb.Consts.KdfId.Aes) {
    p.set('M', kdbxweb.VarDictionary.ValueType.UInt64, kdbxweb.Int64.from(1024 * 1024));
    p.set('I', kdbxweb.VarDictionary.ValueType.UInt64, kdbxweb.Int64.from(2));
  }
  build(db);
  writeFileSync(dbPath, new Uint8Array(await db.save()));
}

function addEntry(db: kdbxweb.Kdbx, f: Record<string, string>, tags: string[] = [], protectedPw = true): kdbxweb.KdbxEntry {
  const e = db.createEntry(db.getDefaultGroup());
  for (const [k, v] of Object.entries(f)) {
    e.fields.set(k, k === 'Password' && protectedPw ? kdbxweb.ProtectedValue.fromString(v) : v);
  }
  e.tags = tags;
  return e;
}

beforeAll(() => {
  dir = mkdtempSync(path.join(tmpdir(), 'acb-kp-'));
  dbPath = path.join(dir, 'test.kdbx');
  keyPath = path.join(dir, 'test.keyx');
});
afterAll(() => rmSync(dir, { recursive: true, force: true }));

describe('totpNow', () => {
  it('matches the RFC 6238 vector', () => {
    expect(totpNow(`otpauth://totp/x?secret=${RFC_SECRET}&digits=8&period=30`, 59_000)).toBe('94287082');
    expect(totpNow(RFC_SECRET, 59_000)).toBe('287082');
  });
  it('rejects HOTP', () => {
    expect(() => totpNow(`otpauth://hotp/x?secret=${RFC_SECRET}&counter=1`, 0)).toThrow();
  });
});

describe('KeePassVault (Argon2d file)', () => {
  let auto: string, plain: string, blocked: string, binned: string;

  beforeAll(async () => {
    await makeDb(kdbxweb.Consts.KdfId.Argon2d, (db) => {
      auto = addEntry(db, { Title: 'Example auto', UserName: 'auto-user', Password: PW, URL: 'https://login.example.com/signin', otp: `otpauth://totp/x?secret=${RFC_SECRET}&digits=6&period=30` }, ['agent-auto']).uuid.id;
      plain = addEntry(db, { Title: 'Example manual', UserName: 'manual-user', Password: PW, URL: 'https://login.example.com', KP2A_URL: 'https://alt.example.com/x' }).uuid.id;
      blocked = addEntry(db, { Title: 'Bank', UserName: 'b', Password: PW, URL: 'https://login.example.com' }, ['agent-auto', 'agent-block']).uuid.id;
      const gone = addEntry(db, { Title: 'Deleted', UserName: 'd', Password: PW, URL: 'https://login.example.com' }, ['agent-auto']);
      binned = gone.uuid.id;
      db.remove(gone); // moves to the recycle bin
      addEntry(db, { Title: 'Bad URL', UserName: 'x', Password: PW, URL: 'not a url' });
    });
  });

  it('is unlocked with the key file', async () => {
    const v = new KeePassVault({ dbPath, keyFilePath: keyPath });
    expect(await v.status()).toBe('unlocked');
  });

  it('finds exact-origin matches with tags mapped, ignoring the recycle bin', async () => {
    const v = new KeePassVault({ dbPath, keyFilePath: keyPath });
    const found = await v.find(undefined, 'https://login.example.com');
    const ids = found.map((r) => r.itemId).sort();
    expect(ids).toEqual([auto, plain, blocked].sort());
    expect(ids).not.toContain(binned);
    expect(found.find((r) => r.itemId === auto)).toMatchObject({ autoFill: true, name: 'Example auto' });
    expect(found.find((r) => r.itemId === plain)?.autoFill).toBeUndefined();
    expect(found.find((r) => r.itemId === blocked)).toMatchObject({ blocked: true });
    expect(found.find((r) => r.itemId === blocked)?.autoFill).toBeUndefined();
    expect(await v.find(undefined, 'https://example.com')).toEqual([]);
    expect((await v.find(undefined, 'https://alt.example.com')).map((r) => r.itemId)).toEqual([plain]);
  });

  it('metadata never contains secret values', async () => {
    const v = new KeePassVault({ dbPath, keyFilePath: keyPath });
    const json = JSON.stringify(await v.find(undefined, 'https://login.example.com'));
    expect(json).not.toContain(PW);
    expect(json).not.toContain(RFC_SECRET);
  });

  it('releases username, password and the current TOTP code', async () => {
    const v = new KeePassVault({ dbPath, keyFilePath: keyPath, now: () => 59_000 });
    const s = await v.getSecret(auto);
    expect(s.username).toBe('auto-user');
    expect(s.password).toBe(PW);
    expect(s.totp).toBe('287082');
    expect(JSON.stringify(s)).not.toContain(PW);
    const m = await v.getSecret(plain);
    expect(m.totp).toBeUndefined();
  });

  it('refuses with a fixed message on a wrong key file', async () => {
    const other = path.join(dir, 'other.keyx');
    writeFileSync(other, await kdbxweb.Credentials.createRandomKeyFile(2));
    const v = new KeePassVault({ dbPath, keyFilePath: other });
    expect(await v.status()).toBe('locked');
    await expect(v.getSecret(auto)).rejects.toThrow(new VaultError('keepass database could not be opened'));
  });

  it('reloads when the file changes', async () => {
    const v = new KeePassVault({ dbPath, keyFilePath: keyPath });
    expect((await v.find(undefined, 'https://new.example.com')).length).toBe(0);
    await new Promise((r) => setTimeout(r, 20));
    await makeDb(kdbxweb.Consts.KdfId.Argon2d, (db) => {
      addEntry(db, { Title: 'New', UserName: 'n', Password: PW, URL: 'https://new.example.com' }, ['agent-auto']);
    });
    expect((await v.find(undefined, 'https://new.example.com')).length).toBe(1);
  });
});

describe('KeePassVault (Argon2id, legacy TOTP fields)', () => {
  it('reads Argon2id files and the legacy TOTP Seed/Settings pair', async () => {
    let id = '';
    await makeDb(kdbxweb.Consts.KdfId.Argon2id, (db) => {
      id = addEntry(db, { Title: 'Legacy', UserName: 'l', Password: PW, URL: 'https://legacy.example.com', 'TOTP Seed': RFC_SECRET, 'TOTP Settings': '30;8' }, ['agent-auto']).uuid.id;
    });
    const v = new KeePassVault({ dbPath, keyFilePath: keyPath, now: () => 59_000 });
    expect((await v.getSecret(id)).totp).toBe('94287082');
  });
});

// Compatibility with a file written by KeePassXC itself (skipped where KeePassXC is not installed).
const CLI = 'C:\\Program Files\\KeePassXC\\keepassxc-cli.exe';
describe.skipIf(!existsSync(CLI))('KeePassVault reads a KeePassXC-created database', () => {
  it('opens a key-file-only KDBX4 database and finds the entry', async () => {
    const db = path.join(dir, 'kpxc.kdbx');
    const key = path.join(dir, 'kpxc.keyx');
    execFileSync(CLI, ['db-create', '-q', '-t', '200', '--set-key-file', key, db]);
    execFileSync(CLI, ['add', '-q', '--no-password', '-k', key, '-u', 'cli-user', '--url', 'https://cli.example.com/login', '-p', db, 'CLI entry'], { input: `${PW}\n${PW}\n` });
    const v = new KeePassVault({ dbPath: db, keyFilePath: key });
    const [ref] = await v.find(undefined, 'https://cli.example.com');
    expect(ref?.name).toBe('CLI entry');
    const s = await v.getSecret(ref!.itemId);
    expect(s.username).toBe('cli-user');
    expect(s.password).toBe(PW);
  });
});
