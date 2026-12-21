import { describe, expect, it } from 'vitest';
import { exportPublicKey, generateRecipientKeyPair, openSecret, secretAad } from '@acb/core';
import type { VaultItemRef } from '@acb/core';
import { AUTO_AGENT_ID, AUTO_JOB_TTL_MS, AUTO_MAX_PER_WINDOW, AUTO_WINDOW_MS } from '../src/service.js';
import { makeCtx } from './helpers.js';

const auto = (itemId: string, origin: string, extra: Partial<VaultItemRef> = {}): VaultItemRef => ({
  itemId, name: `Item ${itemId}`, origins: [origin], autoFill: true, ...extra,
});

async function paired(ctx: ReturnType<typeof makeCtx>) {
  const kp = await generateRecipientKeyPair();
  const pub = await exportPublicKey(kp.publicKey);
  ctx.store.setPairing(pub, 'paired', ctx.clock.now);
  return pub;
}

describe('autoFill', () => {
  it('creates a one-use job for a single tagged item on its exact origin, and audits it', async () => {
    const ctx = makeCtx([auto('a1', 'https://login.example.com')]);
    const r = await ctx.service.autoFill({ tabOrigin: 'https://login.example.com/' });
    expect(r).toMatchObject({ status: 'job', origin: 'https://login.example.com', expiresAt: ctx.clock.now + AUTO_JOB_TTL_MS });
    const grants = ctx.store.listActiveGrants(ctx.clock.now);
    expect(grants).toHaveLength(1);
    expect(grants[0]).toMatchObject({ itemId: 'a1', agentId: AUTO_AGENT_ID, maxUses: 1 });
    expect(ctx.store.listAudit(10).some((a) => a.event === 'auto_fill_job')).toBe(true);
  });

  it('never fills an untagged item, another origin or a subdomain', async () => {
    const ctx = makeCtx([{ itemId: 'm1', name: 'Manual', origins: ['https://login.example.com'] }, auto('a1', 'https://login.example.com')]);
    expect(await ctx.service.autoFill({ tabOrigin: 'https://example.com' })).toEqual({ status: 'none', reason: 'no_auto_item' });
    expect(await ctx.service.autoFill({ tabOrigin: 'https://evil.login.example.com' })).toEqual({ status: 'none', reason: 'no_auto_item' });
    const ctx2 = makeCtx([{ itemId: 'm1', name: 'Manual', origins: ['https://login.example.com'] }]);
    expect(await ctx2.service.autoFill({ tabOrigin: 'https://login.example.com' })).toEqual({ status: 'none', reason: 'no_auto_item' });
  });

  it('refuses blocked items (vault tag or dashboard policy)', async () => {
    const ctx = makeCtx([auto('a1', 'https://login.example.com', { blocked: true })]);
    expect((await ctx.service.autoFill({ tabOrigin: 'https://login.example.com' })).status).toBe('none');
    const ctx2 = makeCtx([auto('a1', 'https://login.example.com')]);
    ctx2.store.setPolicy('a1', 'blocked');
    expect((await ctx2.service.autoFill({ tabOrigin: 'https://login.example.com' })).status).toBe('none');
  });

  it('refuses money sites even when tagged', async () => {
    const ctx = makeCtx([auto('b1', 'https://netbanking.hdfcbank.com'), auto('p1', 'https://www.paypal.com')]);
    expect(await ctx.service.autoFill({ tabOrigin: 'https://netbanking.hdfcbank.com' })).toEqual({ status: 'none', reason: 'sensitive_site' });
    expect(await ctx.service.autoFill({ tabOrigin: 'https://www.paypal.com' })).toEqual({ status: 'none', reason: 'sensitive_site' });
    expect(ctx.store.listActiveGrants(ctx.clock.now)).toHaveLength(0);
  });

  it('refuses when two tagged items match (no guessing)', async () => {
    const ctx = makeCtx([auto('a1', 'https://login.example.com'), auto('a2', 'https://login.example.com')]);
    expect(await ctx.service.autoFill({ tabOrigin: 'https://login.example.com' })).toEqual({ status: 'none', reason: 'ambiguous' });
  });

  it('refuses plain http on public hosts, a locked vault and garbage', async () => {
    const ctx = makeCtx([auto('a1', 'http://example.com')]);
    expect(await ctx.service.autoFill({ tabOrigin: 'http://example.com' })).toEqual({ status: 'none', reason: 'insecure_site' });
    expect(await ctx.service.autoFill({ tabOrigin: 'javascript:alert(1)' })).toEqual({ status: 'none', reason: 'invalid_site' });
    const ctx2 = makeCtx([auto('a1', 'https://login.example.com')]);
    ctx2.vault.status_ = 'locked';
    expect(await ctx2.service.autoFill({ tabOrigin: 'https://login.example.com' })).toEqual({ status: 'none', reason: 'vault_locked' });
  });

  it('allows local test pages over http', async () => {
    const ctx = makeCtx([auto('t1', 'http://127.0.0.1:8099')]);
    expect((await ctx.service.autoFill({ tabOrigin: 'http://127.0.0.1:8099' })).status).toBe('job');
  });

  it('rate-limits per origin and recovers after the window', async () => {
    const ctx = makeCtx([auto('a1', 'https://login.example.com')]);
    for (let i = 0; i < AUTO_MAX_PER_WINDOW; i++) {
      expect((await ctx.service.autoFill({ tabOrigin: 'https://login.example.com' })).status).toBe('job');
    }
    expect(await ctx.service.autoFill({ tabOrigin: 'https://login.example.com' })).toEqual({ status: 'none', reason: 'rate_limited' });
    ctx.clock.now += AUTO_WINDOW_MS;
    expect((await ctx.service.autoFill({ tabOrigin: 'https://login.example.com' })).status).toBe('job');
  });

  it('releases the sealed secret once for the auto job, on the right origin only', async () => {
    const ctx = makeCtx([auto('a1', 'https://login.example.com')]);
    const pub = await paired(ctx);
    const r = await ctx.service.autoFill({ tabOrigin: 'https://login.example.com' });
    if (r.status !== 'job') throw new Error('expected job');
    await expect(
      ctx.service.claimSecret({ jobId: r.jobId, tabOrigin: 'https://other.example.com', documentId: 'd1' }, pub),
    ).rejects.toMatchObject({ code: 'origin_mismatch' });
    const claim = await ctx.service.claimSecret({ jobId: r.jobId, tabOrigin: 'https://login.example.com', documentId: 'd1' }, pub);
    expect(claim.sealed.ct).toBeTruthy();
    expect(JSON.stringify(claim)).not.toContain('correct-horse-test-only');
    await expect(
      ctx.service.claimSecret({ jobId: r.jobId, tabOrigin: 'https://login.example.com', documentId: 'd1' }, pub),
    ).rejects.toMatchObject({ code: 'job_expired' });
    expect(ctx.service.isJobClaimed(r.jobId)).toBe(true);
    expect(ctx.service.recordAutoResult(r.jobId, 'submitted')).toBe(true);
    expect(ctx.service.recordAutoResult(r.jobId, 'submitted')).toBe(false);
  });

  it('seals the one-time code together with the password', async () => {
    const ctx = makeCtx([auto('a1', 'https://login.example.com')]);
    ctx.vault.getSecret = async () => ({ username: 'u', password: 'p', totp: '654321' });
    const kp = await generateRecipientKeyPair();
    const pub = await exportPublicKey(kp.publicKey);
    ctx.store.setPairing(pub, 'paired', ctx.clock.now);
    const r = await ctx.service.autoFill({ tabOrigin: 'https://login.example.com' });
    if (r.status !== 'job') throw new Error('expected job');
    const claim = await ctx.service.claimSecret({ jobId: r.jobId, tabOrigin: 'https://login.example.com', documentId: 'd9' }, pub);
    const opened = await openSecret(kp.privateKey, claim.sealed, secretAad(r.jobId, 'https://login.example.com', 'd9'));
    expect(opened).toEqual({ username: 'u', password: 'p', totp: '654321' });
  });

  it('an auto job expires if not claimed in time', async () => {
    const ctx = makeCtx([auto('a1', 'https://login.example.com')]);
    const pub = await paired(ctx);
    const r = await ctx.service.autoFill({ tabOrigin: 'https://login.example.com' });
    if (r.status !== 'job') throw new Error('expected job');
    ctx.clock.now += AUTO_JOB_TTL_MS;
    await expect(
      ctx.service.claimSecret({ jobId: r.jobId, tabOrigin: 'https://login.example.com', documentId: 'd1' }, pub),
    ).rejects.toMatchObject({ code: 'job_expired' });
  });

  it('records a forged "submitted" for an unclaimed auto job as an error (R5)', async () => {
    const ctx = makeCtx([auto('a1', 'https://login.example.com')]);
    const r = await ctx.service.autoFill({ tabOrigin: 'https://login.example.com' });
    if (r.status !== 'job') throw new Error('expected job');
    expect(ctx.service.isJobClaimed(r.jobId)).toBe(false);
    expect(ctx.service.recordAutoResult(r.jobId, 'submitted')).toBe(true);
  });

  it('requestLogin also honours the vault "agent-block" tag', async () => {
    const ctx = makeCtx([{ itemId: 'x', name: 'X', origins: ['https://login.example.com'], blocked: true }]);
    expect(await ctx.service.requestLogin({ site: 'https://login.example.com' }, 'agent-a')).toMatchObject({ status: 'error', code: 'blocked' });
  });
});
