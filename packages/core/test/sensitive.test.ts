import { describe, expect, it } from 'vitest';
import { isSensitiveOrigin } from '../src/sensitive.js';

describe('isSensitiveOrigin', () => {
  it.each([
    'https://www.paypal.com', 'https://netbanking.hdfcbank.com', 'https://onlinesbi.sbi', 'https://pay.google.com',
    'https://checkout.stripe.com', 'https://www.coinbase.com', 'https://my-bank.example', 'https://secure.chase.com',
    'https://kite.zerodha.com', 'https://wallet.example.org', 'https://www.icicibank.com',
  ])('blocks %s', (o) => expect(isSensitiveOrigin(o)).toBe(true));

  it.each([
    'https://accounts.google.com', 'https://github.com', 'https://gemini.google.com', 'https://console.cloud.google.com',
    'http://127.0.0.1:8099', 'https://login.microsoftonline.com', 'https://www.linkedin.com',
  ])('allows %s', (o) => expect(isSensitiveOrigin(o)).toBe(false));

  it('honours extra hosts and their subdomains', () => {
    expect(isSensitiveOrigin('https://a.shop.example', ['shop.example'])).toBe(true);
    expect(isSensitiveOrigin('https://notshop.example', ['shop.example'])).toBe(false);
  });

  it('fails closed on garbage', () => expect(isSensitiveOrigin('not an origin')).toBe(true));
});
