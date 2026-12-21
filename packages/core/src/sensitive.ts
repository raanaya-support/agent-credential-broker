// Sites that must never be filled automatically (banking, payments, money transfer, crypto), even
// when the human tagged the vault item for automatic filling. The normal, human-approved flow is
// unaffected. Pure and browser-safe: the extension bundles @acb/core too.

import type { Origin } from './types.js';

/** Whole host labels / dash-separated tokens that mark a money site. */
const TOKENS = new Set([
  'bank', 'banking', 'netbanking', 'onlinebanking', 'ebanking', 'mobilebanking',
  'pay', 'payment', 'payments', 'checkout', 'billing', 'wallet', 'upi',
  'paypal', 'stripe', 'razorpay', 'paytm', 'phonepe', 'gpay', 'venmo', 'cashapp', 'zelle', 'wise',
  'revolut', 'payoneer', 'skrill', 'klarna', 'afterpay', 'braintree', 'adyen', 'squareup',
  'amex', 'americanexpress', 'visa', 'mastercard', 'capitalone', 'chase', 'citi', 'citibank',
  'wellsfargo', 'barclays', 'hsbc', 'santander', 'hdfcbank', 'icicibank', 'axisbank', 'kotak', 'sbi',
  'onlinesbi', 'yesbank', 'pnb', 'bankofamerica', 'bofa',
  'coinbase', 'binance', 'kraken', 'crypto', 'bitstamp', 'kucoin', 'okx', 'bybit', 'wazirx',
  'metamask', 'blockchain', 'zerodha', 'groww', 'upstox', 'robinhood', 'etrade', 'schwab', 'fidelity',
  'vanguard', 'interactivebrokers', 'tdameritrade',
]);

/** Substrings that mark a money site wherever they appear in a host label. */
const SUBSTRINGS = ['bank', 'paypal', 'banking', 'wallet', 'crypto', 'brokerage', 'trading'];

/**
 * True when automatic filling must be refused for this origin. Deliberately over-broad: a false
 * positive only means the agent falls back to asking the human.
 */
export function isSensitiveOrigin(origin: Origin, extraHosts: readonly string[] = []): boolean {
  let host: string;
  try {
    host = new URL(origin).hostname.toLowerCase();
  } catch {
    return true;
  }
  for (const extra of extraHosts) {
    const e = extra.trim().toLowerCase();
    if (e && (host === e || host.endsWith('.' + e))) return true;
  }
  const labels = host.split('.');
  for (const label of labels) {
    if (TOKENS.has(label)) return true;
    for (const tok of label.split('-')) if (TOKENS.has(tok)) return true;
    if (SUBSTRINGS.some((s) => label.includes(s))) return true;
  }
  return false;
}
