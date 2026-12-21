// Injected into the page by chrome.scripting.executeScript, which serialises the function source.
// It must therefore be fully self-contained: no imports (type-only imports are erased), no closures
// over module scope, every helper declared inside. Never echo, log or return the credential values.
//
// One call fills one step of a sign-in, whichever the page shows, in this order:
//   1. a visible, empty password field  -> username (if a field precedes it) + password, submit
//   2. a visible, empty one-time-code field and a TOTP code is available -> the code, submit
//   3. a visible, empty username/email field (identifier-first pages) -> the username, submit
// Multi-page sign-ins (e.g. email, then password, then code) are handled by calling it once per page.
import type { FillConfig, FillResult } from '@acb/core';

export function fillAndSubmit(
  expectedOrigin: string,
  creds: { username: string; password: string; totp?: string },
  cfg: FillConfig,
): FillResult {
  const fail = (code: Extract<FillResult, { status: 'error' }>['code']): FillResult => ({ status: 'error', code });

  // Layer 3 of the origin defence: re-check inside the page, and only ever fill the top frame.
  if (window.top !== window) return fail('not_top_frame');
  if (location.origin !== expectedOrigin) return fail('origin_mismatch');

  const visible = (el: Element): boolean => {
    if (el.getClientRects().length === 0) return false;
    const s = getComputedStyle(el);
    return s.visibility !== 'hidden' && s.display !== 'none';
  };
  const attrs = (el: Element): string =>
    ['name', 'id', 'autocomplete', 'aria-label', 'placeholder']
      .map((a) => el.getAttribute(a) ?? '')
      .join(' ')
      .toLowerCase();
  const textLike = (i: HTMLInputElement): boolean => ['text', 'email', 'tel', 'number', ''].includes(i.type);
  const inputs = Array.from(document.querySelectorAll('input'));

  // The post target must stay on this origin (a same-origin page can still post elsewhere).
  // getAttribute, not form.action: an <input name="action"> would shadow the property.
  const sameOriginTarget = (attr: string | null): boolean => {
    if (attr === null || attr === '') return true;
    try {
      return new URL(attr, document.baseURI).origin === location.origin;
    } catch {
      return false;
    }
  };

  // Native setter + events so frameworks that track input state see the change.
  const setValue = (el: HTMLInputElement, v: string): void => {
    const setter = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value')?.set;
    if (setter) setter.call(el, v);
    else el.value = v;
    el.dispatchEvent(new Event('input', { bubbles: true }));
    el.dispatchEvent(new Event('change', { bubbles: true }));
  };

  /** A visible same-origin "Next / Sign in / Verify" button, for pages without a <form>. */
  const findButton = (): HTMLElement | null => {
    const words = /^(next|continue|sign in|log ?in|verify|submit|done|confirm)$/i;
    for (const b of Array.from(document.querySelectorAll('button, [role="button"], input[type="submit"]'))) {
      if (!(b instanceof HTMLElement) || !visible(b)) continue;
      const label = ((b as HTMLInputElement).type === 'submit' ? (b as HTMLInputElement).value : b.textContent ?? '').trim();
      if (words.test(label) && sameOriginTarget(b.getAttribute('formaction'))) return b;
    }
    return null;
  };

  /** Resolves how to submit; returns an error code when it would be unsafe or impossible. */
  const planSubmit = (field: HTMLInputElement): { run: () => void } | { error: 'cross_origin_action' | 'no_form' } => {
    const form = field.form;
    if (form && !sameOriginTarget(form.getAttribute('action'))) return { error: 'cross_origin_action' };
    if (cfg.submit.kind === 'click') {
      const el = document.querySelector(cfg.submit.selector);
      if (!(el instanceof HTMLElement) || !visible(el)) return { error: 'no_form' };
      if (!sameOriginTarget(el.getAttribute('formaction'))) return { error: 'cross_origin_action' };
      return { run: () => el.click() };
    }
    if (form) {
      return {
        run: () => {
          if (!form.checkValidity()) throw new Error('invalid form');
          if (cfg.submit.kind === 'enter') {
            // Synthetic Enter does not trigger implicit submission, so submit if the page did not handle it.
            const key = { key: 'Enter', code: 'Enter', keyCode: 13, bubbles: true, cancelable: true };
            const handled = !field.dispatchEvent(new KeyboardEvent('keydown', key));
            if (!handled) form.requestSubmit();
            field.dispatchEvent(new KeyboardEvent('keyup', key));
          } else {
            form.requestSubmit();
          }
        },
      };
    }
    const button = findButton();
    if (button) return { run: () => button.click() };
    return { error: 'no_form' };
  };

  const fillAndGo = (fields: Array<[HTMLInputElement, string]>, submitFrom: HTMLInputElement): FillResult => {
    const plan = planSubmit(submitFrom);
    if ('error' in plan) return fail(plan.error);
    try {
      for (const [el, v] of fields) setValue(el, v);
      plan.run();
      return { status: 'submitted' };
    } catch {
      // Never leave a secret sitting in the DOM after a failed submit.
      try {
        for (const [el] of fields) setValue(el, '');
      } catch {
        /* best effort */
      }
      return fail('submit_failed');
    }
  };

  // ---- 1. password step
  let pw: HTMLInputElement | null = null;
  if (cfg.passwordSelector) {
    const el = document.querySelector(cfg.passwordSelector);
    // Never type the password into a visible text box, whatever the fill config says.
    pw = el instanceof HTMLInputElement && el.type === 'password' ? el : null;
  } else {
    pw = inputs.find((i) => i.type === 'password' && visible(i)) ?? null;
  }
  if (pw && visible(pw) && pw.value === '') {
    let user: HTMLInputElement | null = null;
    if (cfg.usernameSelector) {
      const el = document.querySelector(cfg.usernameSelector);
      user = el instanceof HTMLInputElement ? el : null;
    } else {
      // Nearest visible text-like input preceding the password field in document order.
      const before = inputs.slice(0, inputs.indexOf(pw));
      user = before.reverse().find((i) => ['text', 'email', 'tel', ''].includes(i.type) && visible(i)) ?? null;
    }
    const fields: Array<[HTMLInputElement, string]> = [];
    if (user && creds.username && user.value !== creds.username) fields.push([user, creds.username]);
    fields.push([pw, creds.password]);
    return fillAndGo(fields, pw);
  }
  // A password field we did not fill (already has a value) means this page is not ours to touch.
  if (pw && visible(pw)) return fail('no_form');

  // ---- 2. one-time-code step
  if (creds.totp) {
    const otpWords = /one-time-code|\botp\b|totp|2fa|mfa|one.?time|verification|security.?code|auth.?code|\bpin\b|\bcode\b/;
    const otp = inputs.find((i) => textLike(i) && visible(i) && i.value === '' && otpWords.test(attrs(i).replace(/[_-]/g, ' ')));
    if (otp) return fillAndGo([[otp, creds.totp]], otp);
  }

  // ---- 3. identifier-first step (username/email only)
  if (creds.username) {
    const userWords = /username|e-?mail|\buser\b|login|identifier|account/;
    const id = inputs.find(
      (i) => textLike(i) && visible(i) && i.value === '' && (i.type === 'email' || userWords.test(attrs(i).replace(/[_]/g, ' '))),
    );
    if (id) return fillAndGo([[id, creds.username]], id);
  }

  return fail('no_form');
}

/**
 * Injected before asking the broker for an automatic fill: true when the page shows a field one of
 * the steps above could fill (visible and empty). Reads no values and returns only a boolean, so
 * ordinary pages on a tagged site do not use up the broker's per-site automatic-fill budget.
 */
export function detectLoginStep(): boolean {
  if (window.top !== window) return false;
  const visible = (el: Element): boolean => {
    if (el.getClientRects().length === 0) return false;
    const s = getComputedStyle(el);
    return s.visibility !== 'hidden' && s.display !== 'none';
  };
  const attrs = (el: Element): string =>
    ['name', 'id', 'autocomplete', 'aria-label', 'placeholder']
      .map((a) => el.getAttribute(a) ?? '')
      .join(' ')
      .toLowerCase()
      .replace(/[_-]/g, ' ');
  const words = /one time code|\botp\b|totp|2fa|mfa|one.?time|verification|security.?code|auth.?code|\bpin\b|\bcode\b|username|e ?mail|\buser\b|login|identifier|account/;
  for (const i of Array.from(document.querySelectorAll('input'))) {
    if (!visible(i) || i.value !== '') continue;
    if (i.type === 'password' || i.type === 'email') return true;
    if (['text', 'tel', 'number', ''].includes(i.type) && words.test(attrs(i))) return true;
  }
  return false;
}
