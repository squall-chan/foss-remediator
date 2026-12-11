import { clamp, round } from 'lodash';

/**
 * Formats HKD/USD remittance fee amounts safely.
 * Note: Only uses lodash round() and clamp(); never invokes _.template().
 */
export function formatRemittanceAmount(amount, currency = 'HKD') {
  const numeric = Number(amount);
  if (!Number.isFinite(numeric)) {
    throw new RangeError('Amount must be a finite number');
  }
  const bounded = clamp(numeric, 0, 10_000_000);
  return `${currency} ${round(bounded, 2).toFixed(2)}`;
}
