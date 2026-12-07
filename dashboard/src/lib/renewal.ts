/** Shepherd's own fallback when an assignment has no renewBeforeDays set (shepherd/src/config.rs). */
export const DEFAULT_RENEW_BEFORE_DAYS = 30;

const DAY_MS = 86_400_000;

export type RenewalInput = {
  /** Days until the cert expires; null when unknown. */
  daysLeft: number | null;
  renewBeforeDays?: number | null;
  /** When Shepherd will renew because of the CA's ARI window (ISO time), if it has a usable one. */
  ariRenewAt?: string | null;
};

export type RenewalEstimate = {
  /** Whole days until Shepherd attempts renewal; <= 0 means due on the next sweep. */
  days: number;
  /** `ari` when the CA's ARI window decides, `days` when it is the renewBeforeDays threshold. */
  basis: 'ari' | 'days';
};

/**
 * Days until Shepherd will actually attempt renewal. A usable ARI window wins over
 * renewBeforeDays (that is the order Shepherd itself decides in), so the figure shown here
 * matches what will happen.
 */
export function renewalEstimate(input: RenewalInput, now: Date = new Date()): RenewalEstimate | null {
  if (input.ariRenewAt) {
    const at = Date.parse(input.ariRenewAt);
    if (Number.isFinite(at)) return { days: Math.ceil((at - now.getTime()) / DAY_MS), basis: 'ari' };
  }
  if (input.daysLeft === null) return null;
  return { days: input.daysLeft - (input.renewBeforeDays ?? DEFAULT_RENEW_BEFORE_DAYS), basis: 'days' };
}

/** Table cell text: "Due", or "12d", with a trailing "*" when the CA's ARI window decided it. */
export function renewalLabel(e: RenewalEstimate): string {
  const base = e.days <= 0 ? 'Due' : `${e.days}d`;
  return e.basis === 'ari' ? `${base} (ARI)` : base;
}
