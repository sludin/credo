import { describe, expect, it } from 'vitest';
import { renewalEstimate, renewalLabel } from './renewal';

const NOW = new Date('2026-12-07T00:00:00Z');

describe('renewalEstimate', () => {
  it('uses renewBeforeDays when there is no ARI window', () => {
    expect(renewalEstimate({ daysLeft: 75, renewBeforeDays: 75 }, NOW)).toEqual({ days: 0, basis: 'days' });
    expect(renewalEstimate({ daysLeft: 75, renewBeforeDays: 60 }, NOW)).toEqual({ days: 15, basis: 'days' });
  });

  it('falls back to the 30 day default', () => {
    expect(renewalEstimate({ daysLeft: 40 }, NOW)).toEqual({ days: 10, basis: 'days' });
  });

  it('prefers the ARI renewal time over renewBeforeDays', () => {
    // origin.ludin.org: renewBeforeDays says due now, ARI says about 45 days out.
    const e = renewalEstimate(
      { daysLeft: 75, renewBeforeDays: 75, ariRenewAt: '2027-01-21T00:00:00Z' }, NOW);
    expect(e).toEqual({ days: 45, basis: 'ari' });
  });

  it('reports an ARI time in the past as due', () => {
    expect(renewalEstimate({ daysLeft: 50, ariRenewAt: '2026-12-01T00:00:00Z' }, NOW)?.days).toBeLessThanOrEqual(0);
  });

  it('ignores an unparseable ARI time and returns null with no data at all', () => {
    expect(renewalEstimate({ daysLeft: 50, renewBeforeDays: 20, ariRenewAt: 'nonsense' }, NOW)?.basis).toBe('days');
    expect(renewalEstimate({ daysLeft: null }, NOW)).toBeNull();
  });
});

describe('renewalLabel', () => {
  it('labels due, days and ARI', () => {
    expect(renewalLabel({ days: 0, basis: 'days' })).toBe('Due');
    expect(renewalLabel({ days: 12, basis: 'days' })).toBe('12d');
    expect(renewalLabel({ days: 45, basis: 'ari' })).toBe('45d (ARI)');
  });
});
