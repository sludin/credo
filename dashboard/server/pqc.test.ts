import { describe, it, expect, beforeEach } from 'vitest';
import { parsePqcMode, pqcPolicyNote, pqcTlsOptions, reportKeyExchange, resetPqcLogState, isPqGroup } from './pqc';

const sock = (name?: string) => ({ getEphemeralKeyInfo: () => (name ? { type: 'TLSGroup', name } : null) }) as any;

describe('pqc policy', () => {
  beforeEach(() => resetPqcLogState());

  it('defaults to prefer and rejects unknown modes', () => {
    expect(parsePqcMode(undefined)).toBe('prefer');
    expect(parsePqcMode('')).toBe('prefer');
    expect(parsePqcMode('require')).toBe('require');
    expect(() => parsePqcMode('strict')).toThrow(/prefer.*require/);
  });

  it('require restricts the group and TLS version; prefer changes nothing', () => {
    expect(pqcTlsOptions('prefer')).toEqual({});
    expect(pqcTlsOptions('require')).toEqual({ ecdhCurve: 'X25519MLKEM768', minVersion: 'TLSv1.3' });
  });

  it('recognises post-quantum groups', () => {
    expect(isPqGroup('X25519MLKEM768')).toBe(true);
    expect(isPqGroup('X25519')).toBe(false);
    expect(isPqGroup(undefined)).toBe(false);
  });

  it('logs post-quantum at info and a classical fallback as a loud warning', () => {
    const out: string[] = [];
    reportKeyExchange('outbound', 'shepherd', sock('X25519MLKEM768'), (l) => out.push(l));
    reportKeyExchange('outbound', 'old-peer', sock('X25519'), (l) => out.push(l));
    expect(out[0]).toContain('post-quantum');
    expect(out[1]).toContain('PQC FALLBACK');
    expect(out[1]).toContain('old-peer');
  });

  it('does not repeat an unchanged peer/group, but reports a change', () => {
    const out: string[] = [];
    const w = (l: string) => out.push(l);
    reportKeyExchange('outbound', 'p', sock('X25519'), w, 1000);
    reportKeyExchange('outbound', 'p', sock('X25519'), w, 2000);
    expect(out).toHaveLength(1);
    reportKeyExchange('outbound', 'p', sock('X25519MLKEM768'), w, 3000);
    expect(out).toHaveLength(2);
    reportKeyExchange('outbound', 'p', sock('X25519MLKEM768'), w, 3000 + 11 * 60 * 1000);
    expect(out).toHaveLength(3);
  });

  it('stays silent when nothing was negotiated (TLS 1.2)', () => {
    const out: string[] = [];
    reportKeyExchange('outbound', 'x', sock(undefined), (l) => out.push(l));
    expect(out).toHaveLength(0);
  });

  it('never logs inbound connections: Node cannot observe them', () => {
    const out: string[] = [];
    const s = { ...sock(undefined), getProtocol: () => 'TLSv1.3' } as any;
    reportKeyExchange('inbound', 'x', s, (l) => out.push(l));
    reportKeyExchange('inbound', 'x', sock('X25519'), (l) => out.push(l));
    expect(out).toHaveLength(0);
    expect(pqcPolicyNote('prefer')).toContain('inbound');
  });

  it('stays silent for a reused session', () => {
    const out: string[] = [];
    const s = { ...sock(undefined), getProtocol: () => 'TLSv1.3', isSessionReused: () => true } as any;
    reportKeyExchange('outbound', 'shepherd', s, (l) => out.push(l));
    expect(out).toHaveLength(0);
  });

  it('says so once when TLS 1.3 negotiated a group this Node cannot name', () => {
    const out: string[] = [];
    const s = { ...sock(undefined), getProtocol: () => 'TLSv1.3' } as any;
    reportKeyExchange('outbound', 'shepherd', s, (l) => out.push(l));
    reportKeyExchange('outbound', 'shepherd', s, (l) => out.push(l));
    expect(out).toHaveLength(1);
    expect(out[0]).toContain('cannot confirm');
  });
});
