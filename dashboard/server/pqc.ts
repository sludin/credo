/**
 * Post-quantum TLS policy for the dashboard (the Node counterpart of credo-lib's `pqc` module).
 *
 * - `prefer` (default): Node/OpenSSL already offers X25519MLKEM768 first; a classical
 *   fallback is allowed and logged as a warning.
 * - `require`: only X25519MLKEM768 is offered and only over TLS 1.3, so a peer that cannot
 *   negotiate it fails the handshake.
 */
import type { TLSSocket, SecureContextOptions } from 'tls';

export type PqcMode = 'prefer' | 'require';

export const PQC_GROUP = 'X25519MLKEM768';

export function parsePqcMode(value: unknown): PqcMode {
  if (value === undefined || value === null || value === '') return 'prefer';
  if (value === 'prefer' || value === 'require') return value;
  throw new Error(`pqcMode must be "prefer" or "require", got ${JSON.stringify(value)}`);
}

/** TLS options that enforce the mode. Empty in `prefer` mode (the defaults already prefer it). */
export function pqcTlsOptions(mode: PqcMode): Pick<SecureContextOptions, 'ecdhCurve' | 'minVersion'> {
  return mode === 'require' ? { ecdhCurve: PQC_GROUP, minVersion: 'TLSv1.3' } : {};
}

export function isPqGroup(name: string | undefined): boolean {
  return !!name && name.includes('MLKEM');
}

const REPEAT_AFTER_MS = 10 * 60 * 1000;
const seen = new Map<string, { group: string; at: number }>();

/** Reports a finished handshake: INFO when post-quantum, a loud WARN when it fell back. */
export function reportKeyExchange(
  direction: 'inbound' | 'outbound',
  peer: string,
  socket: Pick<TLSSocket, 'getEphemeralKeyInfo'> & Partial<Pick<TLSSocket, 'getProtocol' | 'isSessionReused'>>,
  write: (line: string) => void = (l) => process.stderr.write(l),
  now: number = Date.now(),
): void {
  // Node only implements getEphemeralKeyInfo() for client sockets, so an accepted
  // connection's key exchange cannot be observed from here (enforcement in `require` mode
  // still works through ecdhCurve). pqcPolicyNote() says so once at startup.
  if (direction === 'inbound') return;

  let group: string | undefined;
  try {
    group = (socket.getEphemeralKeyInfo() as { name?: string } | null)?.name;
  } catch {
    return;
  }
  if (!group) {
    // Older Node versions do not name hybrid groups in getEphemeralKeyInfo(). Say so once per
    // peer rather than staying silent, so a missing line is never mistaken for "all good".
    // A reused session negotiated nothing new, so there is nothing to report either way.
    if (socket.getProtocol?.() === 'TLSv1.3' && !socket.isSessionReused?.()) {
      const unknownKey = `${direction}:${peer}:unknown`;
      if (!seen.has(unknownKey)) {
        seen.set(unknownKey, { group: '', at: now });
        write(
          `[dashboard] TLS 1.3 key exchange group is not reported by this Node/OpenSSL version direction=${direction} peer=${peer}; cannot confirm ${PQC_GROUP}\n`,
        );
      }
    }
    return;
  }

  const key = `${direction}:${peer}`;
  const prev = seen.get(key);
  if (prev && prev.group === group && now - prev.at < REPEAT_AFTER_MS) return;
  seen.set(key, { group, at: now });

  if (isPqGroup(group)) {
    write(`[dashboard] TLS key exchange is post-quantum direction=${direction} peer=${peer} group=${group}\n`);
  } else {
    write(
      `[dashboard] WARN PQC FALLBACK: negotiated a classical key exchange direction=${direction} peer=${peer} group=${group}; peer does not support ${PQC_GROUP}\n`,
    );
  }
}

/** One line for the startup log describing the active policy and what can be observed. */
export function pqcPolicyNote(mode: PqcMode): string {
  return (
    `[dashboard] pqcMode=${mode} (outbound connections log their key exchange; ` +
    `Node cannot report the key exchange of inbound connections)\n`
  );
}

/** Test hook. */
export function resetPqcLogState(): void {
  seen.clear();
}
