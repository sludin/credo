import fs from 'fs';
import https from 'https';
import { X509Certificate } from 'crypto';
import axios, { AxiosInstance } from 'axios';
import type { DashboardConfig } from './config';
import { pqcTlsOptions, reportKeyExchange } from './pqc';

type ClientGroup = {
  api: AxiosInstance;
  /** SHA-256 fingerprint of the dashboard mTLS service cert (lowercase hex, no colons). */
  certFingerprint: string;
  certPath: string;
  /** vigil:// URI SANs extracted from the dashboard service cert (may be empty). */
  certIdentityUris: string[];
};

function extractIdentityUris(certPem: Buffer): string[] {
  try {
    const san = new X509Certificate(certPem).subjectAltName ?? '';
    return san.split(',').map((s) => s.trim()).filter((s) => s.startsWith('URI:')).map((s) => s.slice(4).trim());
  } catch {
    return [];
  }
}

export function createShepherdClients(config: DashboardConfig): ClientGroup {
  const certPem = fs.readFileSync(config.mtls.certPath);
  const certFingerprint = new X509Certificate(certPem).fingerprint256.replace(/:/g, '').toLowerCase();
  const certIdentityUris = extractIdentityUris(certPem);

  // Reports each new connection's negotiated key exchange (post-quantum, or a loud
  // fallback warning), and in `require` mode restricts the handshake to X25519MLKEM768.
  class PqcAgent extends https.Agent {
    createConnection(options: any, callback?: any) {
      const socket = (https.Agent.prototype as any).createConnection.call(this, options, callback);
      socket.once('secureConnect', () => {
        reportKeyExchange('outbound', String(options.servername || options.host || 'shepherd'), socket);
      });
      return socket;
    }
  }

  const agent = new PqcAgent({
    ...pqcTlsOptions(config.pqcMode),
    cert: certPem,
    key: fs.readFileSync(config.mtls.keyPath),
    ca: config.mtls.caPath ? fs.readFileSync(config.mtls.caPath) : undefined,
    rejectUnauthorized: config.mtls.rejectUnauthorized,
    keepAlive: true,
  });

  const common = {
    httpsAgent: agent,
    timeout: config.requestTimeoutSeconds * 1000,
  };

  const api = axios.create({
    ...common,
    baseURL: config.shepherdApiUrl,
  });

  return { api, certFingerprint, certPath: config.mtls.certPath, certIdentityUris };
}
