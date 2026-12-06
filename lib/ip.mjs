import { isIP } from 'node:net';

// Canonical numeric addresses only. Never resolve event-controlled hostnames.
export function parseIp(input) {
  if (typeof input !== 'string' || input.includes('%') || input.trim() !== input) {
    throw new Error('invalid_ip');
  }
  const family = isIP(input);
  if (family === 4) {
    const parts = input.split('.').map(Number);
    return { family, value: parts.reduce((n, x) => (n << 8n) | BigInt(x), 0n), ip: parts.join('.') };
  }
  if (family !== 6) throw new Error('invalid_ip');
  // Reject mapped/embedded IPv4 so two address families cannot alias one identity.
  if (input.includes('.')) throw new Error('embedded_ipv4_not_supported');
  const sides = input.toLowerCase().split('::');
  const left = sides[0] ? sides[0].split(':') : [];
  const right = sides.length === 2 && sides[1] ? sides[1].split(':') : [];
  const words = sides.length === 2 ? [...left, ...Array(8 - left.length - right.length).fill('0'), ...right] : left;
  const values = words.map(x => parseInt(x, 16));
  const value = values.reduce((n, x) => (n << 16n) | BigInt(x), 0n);
  if ((value >> 32n) === 0xffffn) throw new Error('mapped_ipv4_not_supported');
  return { family, value, ip: values.map(x => x.toString(16)).join(':') };
}

export function parseCidr(input) {
  if (typeof input !== 'string') throw new Error('invalid_cidr');
  const parts = input.split('/');
  if (parts.length !== 2 || !/^\d+$/.test(parts[1])) throw new Error('invalid_cidr');
  const address = parseIp(parts[0]);
  const bits = address.family === 4 ? 32 : 128;
  const prefix = Number(parts[1]);
  if (prefix < 0 || prefix > bits) throw new Error('invalid_cidr');
  const shift = BigInt(bits - prefix);
  return { family: address.family, network: (address.value >> shift) << shift, prefix, shift };
}

export function inCidr(address, range) {
  return address.family === range.family && ((address.value >> range.shift) << range.shift) === range.network;
}

const forbidden = [
  '0.0.0.0/8', '10.0.0.0/8', '100.64.0.0/10', '127.0.0.0/8',
  '169.254.0.0/16', '172.16.0.0/12', '192.168.0.0/16', '224.0.0.0/4', '240.0.0.0/4',
  '::/96', '::1/128', 'fc00::/7', 'fe80::/10', 'ff00::/8'
].map(parseCidr);

// Documentation ranges are intentionally usable in this simulation, never live.
export function isExternalCandidate(address) {
  return !forbidden.some(range => inCidr(address, range));
}
