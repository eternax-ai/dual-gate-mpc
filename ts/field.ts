/**
 * Prime field arithmetic over the secp256k1 scalar field.
 *
 * Matches src/field.rs — same domain tags, same encoding.
 */

import { sha256 } from '@noble/hashes/sha2.js'
import { bytesToHex } from '@noble/hashes/utils.js'

/** secp256k1 scalar field order (group order of the curve). */
export const P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141n

/** Reduce n into [0, P). */
export function mod(n: bigint): bigint {
  const r = n % P
  return r < 0n ? r + P : r
}

export function add(a: bigint, b: bigint): bigint {
  return mod(a + b)
}

export function sub(a: bigint, b: bigint): bigint {
  return mod(a - b)
}

export function mul(a: bigint, b: bigint): bigint {
  return mod(a * b)
}

/** Modular inverse via Fermat's little theorem: a^(P-2) mod P. */
export function inv(a: bigint): bigint {
  if (mod(a) === 0n) throw new Error('cannot invert zero')
  return modPow(a, P - 2n, P)
}

export function div(a: bigint, b: bigint): bigint {
  return mul(a, inv(b))
}

export function neg(a: bigint): bigint {
  return mod(-a)
}

/** Modular exponentiation (square-and-multiply). */
export function modPow(base: bigint, exp: bigint, modulus: bigint): bigint {
  base = ((base % modulus) + modulus) % modulus
  let result = 1n
  while (exp > 0n) {
    if (exp & 1n) {
      result = (result * base) % modulus
    }
    base = (base * base) % modulus
    exp >>= 1n
  }
  return result
}

/**
 * Domain-separated hash to field element: H(len(domain) || domain || data) -> Fr.
 *
 * Matches src/field.rs `hash_to_field`.
 */
export function hashToField(domain: Uint8Array | string, data: Uint8Array): bigint {
  const domainBytes = typeof domain === 'string' ? new TextEncoder().encode(domain) : domain
  const lenBuf = new ArrayBuffer(4)
  new DataView(lenBuf).setUint32(0, domainBytes.length, false) // big-endian
  const input = new Uint8Array(4 + domainBytes.length + data.length)
  input.set(new Uint8Array(lenBuf), 0)
  input.set(domainBytes, 4)
  input.set(data, 4 + domainBytes.length)
  const hash = sha256(input)
  return bytesToFieldElement(hash)
}

/** Convert 32 bytes (big-endian) to a field element via mod-order reduction. */
export function bytesToFieldElement(bytes: Uint8Array): bigint {
  let n = 0n
  for (const b of bytes) {
    n = (n << 8n) | BigInt(b)
  }
  return mod(n)
}

/** Serialize a field element to 32 bytes (big-endian). Matches Rust field_to_bytes. */
export function fieldToBytes(x: bigint): Uint8Array {
  const v = mod(x)
  const bytes = new Uint8Array(32)
  let tmp = v
  for (let i = 31; i >= 0; i--) {
    bytes[i] = Number(tmp & 0xFFn)
    tmp >>= 8n
  }
  return bytes
}

/** Hex-encode a field element (no 0x prefix). */
export function fieldToHex(x: bigint): string {
  return bytesToHex(fieldToBytes(x))
}

/** Generate a random field element using crypto.getRandomValues. */
export function randomFieldElement(): bigint {
  const bytes = new Uint8Array(32)
  crypto.getRandomValues(bytes)
  return bytesToFieldElement(bytes)
}
