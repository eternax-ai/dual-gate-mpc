/**
 * PQ-clean encrypted share packaging and request authentication for the JRSS
 * ceremony.
 *
 * Uses ML-KEM-768 (FIPS 203) for key encapsulation, AES-256-GCM for symmetric
 * encryption, and SLH-DSA (FIPS 205) for member authentication. No elliptic
 * curve or discrete-log assumption.
 */

import { ml_kem768 } from '@noble/post-quantum/ml-kem.js'
import { slh_dsa_shake_128s } from '@noble/post-quantum/slh-dsa.js'
import { sha256 } from '@noble/hashes/sha2.js'
import { fieldToBytes, bytesToFieldElement } from './field.js'
import type { CrossCheckPackage, JrssRowPackage, SlotRows } from './protocol.js'

// ── ML-KEM keypair management ──────────────────────────────────────────────

export interface CeremonyKeypair {
  encapsulationKey: Uint8Array  // 1184 bytes (public)
  decapsulationKey: Uint8Array  // 2400 bytes (private)
}

export function generateCeremonyKeypair(): CeremonyKeypair {
  const { publicKey, secretKey } = ml_kem768.keygen()
  return { encapsulationKey: publicKey, decapsulationKey: secretKey }
}

// ── Encrypted share package ────────────────────────────────────────────────

export interface EncryptedSharePackage {
  recipientAddress: string
  /** ML-KEM ciphertext (1088 bytes). */
  kemCiphertext: Uint8Array
  /** AES-256-GCM nonce (12 bytes). */
  nonce: Uint8Array
  /** AES-256-GCM ciphertext + tag. */
  ciphertext: Uint8Array
}

/** ML-KEM encapsulate + AES-256-GCM seal of arbitrary bytes to one recipient. */
async function seal(
  recipientEncapKey: Uint8Array,
  recipientAddress: string,
  plaintext: Uint8Array,
): Promise<EncryptedSharePackage> {
  const { cipherText: kemCiphertext, sharedSecret } = ml_kem768.encapsulate(recipientEncapKey)
  const aesKey = await deriveAesKey(sharedSecret)
  const nonce = new Uint8Array(12)
  crypto.getRandomValues(nonce)
  const ciphertext = new Uint8Array(
    await crypto.subtle.encrypt(
      { name: 'AES-GCM', iv: nonce as BufferSource },
      aesKey,
      plaintext as BufferSource,
    ),
  )
  return { recipientAddress, kemCiphertext, nonce, ciphertext }
}

/** ML-KEM decapsulate + AES-256-GCM open. */
async function open(decapKey: Uint8Array, pkg: EncryptedSharePackage): Promise<Uint8Array> {
  const sharedSecret = ml_kem768.decapsulate(pkg.kemCiphertext, decapKey)
  const aesKey = await deriveAesKey(sharedSecret)
  return new Uint8Array(
    await crypto.subtle.decrypt(
      { name: 'AES-GCM', iv: pkg.nonce as BufferSource },
      aesKey,
      pkg.ciphertext as BufferSource,
    ),
  )
}

/**
 * Encrypt a dealt row package for a recipient using their ML-KEM encapsulation key.
 */
export async function encryptSharePackage(
  recipientEncapKey: Uint8Array,
  recipientAddress: string,
  pkg: JrssRowPackage,
): Promise<EncryptedSharePackage> {
  return seal(recipientEncapKey, recipientAddress, serializeRowPackage(pkg))
}

/**
 * Decrypt a dealt row package using the recipient's ML-KEM decapsulation key.
 */
export async function decryptSharePackage(
  decapKey: Uint8Array,
  pkg: EncryptedSharePackage,
): Promise<JrssRowPackage> {
  return deserializeRowPackage(await open(decapKey, pkg))
}

/** Encrypt a pairwise cross-check package for one peer. */
export async function encryptCrossCheckPackage(
  recipientEncapKey: Uint8Array,
  recipientAddress: string,
  pkg: CrossCheckPackage,
): Promise<EncryptedSharePackage> {
  return seal(recipientEncapKey, recipientAddress, serializeCrossCheckPackage(pkg))
}

/** Decrypt a pairwise cross-check package. */
export async function decryptCrossCheckPackage(
  decapKey: Uint8Array,
  pkg: EncryptedSharePackage,
): Promise<CrossCheckPackage> {
  return deserializeCrossCheckPackage(await open(decapKey, pkg))
}

// ── Serialization ──────────────────────────────────────────────────────────

/**
 * Format: recipientIndex(u32 BE) || numSlots(u32 BE) || t(u32 BE)
 *         || [k1Row(t * 32B) || k2Row(t * 32B)]...
 */
function serializeRowPackage(pkg: JrssRowPackage): Uint8Array {
  const numSlots = pkg.slots.length
  const t = numSlots > 0 ? pkg.slots[0]!.k1Row.length : 0
  for (const slot of pkg.slots) {
    if (slot.k1Row.length !== t || slot.k2Row.length !== t) {
      throw new Error('ragged row package: every slot must carry t coefficients')
    }
  }
  const buf = new Uint8Array(12 + numSlots * t * 64)
  const dv = new DataView(buf.buffer)
  dv.setUint32(0, pkg.recipientIndex, false)
  dv.setUint32(4, numSlots, false)
  dv.setUint32(8, t, false)
  let offset = 12
  for (const slot of pkg.slots) {
    for (const c of slot.k1Row) { buf.set(fieldToBytes(c), offset); offset += 32 }
    for (const c of slot.k2Row) { buf.set(fieldToBytes(c), offset); offset += 32 }
  }
  return buf
}

function deserializeRowPackage(data: Uint8Array): JrssRowPackage {
  const dv = new DataView(data.buffer, data.byteOffset, data.byteLength)
  const recipientIndex = dv.getUint32(0, false)
  const numSlots = dv.getUint32(4, false)
  const t = dv.getUint32(8, false)
  if (data.length !== 12 + numSlots * t * 64) {
    throw new Error('row package length does not match its header')
  }
  const slots: SlotRows[] = []
  let offset = 12
  const readRow = () => {
    const row: bigint[] = []
    for (let i = 0; i < t; i++) {
      row.push(bytesToFieldElement(data.slice(offset, offset + 32)))
      offset += 32
    }
    return row
  }
  for (let i = 0; i < numSlots; i++) {
    slots.push({ k1Row: readRow(), k2Row: readRow() })
  }
  return { recipientIndex, slots }
}

/**
 * Format: recipientIndex(u32 BE) || numDealers(u32 BE) || numSlots(u32 BE)
 *         || [k1(32B) || k2(32B)]... in dealer-major order
 */
function serializeCrossCheckPackage(pkg: CrossCheckPackage): Uint8Array {
  const numDealers = pkg.perDealer.length
  const numSlots = numDealers > 0 ? pkg.perDealer[0]!.length : 0
  for (const slots of pkg.perDealer) {
    if (slots.length !== numSlots) {
      throw new Error('ragged cross-check package: every dealer must cover the same slots')
    }
  }
  const buf = new Uint8Array(12 + numDealers * numSlots * 64)
  const dv = new DataView(buf.buffer)
  dv.setUint32(0, pkg.recipientIndex, false)
  dv.setUint32(4, numDealers, false)
  dv.setUint32(8, numSlots, false)
  let offset = 12
  for (const slots of pkg.perDealer) {
    for (const value of slots) {
      buf.set(fieldToBytes(value.k1), offset); offset += 32
      buf.set(fieldToBytes(value.k2), offset); offset += 32
    }
  }
  return buf
}

function deserializeCrossCheckPackage(data: Uint8Array): CrossCheckPackage {
  const dv = new DataView(data.buffer, data.byteOffset, data.byteLength)
  const recipientIndex = dv.getUint32(0, false)
  const numDealers = dv.getUint32(4, false)
  const numSlots = dv.getUint32(8, false)
  if (data.length !== 12 + numDealers * numSlots * 64) {
    throw new Error('cross-check package length does not match its header')
  }
  const perDealer: { k1: bigint; k2: bigint }[][] = []
  let offset = 12
  for (let d = 0; d < numDealers; d++) {
    const slots: { k1: bigint; k2: bigint }[] = []
    for (let s = 0; s < numSlots; s++) {
      const k1 = bytesToFieldElement(data.slice(offset, offset + 32)); offset += 32
      const k2 = bytesToFieldElement(data.slice(offset, offset + 32)); offset += 32
      slots.push({ k1, k2 })
    }
    perDealer.push(slots)
  }
  return { recipientIndex, perDealer }
}

// ── Member authentication (SLH-DSA) ────────────────────────────────────────

/**
 * Member address: first 20 bytes of SHA256(SLH-DSA public key).
 * Matches the H160 the chain derives for a dual-sig account.
 */
export function ceremonyMemberAddress(publicKey: Uint8Array): string {
  return '0x' + toHex(sha256(publicKey).slice(0, 20))
}

/**
 * Bytes a member signs to authenticate one ceremony request.
 *
 * "custody-ceremony-v1" || u32(len) || ceremonyId || u32(len) || action
 *   || u32(len) || payload
 *
 * The payload is signed as the exact string that goes on the wire, so there is
 * no canonicalization gap between what the member signed and what the relay
 * and the other members verify.
 */
export function ceremonyRequestBytes(
  ceremonyId: string,
  action: string,
  payload: string,
): Uint8Array {
  const encoder = new TextEncoder()
  const parts = [encoder.encode(ceremonyId), encoder.encode(action), encoder.encode(payload)]
  const tag = encoder.encode('custody-ceremony-v1')
  const total = tag.length + parts.reduce((sum, p) => sum + 4 + p.length, 0)
  const buf = new Uint8Array(total)
  const dv = new DataView(buf.buffer)
  buf.set(tag, 0)
  let offset = tag.length
  for (const part of parts) {
    dv.setUint32(offset, part.length, false); offset += 4
    buf.set(part, offset); offset += part.length
  }
  return buf
}

export function signCeremonyRequest(
  secretKey: Uint8Array,
  ceremonyId: string,
  action: string,
  payload: string,
): Uint8Array {
  return slh_dsa_shake_128s.sign(ceremonyRequestBytes(ceremonyId, action, payload), secretKey)
}

export function verifyCeremonyRequest(
  publicKey: Uint8Array,
  ceremonyId: string,
  action: string,
  payload: string,
  signature: Uint8Array,
): boolean {
  try {
    return slh_dsa_shake_128s.verify(
      signature,
      ceremonyRequestBytes(ceremonyId, action, payload),
      publicKey,
    )
  } catch {
    return false
  }
}

/**
 * Wire form of an authenticated ceremony message. `payload` is carried as a
 * string so that the bytes covered by `signature` are exactly the bytes
 * transmitted.
 */
export interface SignedCeremonyRequest {
  address: string
  publicKey: string
  signature: string
  payload: string
}

export function buildCeremonyRequest(
  ceremonyId: string,
  action: string,
  payload: unknown,
  publicKey: Uint8Array,
  secretKey: Uint8Array,
): SignedCeremonyRequest {
  const encoded = JSON.stringify(payload)
  return {
    address: ceremonyMemberAddress(publicKey),
    publicKey: toHex(publicKey),
    signature: toHex(signCeremonyRequest(secretKey, ceremonyId, action, encoded)),
    payload: encoded,
  }
}

/**
 * Authenticate a signed ceremony message and return its parsed payload.
 *
 * The claimed address must be the one derived from the public key, so a
 * verified signature binds the message to exactly one member. Used both by the
 * relay to reject unauthorized writes and by members to check inbox items,
 * which is what stops the relay from forging or swapping packages.
 */
export function verifySignedCeremonyRequest(
  ceremonyId: string,
  action: string,
  req: SignedCeremonyRequest,
): { address: string; payload: unknown } {
  if (!req || typeof req.publicKey !== 'string' || typeof req.signature !== 'string'
    || typeof req.payload !== 'string') {
    throw new Error('malformed ceremony request')
  }
  const publicKey = fromHex(req.publicKey)
  const address = ceremonyMemberAddress(publicKey)
  if (typeof req.address === 'string' && req.address.toLowerCase() !== address) {
    throw new Error(`address ${req.address} does not match its public key`)
  }
  if (!verifyCeremonyRequest(publicKey, ceremonyId, action, req.payload, fromHex(req.signature))) {
    throw new Error(`bad ${action} signature from ${address}`)
  }
  return { address, payload: JSON.parse(req.payload) }
}

// ── Hex serialization for relay transport ──────────────────────────────────

export function encryptedPackageToJson(pkg: EncryptedSharePackage): Record<string, string> {
  return {
    recipientAddress: pkg.recipientAddress,
    kemCiphertext: toHex(pkg.kemCiphertext),
    nonce: toHex(pkg.nonce),
    ciphertext: toHex(pkg.ciphertext),
  }
}

export function encryptedPackageFromJson(obj: Record<string, string>): EncryptedSharePackage {
  return {
    recipientAddress: obj.recipientAddress,
    kemCiphertext: fromHex(obj.kemCiphertext),
    nonce: fromHex(obj.nonce),
    ciphertext: fromHex(obj.ciphertext),
  }
}

// ── Helpers ────────────────────────────────────────────────────────────────

async function deriveAesKey(sharedSecret: Uint8Array): Promise<CryptoKey> {
  const keyMaterial = await crypto.subtle.importKey(
    'raw',
    sharedSecret as BufferSource,
    'HKDF',
    false,
    ['deriveKey'],
  )
  return crypto.subtle.deriveKey(
    {
      name: 'HKDF',
      hash: 'SHA-256',
      salt: new TextEncoder().encode('custody-ceremony-v1'),
      info: new TextEncoder().encode('aes-256-gcm'),
    },
    keyMaterial,
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt', 'decrypt'],
  )
}

function toHex(bytes: Uint8Array): string {
  return Array.from(bytes)
    .map(b => b.toString(16).padStart(2, '0'))
    .join('')
}

function fromHex(hex: string): Uint8Array {
  const clean = hex.startsWith('0x') ? hex.slice(2) : hex
  const bytes = new Uint8Array(clean.length / 2)
  for (let i = 0; i < bytes.length; i++) {
    bytes[i] = parseInt(clean.slice(i * 2, i * 2 + 2), 16)
  }
  return bytes
}
