/**
 * PQ-clean encrypted share packaging for the JRSS ceremony.
 *
 * Uses ML-KEM-768 (FIPS 203) for key encapsulation and AES-256-GCM for
 * symmetric encryption. No elliptic curve or discrete-log assumption.
 */

import { ml_kem768 } from '@noble/post-quantum/ml-kem.js'
import { fieldToBytes, bytesToFieldElement } from './field.js'
import type { JrssRecipientPackage } from './protocol.js'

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

/**
 * Encrypt a share package for a recipient using their ML-KEM encapsulation key.
 */
export async function encryptSharePackage(
  recipientEncapKey: Uint8Array,
  recipientAddress: string,
  pkg: JrssRecipientPackage,
): Promise<EncryptedSharePackage> {
  // KEM: encapsulate to get shared secret
  const { cipherText: kemCiphertext, sharedSecret } = ml_kem768.encapsulate(recipientEncapKey)

  // Derive AES-256-GCM key from shared secret via HKDF
  const aesKey = await deriveAesKey(sharedSecret)

  // Serialize the share data
  const plaintext = serializeRecipientPackage(pkg)

  // Encrypt with AES-256-GCM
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

/**
 * Decrypt a share package using the recipient's ML-KEM decapsulation key.
 */
export async function decryptSharePackage(
  decapKey: Uint8Array,
  pkg: EncryptedSharePackage,
): Promise<JrssRecipientPackage> {
  // KEM: decapsulate to recover shared secret
  const sharedSecret = ml_kem768.decapsulate(pkg.kemCiphertext, decapKey)

  // Derive AES-256-GCM key
  const aesKey = await deriveAesKey(sharedSecret)

  // Decrypt
  const plaintext = new Uint8Array(
    await crypto.subtle.decrypt(
      { name: 'AES-GCM', iv: pkg.nonce as BufferSource },
      aesKey,
      pkg.ciphertext as BufferSource,
    ),
  )

  return deserializeRecipientPackage(plaintext)
}

// ── Serialization ──────────────────────────────────────────────────────────

/**
 * Serialize a JrssRecipientPackage to bytes.
 * Format: recipientIndex(u32 BE) || numSlots(u32 BE) || [k1(32B) || k2(32B)]...
 */
function serializeRecipientPackage(pkg: JrssRecipientPackage): Uint8Array {
  const numSlots = pkg.slots.length
  const buf = new Uint8Array(4 + 4 + numSlots * 64)
  const dv = new DataView(buf.buffer)
  dv.setUint32(0, pkg.recipientIndex, false)
  dv.setUint32(4, numSlots, false)
  let offset = 8
  for (const slot of pkg.slots) {
    buf.set(fieldToBytes(slot.k1Share), offset); offset += 32
    buf.set(fieldToBytes(slot.k2Share), offset); offset += 32
  }
  return buf
}

function deserializeRecipientPackage(data: Uint8Array): JrssRecipientPackage {
  const dv = new DataView(data.buffer, data.byteOffset, data.byteLength)
  const recipientIndex = dv.getUint32(0, false)
  const numSlots = dv.getUint32(4, false)
  const slots: { k1Share: bigint; k2Share: bigint }[] = []
  let offset = 8
  for (let i = 0; i < numSlots; i++) {
    const k1Share = bytesToFieldElement(data.slice(offset, offset + 32)); offset += 32
    const k2Share = bytesToFieldElement(data.slice(offset, offset + 32)); offset += 32
    slots.push({ k1Share, k2Share })
  }
  return { recipientIndex, slots }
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
