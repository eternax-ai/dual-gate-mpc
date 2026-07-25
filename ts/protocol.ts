/**
 * Dual-gate MPC custody protocol — TypeScript port of src/protocol.rs.
 *
 * HashCommitted share-correctness profile only (PQ-clean).
 */

import { sha256 } from '@noble/hashes/sha2.js'
import { P, mod, add, mul, hashToField, fieldToBytes, randomFieldElement } from './field.js'
import { randomPolynomial, sharesFromCoefficients, lagrangeInterpolateAtZero, type Share } from './shamir.js'

// ── Types ──────────────────────────────────────────────────────────────────

export interface CoefficientShare {
  coeffId: number
  k1Share: Share  // member's additive share of k1 for this slot
  k2Share: Share  // member's additive share of k2 for this slot
}

export interface HashShareCommitments {
  coeffId: number
  /** perMember[i] commits member (i+1)'s shares for this slot. */
  perMember: Uint8Array[]  // each is 32 bytes
}

export interface SetupResult {
  /** Per-member coefficient shares: memberShares[memberIdx][slotIdx]. */
  memberShares: CoefficientShare[][]
  /** Per-slot hash commitments. */
  commitments: HashShareCommitments[]
  /** Compact binding root over all commitments. */
  setupRoot: Uint8Array
  threshold: number
  n: number
}

export interface ContributionData {
  memberIndex: number  // 1-indexed
  coeffId: number
  messageHash: Uint8Array  // 32 bytes
  evalShare: bigint
  k1Share: bigint
  k2Share: bigint
}

export interface AuthorizationReceipt {
  sigma: bigint
  coeffId: number
  messageHash: Uint8Array
  memberBitmap: number[]
}

// ── Hash commitments (matches Rust commit_share / compute_setuproot) ───────

/**
 * Commit a member's shares for one coefficient slot.
 *
 * SHA256("custody-share-commit" || coeff_id(BE8) || member_index(BE4) || k1(32B) || k2(32B))
 */
export function commitShare(
  coeffId: number,
  memberIndex: number,
  k1Share: bigint,
  k2Share: bigint,
): Uint8Array {
  const tag = new TextEncoder().encode('custody-share-commit')
  const buf = new Uint8Array(tag.length + 8 + 4 + 32 + 32)
  let offset = 0
  buf.set(tag, offset); offset += tag.length
  new DataView(buf.buffer).setBigUint64(offset, BigInt(coeffId), false); offset += 8
  new DataView(buf.buffer).setUint32(offset, memberIndex, false); offset += 4
  buf.set(fieldToBytes(k1Share), offset); offset += 32
  buf.set(fieldToBytes(k2Share), offset)
  return sha256(buf)
}

/**
 * Compute the setupRoot binding all per-member per-slot commitments.
 *
 * SHA256("custody-setuproot" || for each slot: coeff_id(BE8) || c_{1,s} || ... || c_{n,s})
 */
export function computeSetupRoot(commitments: HashShareCommitments[]): Uint8Array {
  const tag = new TextEncoder().encode('custody-setuproot')
  const parts: Uint8Array[] = [tag]
  for (const slot of commitments) {
    const coeffIdBuf = new Uint8Array(8)
    new DataView(coeffIdBuf.buffer).setBigUint64(0, BigInt(slot.coeffId), false)
    parts.push(coeffIdBuf)
    for (const c of slot.perMember) {
      parts.push(c)
    }
  }
  const totalLen = parts.reduce((sum, p) => sum + p.length, 0)
  const buf = new Uint8Array(totalLen)
  let offset = 0
  for (const p of parts) {
    buf.set(p, offset)
    offset += p.length
  }
  return sha256(buf)
}

// ── Derive the common affine scalar x ──────────────────────────────────────

/**
 * Derive the public evaluation point x for a custody operation.
 *
 * x = H("custody-affine-x", fieldToBytes(messageHash_as_field) || coeffId(BE8))
 *
 * For the on-chain demo, messageHash is already a 32-byte hash, so we treat
 * it as a field element directly.
 */
export function deriveX(messageHash: Uint8Array, coeffId: number): bigint {
  const coeffIdBuf = new Uint8Array(8)
  new DataView(coeffIdBuf.buffer).setBigUint64(0, BigInt(coeffId), false)
  const data = new Uint8Array(32 + 8)
  data.set(messageHash, 0)
  data.set(coeffIdBuf, 32)
  return hashToField('custody-affine-x', data)
}

// ── Per-member approve: compute contribution for submitContribution ────────

/**
 * Compute the contribution data a member submits to the Gate 2 enforcer.
 *
 * Gate 1 (member authentication) is provided by the surrounding signature /
 * consensus layer; this function only produces Gate 2 evaluation data.
 */
export function computeContribution(
  coeffShare: CoefficientShare,
  messageHash: Uint8Array,
): ContributionData {
  const x = deriveX(messageHash, coeffShare.coeffId)
  const evalShare = add(mul(coeffShare.k1Share.value, x), coeffShare.k2Share.value)
  return {
    memberIndex: coeffShare.k1Share.index,
    coeffId: coeffShare.coeffId,
    messageHash,
    evalShare,
    k1Share: coeffShare.k1Share.value,
    k2Share: coeffShare.k2Share.value,
  }
}

// ── Off-chain authorization verification (mirrors contract logic) ──────────

/**
 * Verify contributions and reconstruct sigma off-chain.
 * This is the TypeScript equivalent of the contract's Gate 2 logic.
 */
export function verifyAndReconstruct(
  contributions: ContributionData[],
  commitments: HashShareCommitments[],
  threshold: number,
): AuthorizationReceipt {
  if (contributions.length < threshold) {
    throw new Error(`below threshold: have ${contributions.length}, need ${threshold}`)
  }

  const coeffId = contributions[0].coeffId
  const messageHash = contributions[0].messageHash

  // Find the commitment slot
  const slot = commitments.find(c => c.coeffId === coeffId)
  if (!slot) throw new Error(`unknown coeffId: ${coeffId}`)

  const x = deriveX(messageHash, coeffId)

  // Verify each contribution
  for (const c of contributions) {
    if (c.coeffId !== coeffId) throw new Error('mismatched coeffId')
    // Hash commitment check
    const expected = commitShare(coeffId, c.memberIndex, c.k1Share, c.k2Share)
    const stored = slot.perMember[c.memberIndex - 1]
    if (!uint8ArrayEqual(expected, stored)) {
      throw new Error(`invalid share commitment for member ${c.memberIndex}`)
    }
    // Affine consistency
    const expectedEval = add(mul(c.k1Share, x), c.k2Share)
    if (mod(c.evalShare) !== mod(expectedEval)) {
      throw new Error(`affine consistency failed for member ${c.memberIndex}`)
    }
  }

  // Lagrange interpolation to reconstruct sigma
  const indices = contributions.map(c => c.memberIndex)
  const values = contributions.map(c => c.evalShare)
  const sigma = lagrangeInterpolateAtZero(indices, values)

  return {
    sigma,
    coeffId,
    messageHash,
    memberBitmap: indices,
  }
}

// ── JRSS: single-party local contribution for distributed ceremony ─────────

export interface JrssContribution {
  /** For each recipient member (0-indexed in array, 1-indexed member): shares per slot. */
  recipientShares: JrssRecipientPackage[]
  /** Own local shares (used for self-summation). */
  ownShares: { k1: bigint; k2: bigint }[]  // per slot
}

export interface JrssRecipientPackage {
  recipientIndex: number  // 1-indexed member index
  /** Per-slot shares: [{k1Share, k2Share}, ...] */
  slots: { k1Share: bigint; k2Share: bigint }[]
}

/**
 * Generate one member's JRSS contribution for the ceremony.
 *
 * For each coefficient slot, the member samples random (a_j, b_j), creates
 * degree-(t-1) polynomials, and evaluates at points 1..n. The shares for
 * each recipient are packaged for encrypted transmission.
 */
export function generateJrssContribution(
  t: number,
  n: number,
  batchSize: number,
  selfIndex: number,  // 1-indexed
): JrssContribution {
  const recipientShares: JrssRecipientPackage[] = []
  for (let i = 1; i <= n; i++) {
    if (i === selfIndex) continue
    recipientShares.push({ recipientIndex: i, slots: [] })
  }
  const ownShares: { k1: bigint; k2: bigint }[] = []

  for (let slot = 0; slot < batchSize; slot++) {
    const a_j = randomFieldElement()
    const b_j = randomFieldElement()
    const aPoly = randomPolynomial(a_j, t)
    const bPoly = randomPolynomial(b_j, t)
    const aShares = sharesFromCoefficients(aPoly, n)
    const bShares = sharesFromCoefficients(bPoly, n)

    // Own share (for self-summation)
    ownShares.push({
      k1: aShares[selfIndex - 1].value,
      k2: bShares[selfIndex - 1].value,
    })

    // Package shares for each recipient
    for (const pkg of recipientShares) {
      const idx = pkg.recipientIndex - 1
      pkg.slots.push({
        k1Share: aShares[idx].value,
        k2Share: bShares[idx].value,
      })
    }
  }

  return { recipientShares, ownShares }
}

/**
 * Finalize JRSS: sum all incoming shares (from other members) with own
 * contribution to produce the final CoefficientShare[] for this member.
 */
export function finalizeJrss(
  selfIndex: number,
  batchSize: number,
  ownShares: { k1: bigint; k2: bigint }[],
  incomingShares: { k1: bigint; k2: bigint }[][],  // per contributor, per slot
): CoefficientShare[] {
  const result: CoefficientShare[] = []
  for (let slot = 0; slot < batchSize; slot++) {
    let k1Sum = ownShares[slot].k1
    let k2Sum = ownShares[slot].k2
    for (const incoming of incomingShares) {
      k1Sum = add(k1Sum, incoming[slot].k1)
      k2Sum = add(k2Sum, incoming[slot].k2)
    }
    result.push({
      coeffId: slot,
      k1Share: { index: selfIndex, value: k1Sum },
      k2Share: { index: selfIndex, value: k2Sum },
    })
  }
  return result
}

/**
 * Compute the commitment array and setupRoot after finalization.
 * Each member computes this independently — the result is deterministic.
 */
export function computeCommitmentsAndRoot(
  n: number,
  batchSize: number,
  allMemberCommitments: Uint8Array[][],  // [memberIdx][slotIdx] = 32-byte hash
): { commitments: HashShareCommitments[]; setupRoot: Uint8Array } {
  const commitments: HashShareCommitments[] = []
  for (let slot = 0; slot < batchSize; slot++) {
    const perMember: Uint8Array[] = []
    for (let m = 0; m < n; m++) {
      perMember.push(allMemberCommitments[m][slot])
    }
    commitments.push({ coeffId: slot, perMember })
  }
  const setupRoot = computeSetupRoot(commitments)
  return { commitments, setupRoot }
}

// ── Helpers ────────────────────────────────────────────────────────────────

function uint8ArrayEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false
  for (let i = 0; i < a.length; i++) {
    if (a[i] !== b[i]) return false
  }
  return true
}
