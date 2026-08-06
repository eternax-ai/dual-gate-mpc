/**
 * Dual-gate MPC custody protocol — TypeScript port of src/protocol.rs.
 *
 * HashCommitted share-correctness profile only (PQ-clean).
 */

import { sha256 } from '@noble/hashes/sha2.js'
import { mod, add, mul, hashToField, fieldToBytes, randomFieldElement } from './field.js'
import { lagrangeInterpolateAtZero, type Share } from './shamir.js'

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

// ── JRSS: dealerless setup with verifiable (bivariate) dealing ─────────────
//
// Every member deals its own random contribution, so there is no dealer for
// the joint secret. Dealing uses a symmetric bivariate polynomial per slot:
// dealer d samples F(x, y) of degree t-1 in each variable and hands member i
// the row f_i(y) = F(i, y). Symmetry gives f_i(j) = f_j(i), so members can
// check each other's rows pairwise without any commitment scheme — the check
// is information-theoretic and therefore PQ-clean by construction.
//
// Member i's Shamir share is f_i(0), because g(x) = F(x, 0) is a degree-(t-1)
// polynomial with g(0) = F(0, 0) = the dealer's contribution. Summing over
// dealers yields the JRSS share, so the downstream share format, the hash
// commitments and setuproot are all unchanged.
//
// Any mismatch aborts the ceremony. Detect-and-abort needs no honest-majority
// threshold and no disqualification protocol: either every cross-check passes,
// in which case the shares provably lie on one degree-(t-1) polynomial, or the
// setup is thrown away.

/** The two rows F_k1(i, y), F_k2(i, y) a dealer hands one member for one slot. */
export interface SlotRows {
  /** t coefficients, ascending powers of y. */
  k1Row: bigint[]
  k2Row: bigint[]
}

export interface JrssRowPackage {
  recipientIndex: number  // 1-indexed member index
  /** One entry per coefficient slot. */
  slots: SlotRows[]
}

export interface JrssContribution {
  /** Rows for every other member. */
  recipientRows: JrssRowPackage[]
  /** The dealer's own row, per slot. */
  ownRows: SlotRows[]
}

/**
 * Rows held by one member, indexed [dealerIndex - 1][slot].
 * Includes the member's own dealing at its own index.
 */
export type DealtRows = SlotRows[][]

export interface CrossCheckPackage {
  recipientIndex: number  // 1-indexed peer this package is addressed to
  /** perDealer[dealerIndex - 1][slot] — this member's rows evaluated at the peer's index. */
  perDealer: { k1: bigint; k2: bigint }[][]
}

/** Random symmetric t x t coefficient matrix; entry [0][0] is the shared secret. */
function randomSymmetricMatrix(t: number): bigint[][] {
  const matrix: bigint[][] = Array.from({ length: t }, () => new Array<bigint>(t).fill(0n))
  for (let a = 0; a < t; a++) {
    for (let b = a; b < t; b++) {
      const value = randomFieldElement()
      matrix[a]![b] = value
      matrix[b]![a] = value
    }
  }
  return matrix
}

/** Row F(i, y) as t coefficients: row[b] = sum_a matrix[a][b] * i^a. */
function bivariateRow(matrix: bigint[][], i: number): bigint[] {
  const t = matrix.length
  const row = new Array<bigint>(t).fill(0n)
  const x = BigInt(i)
  let power = 1n
  for (let a = 0; a < t; a++) {
    for (let b = 0; b < t; b++) {
      row[b] = add(row[b]!, mul(matrix[a]![b]!, power))
    }
    power = mul(power, x)
  }
  return row
}

function evalRow(row: bigint[], at: number): bigint {
  const x = BigInt(at)
  let result = 0n
  let power = 1n
  for (const coeff of row) {
    result = add(result, mul(coeff, power))
    power = mul(power, x)
  }
  return result
}

/**
 * Generate one member's dealing for the ceremony.
 *
 * For each slot the member samples two symmetric bivariate polynomials (one
 * for k1, one for k2) and derives one row per member.
 */
export function generateJrssContribution(
  t: number,
  n: number,
  batchSize: number,
  selfIndex: number,  // 1-indexed
): JrssContribution {
  const recipientRows: JrssRowPackage[] = []
  for (let i = 1; i <= n; i++) {
    if (i === selfIndex) continue
    recipientRows.push({ recipientIndex: i, slots: [] })
  }
  const ownRows: SlotRows[] = []

  for (let slot = 0; slot < batchSize; slot++) {
    const k1Matrix = randomSymmetricMatrix(t)
    const k2Matrix = randomSymmetricMatrix(t)

    ownRows.push({
      k1Row: bivariateRow(k1Matrix, selfIndex),
      k2Row: bivariateRow(k2Matrix, selfIndex),
    })

    for (const pkg of recipientRows) {
      pkg.slots.push({
        k1Row: bivariateRow(k1Matrix, pkg.recipientIndex),
        k2Row: bivariateRow(k2Matrix, pkg.recipientIndex),
      })
    }
  }

  return { recipientRows, ownRows }
}

/**
 * Collect this member's rows from every dealer into dealer-index order.
 *
 * Rejects rows that do not carry exactly t coefficients: a longer row would
 * raise the degree of the sharing polynomial while still passing every
 * pairwise check, so the length bound is what pins the degree.
 */
export function assembleDealtRows(
  t: number,
  n: number,
  batchSize: number,
  selfIndex: number,
  ownRows: SlotRows[],
  incoming: { dealerIndex: number; slots: SlotRows[] }[],
): DealtRows {
  const dealt: (SlotRows[] | undefined)[] = new Array(n).fill(undefined)
  const place = (dealerIndex: number, slots: SlotRows[]) => {
    if (dealerIndex < 1 || dealerIndex > n) {
      throw new Error(`dealer index ${dealerIndex} out of range`)
    }
    if (dealt[dealerIndex - 1]) {
      throw new Error(`duplicate dealing from member ${dealerIndex}`)
    }
    if (slots.length !== batchSize) {
      throw new Error(`member ${dealerIndex} dealt ${slots.length} slots, expected ${batchSize}`)
    }
    for (const [slot, rows] of slots.entries()) {
      if (rows.k1Row.length !== t || rows.k2Row.length !== t) {
        throw new Error(`member ${dealerIndex} slot ${slot}: row degree exceeds t-1`)
      }
    }
    dealt[dealerIndex - 1] = slots
  }

  place(selfIndex, ownRows)
  for (const pkg of incoming) place(pkg.dealerIndex, pkg.slots)

  const missing = dealt.findIndex(rows => rows === undefined)
  if (missing >= 0) throw new Error(`missing dealing from member ${missing + 1}`)
  return dealt as DealtRows
}

/** Evaluate every held row at a peer's index, for that peer to check against its own rows. */
export function crossCheckPackageFor(rows: DealtRows, recipientIndex: number): CrossCheckPackage {
  return {
    recipientIndex,
    perDealer: rows.map(slots => slots.map(slotRows => ({
      k1: evalRow(slotRows.k1Row, recipientIndex),
      k2: evalRow(slotRows.k2Row, recipientIndex),
    }))),
  }
}

/**
 * Check a peer's cross-check package against our own rows.
 *
 * By symmetry F(i, j) = F(j, i), so the peer's rows evaluated at our index
 * must equal our rows evaluated at theirs. Throws on the first mismatch,
 * naming the dealer whose dealing is inconsistent.
 */
export function verifyCrossCheck(
  rows: DealtRows,
  selfIndex: number,
  peerIndex: number,
  peerPackage: CrossCheckPackage,
): void {
  if (peerPackage.recipientIndex !== selfIndex) {
    throw new Error(`cross-check from member ${peerIndex} is addressed to member ${peerPackage.recipientIndex}`)
  }
  if (peerPackage.perDealer.length !== rows.length) {
    throw new Error(`cross-check from member ${peerIndex} covers ${peerPackage.perDealer.length} dealers, expected ${rows.length}`)
  }
  for (const [dealer, slots] of rows.entries()) {
    const peerSlots = peerPackage.perDealer[dealer]!
    if (peerSlots.length !== slots.length) {
      throw new Error(`cross-check from member ${peerIndex} covers ${peerSlots.length} slots for dealer ${dealer + 1}, expected ${slots.length}`)
    }
    for (const [slot, slotRows] of slots.entries()) {
      const mine = { k1: evalRow(slotRows.k1Row, peerIndex), k2: evalRow(slotRows.k2Row, peerIndex) }
      const theirs = peerSlots[slot]!
      if (mine.k1 !== theirs.k1 || mine.k2 !== theirs.k2) {
        throw new Error(
          `inconsistent dealing from member ${dealer + 1} at slot ${slot}: ` +
          `members ${selfIndex} and ${peerIndex} hold different values`,
        )
      }
    }
  }
}

/**
 * Sum the verified rows into this member's coefficient shares.
 *
 * Member i's share of dealer d's contribution is f_i(0), the constant term of
 * the row; the JRSS share is the sum over dealers.
 */
export function finalizeJrss(
  selfIndex: number,
  batchSize: number,
  rows: DealtRows,
): CoefficientShare[] {
  const result: CoefficientShare[] = []
  for (let slot = 0; slot < batchSize; slot++) {
    let k1Sum = 0n
    let k2Sum = 0n
    for (const dealerSlots of rows) {
      k1Sum = add(k1Sum, dealerSlots[slot]!.k1Row[0]!)
      k2Sum = add(k2Sum, dealerSlots[slot]!.k2Row[0]!)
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
