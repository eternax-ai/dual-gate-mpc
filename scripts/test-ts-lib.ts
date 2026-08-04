/**
 * Smoke test for the custody TypeScript library.
 * Runs a local 2-of-3 JRSS + approve + verify cycle.
 */

import { P, mod, add, mul } from '../ts/field.js'
import { split, reconstruct, lagrangeInterpolateAtZero } from '../ts/shamir.js'
import {
  commitShare,
  computeContribution,
  verifyAndReconstruct,
  generateJrssContribution,
  assembleDealtRows,
  crossCheckPackageFor,
  verifyCrossCheck,
  finalizeJrss,
  computeCommitmentsAndRoot,
  type CoefficientShare,
  type DealtRows,
} from '../ts/protocol.js'
import {
  buildCeremonyRequest,
  ceremonyMemberAddress,
  verifySignedCeremonyRequest,
} from '../ts/ceremony-crypto.js'
import { slh_dsa_shake_128s } from '@noble/post-quantum/slh-dsa.js'

function assert(condition: boolean, msg: string) {
  if (!condition) throw new Error(`ASSERT FAILED: ${msg}`)
}

// ── Test 1: field arithmetic ───────────────────────────────────────────────

console.log('Test 1: field arithmetic')
assert(mod(0n) === 0n, 'mod(0)')
assert(mod(P) === 0n, 'mod(P) == 0')
assert(mod(-1n) === P - 1n, 'mod(-1) == P-1')
assert(add(P - 1n, 1n) === 0n, 'wrap-around add')
assert(mul(2n, 3n) === 6n, 'simple mul')
console.log('  PASS')

// ── Test 2: Shamir 2-of-3 roundtrip ───────────────────────────────────────

console.log('Test 2: Shamir 2-of-3 roundtrip')
const secret = 42n
const shares = split(secret, 2, 3)
assert(shares.length === 3, '3 shares')
assert(reconstruct(shares.slice(0, 2)) === secret, 'shares[0,1]')
assert(reconstruct(shares.slice(1, 3)) === secret, 'shares[1,2]')
assert(reconstruct([shares[0], shares[2]]) === secret, 'shares[0,2]')
console.log('  PASS')

// ── Test 3: Shamir 3-of-5 roundtrip ───────────────────────────────────────

console.log('Test 3: Shamir 3-of-5 roundtrip')
const secret2 = 123456789n
const shares2 = split(secret2, 3, 5)
assert(reconstruct(shares2.slice(0, 3)) === secret2, 'first 3')
assert(reconstruct(shares2.slice(2, 5)) === secret2, 'last 3')
assert(reconstruct([shares2[0], shares2[2], shares2[4]]) === secret2, 'alternating')
// Below threshold should give wrong value
const wrongValue = reconstruct(shares2.slice(0, 2))
assert(wrongValue !== secret2, 'below threshold gives wrong value')
console.log('  PASS')

// ── Test 4: lagrangeInterpolateAtZero matches reconstruct ──────────────────

console.log('Test 4: lagrangeInterpolateAtZero matches reconstruct')
const indices = shares.slice(0, 2).map(s => s.index)
const values = shares.slice(0, 2).map(s => s.value)
assert(lagrangeInterpolateAtZero(indices, values) === secret, 'matches')
console.log('  PASS')

// ── Test 5: commitShare determinism ────────────────────────────────────────

console.log('Test 5: commitShare determinism')
const c1 = commitShare(0, 1, 100n, 200n)
const c2 = commitShare(0, 1, 100n, 200n)
assert(c1.length === 32, '32-byte commitment')
for (let i = 0; i < 32; i++) assert(c1[i] === c2[i], `byte ${i} matches`)
// Different inputs produce different commitments
const c3 = commitShare(0, 2, 100n, 200n)
let different = false
for (let i = 0; i < 32; i++) { if (c1[i] !== c3[i]) { different = true; break } }
assert(different, 'different member -> different commitment')
console.log('  PASS')

// ── Test 6: full JRSS ceremony (simulated locally) + approve + verify ──────

console.log('Test 6: full JRSS 2-of-3 ceremony + approve + verify')

const t = 2, n = 3, batchSize = 3

// Step 1: each member generates their contribution
const contributions = []
for (let member = 1; member <= n; member++) {
  contributions.push(generateJrssContribution(t, n, batchSize, member))
}

// Step 2: each member collects the rows dealt to it
const allRows: DealtRows[] = []
for (let member = 1; member <= n; member++) {
  const incoming = []
  for (let dealer = 1; dealer <= n; dealer++) {
    if (dealer === member) continue
    const pkg = contributions[dealer - 1].recipientRows.find(p => p.recipientIndex === member)
    if (!pkg) throw new Error(`member ${dealer} has no package for member ${member}`)
    incoming.push({ dealerIndex: dealer, slots: pkg.slots })
  }
  allRows.push(assembleDealtRows(t, n, batchSize, member, contributions[member - 1].ownRows, incoming))
}

// Step 2b: every ordered pair cross-checks before anyone sums
for (let self = 1; self <= n; self++) {
  for (let peer = 1; peer <= n; peer++) {
    if (self === peer) continue
    verifyCrossCheck(allRows[self - 1], self, peer, crossCheckPackageFor(allRows[peer - 1], self))
  }
}

const allMemberShares: CoefficientShare[][] = allRows.map(
  (rows, idx) => finalizeJrss(idx + 1, batchSize, rows),
)

// Step 3: compute commitments and setupRoot
const allCommitmentArrays: Uint8Array[][] = []
for (let m = 0; m < n; m++) {
  const perSlot: Uint8Array[] = []
  for (let slot = 0; slot < batchSize; slot++) {
    const cs = allMemberShares[m][slot]
    perSlot.push(commitShare(slot, m + 1, cs.k1Share.value, cs.k2Share.value))
  }
  allCommitmentArrays.push(perSlot)
}
const { commitments: hashCommitments, setupRoot } = computeCommitmentsAndRoot(n, batchSize, allCommitmentArrays)
assert(setupRoot.length === 32, 'setupRoot is 32 bytes')
console.log(`  setupRoot: ${Array.from(setupRoot).map(b => b.toString(16).padStart(2, '0')).join('')}`)

// Step 4: members A and B approve a custody operation (using slot 0)
const messageHash = new Uint8Array(32)
messageHash[0] = 0xAB; messageHash[1] = 0xCD

const contribA = computeContribution(allMemberShares[0][0], messageHash)
const contribB = computeContribution(allMemberShares[1][0], messageHash)

assert(contribA.memberIndex === 1, 'A is member 1')
assert(contribB.memberIndex === 2, 'B is member 2')

// Step 5: verify and reconstruct sigma off-chain
const receipt = verifyAndReconstruct([contribA, contribB], hashCommitments, t)
console.log(`  sigma: ${receipt.sigma.toString(16).slice(0, 16)}...`)
assert(receipt.memberBitmap.length === 2, 'bitmap has 2 members')

// Step 6: verify quorum equivalence — members B and C should produce the same sigma
const contribC = computeContribution(allMemberShares[2][0], messageHash)
const receiptBC = verifyAndReconstruct([contribB, contribC], hashCommitments, t)
assert(receiptBC.sigma === receipt.sigma, 'quorum equivalence: AB == BC')

const receiptAC = verifyAndReconstruct([contribA, contribC], hashCommitments, t)
assert(receiptAC.sigma === receipt.sigma, 'quorum equivalence: AB == AC')

console.log('  PASS — all quorums produce same sigma')

// ── Test 7: different message produces different sigma ─────────────────────

console.log('Test 7: different message binding')
const messageHash2 = new Uint8Array(32)
messageHash2[0] = 0xFF
const contribA2 = computeContribution(allMemberShares[0][0], messageHash2)
const contribB2 = computeContribution(allMemberShares[1][0], messageHash2)
const receipt2 = verifyAndReconstruct([contribA2, contribB2], hashCommitments, t)
assert(receipt2.sigma !== receipt.sigma, 'different message -> different sigma')
console.log('  PASS')

// ── Test 8: inconsistent dealing is detected before anyone sums ────────────

console.log('Test 8: inconsistent dealing detection')

const badContributions = []
for (let member = 1; member <= n; member++) {
  badContributions.push(generateJrssContribution(t, n, batchSize, member))
}
// Member 1 deals member 3 a row that is off its bivariate polynomial.
const tamperedPkg = badContributions[0].recipientRows.find(p => p.recipientIndex === 3)!
tamperedPkg.slots[0].k1Row[0] = add(tamperedPkg.slots[0].k1Row[0], 1n)

const badRows: DealtRows[] = []
for (let member = 1; member <= n; member++) {
  const incoming = []
  for (let dealer = 1; dealer <= n; dealer++) {
    if (dealer === member) continue
    const pkg = badContributions[dealer - 1].recipientRows.find(p => p.recipientIndex === member)!
    incoming.push({ dealerIndex: dealer, slots: pkg.slots })
  }
  badRows.push(assembleDealtRows(t, n, batchSize, member, badContributions[member - 1].ownRows, incoming))
}

let detected = ''
try {
  verifyCrossCheck(badRows[2], 3, 2, crossCheckPackageFor(badRows[1], 3))
} catch (e) {
  detected = (e as Error).message
}
assert(detected.includes('inconsistent dealing from member 1'), `mismatch names the bad dealer, got: ${detected}`)

// A row longer than t would pass every pairwise check while raising the degree
// of the sharing polynomial, so the length bound is enforced on receipt.
const longRows = badContributions[1].ownRows.map(r => ({ k1Row: [...r.k1Row, 7n], k2Row: r.k2Row }))
let degreeRejected = ''
try {
  assembleDealtRows(t, n, batchSize, 2, longRows, [])
} catch (e) {
  degreeRejected = (e as Error).message
}
assert(degreeRejected.includes('degree'), `over-long row rejected, got: ${degreeRejected}`)
console.log('  PASS')

// ── Test 9: ceremony request authentication ────────────────────────────────

console.log('Test 9: ceremony request authentication')
const { publicKey: authPk, secretKey: authSk } = slh_dsa_shake_128s.keygen()
const request = buildCeremonyRequest('ceremony-1', 'join', { hello: 'world' }, authPk, authSk)
assert(request.address === ceremonyMemberAddress(authPk), 'address derived from public key')

const verified = verifySignedCeremonyRequest('ceremony-1', 'join', request)
assert(verified.address === request.address, 'verified address matches')
assert((verified.payload as { hello: string }).hello === 'world', 'payload round-trips')

const rejects = (fn: () => unknown) => { try { fn(); return false } catch { return true } }
assert(rejects(() => verifySignedCeremonyRequest('ceremony-2', 'join', request)), 'not replayable to another ceremony')
assert(rejects(() => verifySignedCeremonyRequest('ceremony-1', 'contribute', request)), 'not replayable to another action')
assert(rejects(() => verifySignedCeremonyRequest('ceremony-1', 'join', { ...request, payload: '{"hello":"evil"}' })), 'tampered payload rejected')
assert(rejects(() => verifySignedCeremonyRequest('ceremony-1', 'join', { ...request, address: '0xdead' })), 'address must match the key')
console.log('  PASS')

console.log('\nAll tests passed.')
