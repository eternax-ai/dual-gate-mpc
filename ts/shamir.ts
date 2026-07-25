/**
 * Shamir secret sharing over the secp256k1 scalar field.
 *
 * Matches src/shamir.rs — same evaluation points (1-indexed),
 * same Lagrange interpolation formula.
 */

import { P, mod, add, sub, mul, inv, randomFieldElement } from './field.js'

export interface Share {
  /** 1-indexed member identifier (evaluation point). */
  index: number
  value: bigint
}

/**
 * Split `secret` into `n` shares with threshold `t` (need `t` shares to
 * reconstruct). Uses a random degree-(t-1) polynomial with `secret` as the
 * constant term.
 */
export function split(secret: bigint, t: number, n: number): Share[] {
  const coeffs = randomPolynomial(secret, t)
  return sharesFromCoefficients(coeffs, n)
}

/**
 * Generate a random degree-(t-1) polynomial with the given constant term.
 */
export function randomPolynomial(secret: bigint, t: number): bigint[] {
  if (t < 1) throw new Error('need t >= 1')
  const coeffs: bigint[] = [mod(secret)]
  for (let i = 1; i < t; i++) {
    coeffs.push(randomFieldElement())
  }
  return coeffs
}

/**
 * Evaluate the polynomial at points 1..n to produce shares.
 */
export function sharesFromCoefficients(coeffs: bigint[], n: number): Share[] {
  if (coeffs.length === 0) throw new Error('need at least one coefficient')
  const shares: Share[] = []
  for (let i = 1; i <= n; i++) {
    const x = BigInt(i)
    const value = evalPoly(coeffs, x)
    shares.push({ index: i, value })
  }
  return shares
}

/**
 * Reconstruct the secret (polynomial evaluated at 0) from `shares`.
 * Uses Lagrange interpolation.
 */
export function reconstruct(shares: Share[]): bigint {
  const t = shares.length
  let secret = 0n
  for (let i = 0; i < t; i++) {
    const xi = BigInt(shares[i].index)
    let basis = 1n
    for (let j = 0; j < t; j++) {
      if (i === j) continue
      const xj = BigInt(shares[j].index)
      // basis *= xj / (xj - xi)
      basis = mul(basis, mul(xj, inv(sub(xj, xi))))
    }
    secret = add(secret, mul(shares[i].value, basis))
  }
  return secret
}

/**
 * Lagrange interpolation at x=0 given evaluation points (indices) and values.
 * Indices are 1-indexed member identifiers.
 *
 * This is the same as `reconstruct` but takes parallel arrays instead of Share[].
 */
export function lagrangeInterpolateAtZero(indices: number[], values: bigint[]): bigint {
  if (indices.length !== values.length) throw new Error('length mismatch')
  const t = indices.length
  let result = 0n
  for (let i = 0; i < t; i++) {
    const xi = BigInt(indices[i])
    let basis = 1n
    for (let j = 0; j < t; j++) {
      if (i === j) continue
      const xj = BigInt(indices[j])
      basis = mul(basis, mul(xj, inv(sub(xj, xi))))
    }
    result = add(result, mul(values[i], basis))
  }
  return result
}

/** Evaluate polynomial (coefficients in ascending order) at point x. */
export function evalPoly(coeffs: bigint[], x: bigint): bigint {
  let result = 0n
  let power = 1n
  for (const c of coeffs) {
    result = add(result, mul(c, power))
    power = mul(power, x)
  }
  return result
}
