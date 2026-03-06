import { sha256 } from 'multiformats/hashes/sha2';
import { ProjectivePoint as Point, utils, CURVE, etc } from '@noble/secp256k1';
import type { SchnorrPoKProof } from './core-types.js';

export function bigintToBytes(num: bigint, bytes = 32) {
	const hex = num.toString(16).padStart(bytes * 2, '0');
	if (hex.length > bytes * 2) {
		throw new Error(`bigint ${num} is too large to fit in ${bytes} bytes`);
	}
	const buffer = new Uint8Array(bytes);
	for (let i = 0; i < bytes; i++) {
		buffer[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
	}
	return buffer;
}

export function bytesToBigint(bytes: Uint8Array): bigint {
	let result = 0n;
	for (const byte of bytes) {
		result = (result << 8n) | BigInt(byte);
	}
	return result;
}

export async function hashBytes(...items: Uint8Array[]): Promise<Uint8Array> {
	const concatenated = new Uint8Array(items.reduce((len, item) => len + item.length, 0));
	let offset = 0;
	items.forEach(item => {
		concatenated.set(item, offset);
		offset += item.length;
	});
	const hashResult = await sha256.digest(concatenated);
	return hashResult.digest;
}

// ----- Schnorr Proof-of-Knowledge ----- //

const G = Point.BASE;

/**
 * Generates a Schnorr proof-of-knowledge for the discrete log of a commitment point.
 * Proves knowledge of `secret` such that `commitment = G * secret`.
 * Uses Fiat-Shamir: e = SHA-256(C_0_compressed || R_compressed), s = k - e * secret mod n.
 */
export async function generateSchnorrPoK(secret: bigint, commitment: Uint8Array): Promise<SchnorrPoKProof> {
	const kBytes = utils.randomPrivateKey();
	const k = utils.normPrivateKeyToScalar(kBytes);
	const R = G.multiply(k);
	const rBytes = R.toRawBytes(true);

	const eHash = await hashBytes(commitment, rBytes);
	const e = bytesToBigint(eHash) % CURVE.n;

	const s = (k - (e * secret) % CURVE.n + CURVE.n * 2n) % CURVE.n;

	return { r: rBytes, s };
}

/**
 * Verifies a Schnorr proof-of-knowledge for the discrete log of a commitment point.
 * Checks: G * s + C_0 * e == R
 */
export async function verifySchnorrPoK(commitment: Uint8Array, proof: SchnorrPoKProof): Promise<boolean> {
	try {
		const C0 = Point.fromHex(commitment);
		C0.assertValidity();
		const R = Point.fromHex(proof.r);
		R.assertValidity();

		const eHash = await hashBytes(commitment, proof.r);
		const e = bytesToBigint(eHash) % CURVE.n;

		if (e === 0n) return false; // Degenerate challenge

		// G * s + C_0 * e should equal R
		let check: Point;
		if (proof.s === 0n) {
			check = C0.multiply(e);
		} else {
			check = G.multiply(proof.s).add(C0.multiply(e));
		}
		return check.equals(R);
	} catch {
		return false;
	}
}

// ----- SECP256k1 & Polynomial Helpers ----- //

export function ensureValidPrivateKey(key: Uint8Array): Uint8Array {
	try {
		utils.normPrivateKeyToScalar(key); // This will throw if the key is invalid
		return key;
	} catch (error) {
		throw new Error('Invalid private key provided: must be a valid 32-byte secp256k1 private key scalar');
	}
}

/**
 * Evaluate polynomial P(x) = coeffs[0] + coeffs[1]*x + ... + coeffs[k]*x^k mod n.
 *
 * **Timing note:** Uses JavaScript BigInt arithmetic, which is not constant-time.
 * Execution duration may vary with the magnitude of operands, theoretically leaking
 * information about secret coefficients via timing side-channels. In practice this
 * is difficult to exploit: JS runtimes add significant noise (JIT, GC), and this
 * function is called infrequently (DKG setup, not in a tight loop). A constant-time
 * replacement would require WASM or native code, breaking the pure-JS cross-platform
 * constraint. See docs/vinz.md "Known Limitations" for further discussion.
 */
export function evaluatePolynomial(coeffs: bigint[], x: bigint, n: bigint = CURVE.n): bigint {
	let result = 0n;
	let xPower = 1n;
	for (const coeff of coeffs) {
		result = (result + coeff * xPower) % n;
		xPower = (xPower * x) % n;
	}
	// Ensure the final result is in the range [0, n-1]
	return (result + n) % n;
}

/**
 * Lagrange interpolation to find P(0) given points {x_i, y_i}.
 * Points should be { x: participantId (bigint, non-zero index), y: shareValue (bigint) }.
 *
 * **Timing note:** Uses JavaScript BigInt arithmetic and `etc.invert` (extended
 * Euclidean GCD), neither of which is constant-time. Share values and participant
 * indices may influence execution duration. The same practical mitigations apply as
 * for {@link evaluatePolynomial} — see docs/vinz.md "Known Limitations".
 */
export function lagrangeInterpolateAtZero(points: { x: bigint; y: bigint }[], n: bigint = CURVE.n): bigint {
	let secret = 0n;
	const k = points.length;

	if (k === 0) {
		throw new Error("Cannot interpolate with zero points.");
	}

	for (let i = 0; i < k; i++) {
		const xi = points[i]!.x;
		const yi = points[i]!.y;

		if (xi === 0n) {
			throw new Error("Lagrange interpolation requires non-zero x coordinates (participant IDs).");
		}

		let basis = 1n;
		for (let j = 0; j < k; j++) {
			if (i === j) continue;
			const xj = points[j]!.x;

			if (xj === 0n) {
				throw new Error("Lagrange interpolation requires non-zero x coordinates (participant IDs).");
			}
			if (xi === xj) {
				throw new Error(`Lagrange interpolation failed: duplicate x value ${xi}`);
			}

			// Calculate L_i(0) = product_{j!=i} x_j / (x_j - x_i)
			const numerator = xj;
			const denominator = (xj - xi + n) % n;
			const invDenominator = etc.invert(denominator, n);
			basis = (basis * numerator * invDenominator) % n;
		}
		secret = (secret + yi * basis) % n;
	}
	// Ensure result is positive
	return (secret + n) % n;
}
