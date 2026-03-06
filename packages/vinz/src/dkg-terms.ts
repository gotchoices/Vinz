// packages/proofs/src/dkg-terms.ts
import { ProjectivePoint as Point } from '@noble/secp256k1';
import { hashBytes } from './helpers.js';
import { toString as uint8ArrayToString } from 'uint8arrays/to-string';

/** Defines the immutable parameters for a DKG instance. */
export interface DKGTerms {
	threshold: number;
	participantIds: string[]; // Sorted list recommended for consistent hashing
	participantPublicKeys: Record<string, Uint8Array>; // id -> compressed secp256k1 pubkey for share encryption
}

/** Terms sealed by a hash - a DKGDeal is immutable */
export interface DKGDeal {
	readonly terms: Readonly<DKGTerms>;
	readonly termsHash: string;
}

/** Creates a deterministic hash for the DKG terms. */
export async function calculateTermsHash(terms: DKGTerms): Promise<string> {
	// Encode numbers as fixed-size Uint32 (4 bytes, Big Endian)
	const numBuffer = new ArrayBuffer(8); // 4 bytes for n, 4 for threshold
	const numView = new DataView(numBuffer);
	numView.setUint32(0, terms.participantIds.length, false); // Offset 0, value n, Big Endian
	numView.setUint32(4, terms.threshold, false); // Offset 4, value threshold, Big Endian
	const nBytes = new Uint8Array(numBuffer, 0, 4);
	const tBytes = new Uint8Array(numBuffer, 4, 4);

	// Encode IDs string using TextEncoder
	const idsBytes = new TextEncoder().encode(terms.participantIds.join('|'));

	// Include public keys sorted by participant ID for deterministic hashing
	const pubKeyBytes = terms.participantIds.flatMap(id => {
		const key = terms.participantPublicKeys[id];
		if (!key) throw new Error(`Missing public key for participant ${id}`);
		return [key];
	});

	const hash = await hashBytes(nBytes, tBytes, idsBytes, ...pubKeyBytes);
	// Convert hash bytes to base64url string using uint8arrays
	return uint8ArrayToString(hash, 'base64url');
}

/** Participant descriptor for DKG terms creation */
export interface DKGParticipant {
	id: string;
	sharePublicKey: Uint8Array; // Compressed secp256k1 public key (33 bytes)
}

/** Result of genDKGTerms, includes private keys for testing */
export interface GenDKGTermsResult {
	deal: DKGDeal;
	sharePrivateKeys: Record<string, Uint8Array>;
}

/** Helper to generate n participants with auto-generated keypairs and return a DKGDeal + private keys */
export async function genDKGTerms(n: number, threshold: number): Promise<GenDKGTermsResult> {
	const { utils } = await import('@noble/secp256k1');
	// How many characters to pad each ID with
	const padding = n.toString().length;
	const participants: DKGParticipant[] = [];
	const sharePrivateKeys: Record<string, Uint8Array> = {};
	for (let i = 0; i < n; i++) {
		const id = i.toString().padStart(padding, '0');
		const privKey = utils.randomPrivateKey();
		const pubKey = Point.fromPrivateKey(privKey).toRawBytes(true);
		participants.push({ id, sharePublicKey: pubKey });
		sharePrivateKeys[id] = privKey;
	}
	const deal = await createDKGTerms(threshold, participants);
	return { deal, sharePrivateKeys };
}

/** Helper to create terms object and calculate its hash, returning a deal */
export async function createDKGTerms(threshold: number, participants: DKGParticipant[]): Promise<DKGDeal> {
	// Ensure participants are unique and sorted by ID during creation
	const seen = new Set<string>();
	const uniqueParticipants = participants.filter(p => {
		if (seen.has(p.id)) return false;
		seen.add(p.id);
		return true;
	});
	uniqueParticipants.sort((a, b) => a.id < b.id ? -1 : a.id > b.id ? 1 : 0);

	if (uniqueParticipants.length === 0) {
		throw new Error("Must be at least one participant");
	}
	if (threshold > uniqueParticipants.length || threshold < 1) {
		throw new Error("Invalid threshold: must be 1 <= threshold <= n");
	}
	if (threshold === 1) {
		console.warn('Vinz: threshold=1 provides no threshold security — any single participant can reconstruct the secret.');
	}

	// Validate public keys
	const participantIds: string[] = [];
	const participantPublicKeys: Record<string, Uint8Array> = {};
	for (const p of uniqueParticipants) {
		try {
			const point = Point.fromHex(p.sharePublicKey);
			point.assertValidity();
			if (point.equals(Point.ZERO)) {
				throw new Error('Point at infinity');
			}
		} catch (e) {
			throw new Error(`Invalid public key for participant ${p.id}: ${e}`);
		}
		participantIds.push(p.id);
		participantPublicKeys[p.id] = p.sharePublicKey;
	}

	const terms: DKGTerms = { threshold, participantIds, participantPublicKeys };
	const termsHash = await calculateTermsHash(terms);
	return { terms, termsHash };
}
