// Re-export DKGTerms for convenience if needed elsewhere
export type { DKGTerms } from './dkg-terms.js';

// Types previously defined within threshold.ts or dkg-state.ts

/** Schnorr proof-of-knowledge of the discrete log of C_0 */
export type SchnorrPoKProof = {
	r: Uint8Array;  // R = G*k, compressed point (33 bytes)
	s: bigint;      // s = k - e*a_0 mod n
};

/** Public commitments made by a keyholder */
export type KeyholderCommitments = {
	id: string;
	idNum: bigint;
	commitments: Uint8Array[]; // [G*c0, G*c1, ..., G*ct-1]
	pokProof: SchnorrPoKProof; // Proof of knowledge of a_0
};

/** Represents a share P_i(j) sent from keyholder i to keyholder j */
export type EncryptedShare = {
	sourceId: string;
	targetId: string;
	termsHash: string; // Binds share to a specific DKG session
	encryptedShare: Uint8Array; // ECIES ciphertext (81 bytes)
};

/** Represents the final computed share S_j held by keyholder j */
export type FinalShareData = {
	id: string;
	idNum: bigint;
	finalShare: bigint; // S_j = sum_i(P_i(j))
};

/** Represents a revealed share ready for reconstruction */
export type RevealedShare = {
	idNum: bigint;
	share: Uint8Array; // The raw bytes of the finalShare
};
