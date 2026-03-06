import { use, expect } from 'chai';
import chaiAsPromised from 'chai-as-promised';
use(chaiAsPromised);
import { Buffer } from 'buffer';
import { ProjectivePoint as Point, utils, CURVE } from '@noble/secp256k1';
import {
	initParticipantContributionState, initParticipantVerificationState, initCommonDKGState,
	DKGActionType, calculateCompositePublicKey, encryptData, reconstructPrivateKey, decryptDataWithReconstructedKey,
	initializeKeyholderPrivateState, computeKeyholderUpdate, computeRevealShareUpdate, genDKGTerms, createDKGTerms,
	determineKeyholderAction
} from '../src/index.js';
import type {
	DKGStateView, ParticipantContributionState, ParticipantVerificationState,
	CommonDKGState, CommitmentsUpdate, SharesUpdate, VerificationUpdate, RevealShareUpdate,
	KeyholderPrivateState, ComputationResult, DKGDeal,
	PostCommitmentsPayload, PostSharesPayload, VerifySharesPayload,
	EncryptedShare, RevealedShare
} from '../src/index.js';
import { bigintToBytes, evaluatePolynomial, lagrangeInterpolateAtZero } from '../src/helpers.js';

// --- Test State Management Helpers (Adapted from Simulation) ---

interface TestDKGSharedState {
	termsHash: string;
	participantContributions: Record<string, ParticipantContributionState>;
	participantVerifications: Record<string, ParticipantVerificationState>;
	commonState: CommonDKGState;
}

function createEmptyDKGState(deal: Readonly<DKGDeal>): TestDKGSharedState {
	return {
		termsHash: deal.termsHash,
		participantContributions: Object.fromEntries(
			deal.terms.participantIds.map(id => [id, initParticipantContributionState(deal.termsHash, id)])
		),
		participantVerifications: Object.fromEntries(
			deal.terms.participantIds.map(id => [id, initParticipantVerificationState(deal.termsHash, id)])
		),
		commonState: initCommonDKGState(deal.termsHash)
	};
}

function createDKGStateView(deal: Readonly<DKGDeal>, sharedState: TestDKGSharedState): DKGStateView {
	if (sharedState.termsHash !== deal.termsHash) {
		throw new Error("Mismatched terms hash in shared state!");
	}
	return {
		deal,
		participantContributions: sharedState.participantContributions,
		participantVerifications: sharedState.participantVerifications,
		commonState: sharedState.commonState
	};
}

function applyDKGUpdates(
	currentState: TestDKGSharedState,
	updates: (CommitmentsUpdate | SharesUpdate | VerificationUpdate | RevealShareUpdate | null)[]
): TestDKGSharedState {
	const nextState = {
		...currentState,
		participantContributions: { ...currentState.participantContributions },
		participantVerifications: { ...currentState.participantVerifications },
		commonState: {
			...currentState.commonState,
			revealedSharesForDecryption: { ...currentState.commonState.revealedSharesForDecryption }
		}
	};

	for (const update of updates) {
		if (!update) continue;
		if (update.participantId && !nextState.participantContributions[update.participantId]) {
			continue;
		}

		switch (update.type) {
			case DKGActionType.PostCommitments:
				if (!nextState.participantContributions[update.participantId]!.commitments) {
					nextState.participantContributions[update.participantId]!.commitments = update.payload.commitments;
				}
				break;
			case DKGActionType.PostShares:
				if (!nextState.participantContributions[update.participantId]!.distributedShares) {
					nextState.participantContributions[update.participantId]!.distributedShares = update.payload.shares;
				}
				break;
			case DKGActionType.VerifyShares:
				if (nextState.participantVerifications[update.participantId]!.verified === undefined) {
					nextState.participantVerifications[update.participantId]!.verified = update.payload.verified;
					nextState.participantVerifications[update.participantId]!.reason = update.payload.reason;
				}
				break;
			case DKGActionType.RevealShare:
				const shareInfo = update.payload.finalShareData;
				if (!nextState.commonState.revealedSharesForDecryption[update.participantId]) {
					nextState.commonState.revealedSharesForDecryption[update.participantId] = {
						idNum: shareInfo.idNum,
						share: bigintToBytes(shareInfo.finalShare)
					};
				}
				break;
		}
	}
	return nextState;
}


/** Runs a full DKG and returns the resulting state for further testing. */
async function runFullDKG(n: number, threshold: number) {
	const deal = await genDKGTerms(n, threshold);
	const privateStates: Record<string, KeyholderPrivateState> = {};
	deal.terms.participantIds.forEach(id => {
		privateStates[id] = initializeKeyholderPrivateState(id, deal);
	});
	let sharedState = createEmptyDKGState(deal);
	let updates: any[] = [];

	// Commitments
	for (const id of deal.terms.participantIds) {
		const stateView = createDKGStateView(deal, sharedState);
		const res = computeKeyholderUpdate(privateStates[id]!, deal, stateView);
		updates.push(res.publicUpdate);
		privateStates[id] = res.nextPrivateState!;
	}
	sharedState = applyDKGUpdates(sharedState, updates);
	updates = [];

	// Shares
	for (const id of deal.terms.participantIds) {
		const stateView = createDKGStateView(deal, sharedState);
		const res = computeKeyholderUpdate(privateStates[id]!, deal, stateView);
		updates.push(res.publicUpdate);
		privateStates[id] = res.nextPrivateState!;
	}
	sharedState = applyDKGUpdates(sharedState, updates);
	updates = [];

	// Verification
	const successfulIds: string[] = [];
	for (const id of deal.terms.participantIds) {
		const stateView = createDKGStateView(deal, sharedState);
		const res = computeKeyholderUpdate(privateStates[id]!, deal, stateView);
		updates.push(res.publicUpdate);
		if (res.publicUpdate?.type === DKGActionType.VerifyShares && (res.publicUpdate.payload as VerifySharesPayload).verified) {
			successfulIds.push(id);
		}
		privateStates[id] = res.nextPrivateState!;
	}
	sharedState = applyDKGUpdates(sharedState, updates);

	// Public Key
	const finalStateView = createDKGStateView(deal, sharedState);
	const compositePublicKey = calculateCompositePublicKey(finalStateView);
	sharedState.commonState.compositePublicKey = compositePublicKey;

	return { deal, privateStates, sharedState, successfulIds, compositePublicKey };
}

/** Reveals shares for given IDs and returns revealed share data. */
function revealShares(
	privateStates: Record<string, KeyholderPrivateState>,
	deal: Readonly<DKGDeal>,
	sharedState: TestDKGSharedState,
	revealingIds: string[]
): { sharedState: TestDKGSharedState; revealedShares: RevealedShare[] } {
	const revealUpdates: RevealShareUpdate[] = [];
	for (const id of revealingIds) {
		const res = computeRevealShareUpdate(privateStates[id]!);
		revealUpdates.push(res.publicUpdate!);
	}
	sharedState = applyDKGUpdates(sharedState, revealUpdates);
	const stateView = createDKGStateView(deal, sharedState);
	const revealedShares: RevealedShare[] = revealingIds.map(id => {
		const data = stateView.commonState.revealedSharesForDecryption[id]!;
		return { idNum: data.idNum, share: data.share };
	});
	return { sharedState, revealedShares };
}

// --- Unit Tests ---

describe('Vinz DKG', () => {
	describe('DKG Terms', () => {
		it('should create valid DKG terms and deal', async () => {
			const threshold = 3;
			const participantIds = ['a', 'b', 'c', 'd'];
			const deal = await createDKGTerms(threshold, participantIds);

			expect(deal).to.exist;
			expect(deal.terms.threshold).to.equal(threshold);
			expect(deal.terms.participantIds).to.deep.equal(participantIds.sort()); // Should be sorted
			expect(deal.termsHash).to.be.a('string').with.length.greaterThan(10);
		});

		it('should generate terms with genDKGTerms', async () => {
			const n = 5;
			const threshold = 3;
			const deal = await genDKGTerms(n, threshold);

			expect(deal.terms.participantIds).to.have.lengthOf(n);
			expect(deal.terms.threshold).to.equal(threshold);
			expect(deal.terms.participantIds[0]).to.equal('0');
			expect(deal.terms.participantIds[n - 1]).to.equal(String(n - 1));
			expect(deal.termsHash).to.be.a('string');
		});

		it('should throw error for invalid threshold (t > n)', async () => {
			await expect(createDKGTerms(5, ['a', 'b', 'c'])).to.be.rejectedWith('Invalid threshold');
		});

		it('should throw error for invalid threshold (t < 1)', async () => {
			await expect(createDKGTerms(0, ['a', 'b', 'c'])).to.be.rejectedWith('Invalid threshold');
		});

		it('should throw error for no participants', async () => {
			await expect(createDKGTerms(1, [])).to.be.rejectedWith('Must be at least one participant');
		});
	});

	describe('Keyholder Initialization', () => {
		let deal: DKGDeal;

		before(async () => {
			deal = await genDKGTerms(3, 2);
		});

		it('should initialize keyholder private state correctly', () => {
			const participantId = deal.terms.participantIds[1]!; // '1'
			const state = initializeKeyholderPrivateState(participantId, deal);

			expect(state.id).to.equal(participantId);
			expect(state.idNum).to.equal(2n); // 1-based index
			expect(state.termsHash).to.equal(deal.termsHash);
			expect(state.polynomial).to.be.null;
			expect(state.verifiedReceivedShares).to.be.null;
			expect(state.computedFinalShare).to.be.null;
			expect(state.error).to.be.null;
		});

		it('should throw error if keyholder ID not in terms', () => {
			expect(() => initializeKeyholderPrivateState('nonexistent', deal)).to.throw('not found in DKG terms');
		});
	});

	describe('Helper Functions', () => {
		it('should evaluate polynomial correctly', () => {
			// P(x) = 3 + 2x + 1x^2 mod 101
			const coeffs = [3n, 2n, 1n];
			const n = 101n;
			expect(evaluatePolynomial(coeffs, 0n, n)).to.equal(3n); // P(0)
			expect(evaluatePolynomial(coeffs, 1n, n)).to.equal(6n); // P(1) = 3 + 2 + 1 = 6
			expect(evaluatePolynomial(coeffs, 2n, n)).to.equal(11n); // P(2) = 3 + 2*2 + 1*4 = 3 + 4 + 4 = 11
			expect(evaluatePolynomial(coeffs, 10n, n)).to.equal(22n);
		});

		it('should perform Lagrange interpolation at zero correctly', () => {
			// P(x) = 5 + 2x (mod 101) -> P(0)=5
			// P(1) = 7, P(2) = 9, P(3) = 11
			const n = 101n;
			const points2 = [{ x: 1n, y: 7n }, { x: 2n, y: 9n }]; // t=2
			const points3 = [{ x: 1n, y: 7n }, { x: 2n, y: 9n }, { x: 3n, y: 11n }]; // t=3

			expect(lagrangeInterpolateAtZero(points2, n)).to.equal(5n);
			expect(lagrangeInterpolateAtZero(points3, n)).to.equal(5n);
		});

		it('should throw if Lagrange interpolation has x=0', () => {
			const points = [{ x: 1n, y: 7n }, { x: 0n, y: 9n }];
			expect(() => lagrangeInterpolateAtZero(points, 101n)).to.throw('non-zero x coordinates');
		});
	});

	describe('Keyholder Actions & Computations', () => {
		let deal_3_2: DKGDeal;
		let deal_5_3: DKGDeal;
		let p0_state: KeyholderPrivateState, p1_state: KeyholderPrivateState, p2_state: KeyholderPrivateState;
		let sharedState: TestDKGSharedState;
		let initialStateView: DKGStateView;

		beforeEach(async () => {
			deal_3_2 = await genDKGTerms(3, 2); // n=3, t=2
			deal_5_3 = await genDKGTerms(5, 3); // n=5, t=3

			// Setup for deal_3_2
			p0_state = initializeKeyholderPrivateState(deal_3_2.terms.participantIds[0]!, deal_3_2);
			p1_state = initializeKeyholderPrivateState(deal_3_2.terms.participantIds[1]!, deal_3_2);
			p2_state = initializeKeyholderPrivateState(deal_3_2.terms.participantIds[2]!, deal_3_2);
			sharedState = createEmptyDKGState(deal_3_2);
			initialStateView = createDKGStateView(deal_3_2, sharedState);
		});

		it('should determine PostCommitments action initially', () => {
			const action = determineKeyholderAction(p0_state.id, deal_3_2, initialStateView);
			expect(action.type).to.equal(DKGActionType.PostCommitments);
		});

		it('should compute PostCommitments update', () => {
			const result = computeKeyholderUpdate(p0_state, deal_3_2, initialStateView);

			expect(result.publicUpdate).to.exist;
			expect(result.publicUpdate?.type).to.equal(DKGActionType.PostCommitments);
			expect(result.publicUpdate?.participantId).to.equal(p0_state.id);
			const payload = result.publicUpdate?.payload as PostCommitmentsPayload;
			expect(payload?.commitments.id).to.equal(p0_state.id);
			expect(payload?.commitments.idNum).to.equal(p0_state.idNum);
			expect(payload?.commitments.commitments).to.be.an('array').with.lengthOf(deal_3_2.terms.threshold); // t=2
			payload?.commitments.commitments.forEach((c: Uint8Array) => expect(c).to.be.instanceOf(Uint8Array).with.lengthOf(33)); // Compressed points

			expect(result.nextPrivateState).to.exist;
			expect(result.nextPrivateState?.polynomial).to.be.an('array').with.lengthOf(deal_3_2.terms.threshold);
			result.nextPrivateState?.polynomial?.forEach(c => expect(c).to.be.a('bigint'));
			expect(result.nextPrivateState?.error).to.be.null;
		});

		it('should determine NoAction if waiting for commitments', () => {
			// p0 posts commitments
			const res0 = computeKeyholderUpdate(p0_state, deal_3_2, initialStateView);
			sharedState = applyDKGUpdates(sharedState, [res0.publicUpdate]);
			p0_state = res0.nextPrivateState!;
			const stateView1 = createDKGStateView(deal_3_2, sharedState);

			// p1 hasn't posted yet
			const action1 = determineKeyholderAction(p1_state.id, deal_3_2, stateView1);
			expect(action1.type).to.equal(DKGActionType.PostCommitments);

			// p0 has posted, should wait
			const action0 = determineKeyholderAction(p0_state.id, deal_3_2, stateView1);
			expect(action0.type).to.equal(DKGActionType.NoAction);
			// Only check reason if type is NoAction
			if (action0.type === DKGActionType.NoAction) {
				expect(action0.reason).to.contain('Waiting for all commitments');
			}
		});

		it('should determine PostShares after all commitments are posted', () => {
			// All participants post commitments
			const updates: CommitmentsUpdate[] = [];
			let states = [p0_state, p1_state, p2_state];
			states.forEach((state, i) => {
				const res = computeKeyholderUpdate(state, deal_3_2, initialStateView);
				expect(res.publicUpdate?.type).to.equal(DKGActionType.PostCommitments);
				updates.push(res.publicUpdate! as CommitmentsUpdate);
				states[i] = res.nextPrivateState!;
			});
			sharedState = applyDKGUpdates(sharedState, updates);
			const stateViewCommitmentsDone = createDKGStateView(deal_3_2, sharedState);

			// Now p0 should be ready to post shares
			const action = determineKeyholderAction(states[0]!.id, deal_3_2, stateViewCommitmentsDone);
			expect(action.type).to.equal(DKGActionType.PostShares);
		});

		it('should compute PostShares update', () => {
			// Get p0 state after it computed commitments
			const resCommit = computeKeyholderUpdate(p0_state, deal_3_2, initialStateView);
			p0_state = resCommit.nextPrivateState!;
			// Assume all commitments are in stateView for action determination (not strictly needed for computation itself)
			const result = computeKeyholderUpdate(p0_state, deal_3_2, initialStateView, { type: DKGActionType.PostShares });

			expect(result.publicUpdate).to.exist;
			expect(result.publicUpdate?.type).to.equal(DKGActionType.PostShares);
			expect(result.publicUpdate?.participantId).to.equal(p0_state.id);
			const payload = result.publicUpdate?.payload as PostSharesPayload;
			expect(payload?.shares).to.be.an('array').with.lengthOf(deal_3_2.terms.participantIds.length); // n=3
			payload?.shares.forEach((share, i) => {
				expect(share.sourceId).to.equal(p0_state.id);
				expect(share.targetId).to.equal(deal_3_2.terms.participantIds[i]);
				expect(share.termsHash).to.equal(deal_3_2.termsHash);
				expect(share.encryptedShare).to.be.a('bigint');
				// Verify the share value against the polynomial
				const expectedShare = evaluatePolynomial(p0_state.polynomial!, BigInt(i + 1));
				expect(share.encryptedShare).to.equal(expectedShare);
			});

			expect(result.nextPrivateState).to.exist;
			expect(result.nextPrivateState!.polynomial).to.be.null; // polynomial discarded after share distribution
			expect(result.nextPrivateState?.error).to.be.null;
		});

		it('should discard polynomial after PostShares computation', () => {
			// Get p0 state after commitments
			const resCommit = computeKeyholderUpdate(p0_state, deal_3_2, initialStateView);
			p0_state = resCommit.nextPrivateState!;
			expect(p0_state.polynomial).to.be.an('array'); // polynomial exists after commitments

			// Compute shares
			const resShares = computeKeyholderUpdate(p0_state, deal_3_2, initialStateView, { type: DKGActionType.PostShares });
			expect(resShares.publicUpdate?.type).to.equal(DKGActionType.PostShares);
			expect(resShares.nextPrivateState).to.exist;
			expect(resShares.nextPrivateState!.polynomial).to.be.null; // polynomial discarded after shares
		});

		it('should determine VerifyShares after all shares are posted', () => {
			// Run full commitment and share posting phases
			let currentStates = [p0_state, p1_state, p2_state];
			let updates: any[] = [];
			// Commitments
			currentStates.forEach((state, i) => {
				const res = computeKeyholderUpdate(state, deal_3_2, initialStateView);
				updates.push(res.publicUpdate);
				currentStates[i] = res.nextPrivateState!;
			});
			sharedState = applyDKGUpdates(sharedState, updates);
			const stateViewCommitments = createDKGStateView(deal_3_2, sharedState);
			updates = [];
			// Shares
			currentStates.forEach((state, i) => {
				const res = computeKeyholderUpdate(state, deal_3_2, stateViewCommitments);
				expect(res.publicUpdate?.type).to.equal(DKGActionType.PostShares);
				updates.push(res.publicUpdate);
				currentStates[i] = res.nextPrivateState!;
			});
			sharedState = applyDKGUpdates(sharedState, updates);
			const stateViewSharesDone = createDKGStateView(deal_3_2, sharedState);

			// Now p0 should be ready to verify shares
			const action = determineKeyholderAction(currentStates[0]!.id, deal_3_2, stateViewSharesDone);
			expect(action.type).to.equal(DKGActionType.VerifyShares);
		});

		it('should compute VerifyShares update (successful verification)', () => {
			// Run full commitment and share posting phases correctly
			let currentStates = [p0_state, p1_state, p2_state];
			let updates: any[] = [];
			currentStates.forEach((state, i) => {
				const res = computeKeyholderUpdate(state, deal_3_2, initialStateView);
				updates.push(res.publicUpdate);
				currentStates[i] = res.nextPrivateState!;
			});
			sharedState = applyDKGUpdates(sharedState, updates);
			const stateViewCommitments = createDKGStateView(deal_3_2, sharedState);
			updates = [];
			currentStates.forEach((state, i) => {
				const res = computeKeyholderUpdate(state, deal_3_2, stateViewCommitments);
				updates.push(res.publicUpdate);
				currentStates[i] = res.nextPrivateState!;
			});
			sharedState = applyDKGUpdates(sharedState, updates);
			const stateViewSharesDone = createDKGStateView(deal_3_2, sharedState);

			// Compute verification for p0
			const result = computeKeyholderUpdate(currentStates[0]!, deal_3_2, stateViewSharesDone);

			expect(result.publicUpdate).to.exist;
			expect(result.publicUpdate?.type).to.equal(DKGActionType.VerifyShares);
			expect(result.publicUpdate?.participantId).to.equal(currentStates[0]!.id);
			// Cast payload to the expected type for this test
			const payload = result.publicUpdate?.payload as VerifySharesPayload;
			expect(payload?.verified).to.be.true;
			expect(payload?.reason).to.be.undefined;

			expect(result.nextPrivateState).to.exist;
			expect(result.nextPrivateState?.verifiedReceivedShares).to.be.instanceOf(Map).with.keys(deal_3_2.terms.participantIds);
			expect(result.nextPrivateState?.computedFinalShare).to.exist;
			const finalShare = result.nextPrivateState?.computedFinalShare!;
			expect(finalShare.id).to.equal(currentStates[0]!.id);
			expect(finalShare.idNum).to.equal(currentStates[0]!.idNum);
			expect(finalShare.finalShare).to.be.a('bigint');
			expect(result.nextPrivateState?.error).to.be.null;
		});

		it('should compute VerifyShares update (failed verification)', () => {
			// Run commitment phase
			let currentStates = [p0_state, p1_state, p2_state];
			let updates: any[] = [];
			currentStates.forEach((state, i) => {
				const res = computeKeyholderUpdate(state, deal_3_2, initialStateView);
				updates.push(res.publicUpdate);
				currentStates[i] = res.nextPrivateState!;
			});
			sharedState = applyDKGUpdates(sharedState, updates);
			const stateViewCommitments = createDKGStateView(deal_3_2, sharedState);
			updates = [];
			// Post shares, but p1 posts a bad share to p0
			currentStates.forEach((state, i) => {
				const res = computeKeyholderUpdate(state, deal_3_2, stateViewCommitments);
				if (i === 1) { // p1 is sending
					// Cast payload before accessing shares
					const currentPayload = res.publicUpdate!.payload as PostSharesPayload;
					const badShares = currentPayload.shares.map((s: EncryptedShare, j: number) => {
						if (j === 0) return { ...s, encryptedShare: s.encryptedShare + 1n }; // Corrupt share for p0
						return s;
					});
					updates.push({ ...res.publicUpdate!, payload: { shares: badShares } });
				} else {
					updates.push(res.publicUpdate);
				}
				// Ensure nextPrivateState is assigned even if publicUpdate is null (though unlikely here)
				if (res.nextPrivateState) {
					currentStates[i] = res.nextPrivateState;
				} else if (!currentStates[i]!.error) {
					// If computation failed without error, mark private state (should not happen ideally)
					currentStates[i]!.error = "Computation failed unexpectedly";
				}
			});
			sharedState = applyDKGUpdates(sharedState, updates);
			const stateViewBadShares = createDKGStateView(deal_3_2, sharedState);

			// Compute verification for p0
			const result = computeKeyholderUpdate(currentStates[0]!, deal_3_2, stateViewBadShares);

			expect(result.publicUpdate).to.exist;
			expect(result.publicUpdate?.type).to.equal(DKGActionType.VerifyShares);
			// Cast payload to the expected type for this test
			const payload = result.publicUpdate?.payload as VerifySharesPayload;
			expect(payload?.verified).to.be.false;
			expect(payload?.reason).to.contain('does not match commitment').and.contain(currentStates[1]!.id);

			expect(result.nextPrivateState).to.exist;
			expect(result.nextPrivateState?.verifiedReceivedShares).to.be.null;
			expect(result.nextPrivateState?.computedFinalShare).to.be.null;
			expect(result.nextPrivateState?.error).to.be.null; // Verification failure is not a keyholder error state
		});

		it('should reject shares with mismatched termsHash (session binding)', () => {
			// Run commitment phase
			let currentStates = [p0_state, p1_state, p2_state];
			let updates: any[] = [];
			currentStates.forEach((state, i) => {
				const res = computeKeyholderUpdate(state, deal_3_2, initialStateView);
				updates.push(res.publicUpdate);
				currentStates[i] = res.nextPrivateState!;
			});
			sharedState = applyDKGUpdates(sharedState, updates);
			const stateViewCommitments = createDKGStateView(deal_3_2, sharedState);
			updates = [];
			// Post shares, but p1 posts shares with a wrong termsHash
			currentStates.forEach((state, i) => {
				const res = computeKeyholderUpdate(state, deal_3_2, stateViewCommitments);
				if (i === 1) {
					const currentPayload = res.publicUpdate!.payload as PostSharesPayload;
					const badShares = currentPayload.shares.map((s: EncryptedShare) => ({
						...s, termsHash: 'wrong-session-hash'
					}));
					updates.push({ ...res.publicUpdate!, payload: { shares: badShares } });
				} else {
					updates.push(res.publicUpdate);
				}
				if (res.nextPrivateState) {
					currentStates[i] = res.nextPrivateState;
				}
			});
			sharedState = applyDKGUpdates(sharedState, updates);
			const stateViewBadSession = createDKGStateView(deal_3_2, sharedState);

			// Compute verification for p0 — should fail on session binding before commitment check
			const result = computeKeyholderUpdate(currentStates[0]!, deal_3_2, stateViewBadSession);

			expect(result.publicUpdate).to.exist;
			expect(result.publicUpdate?.type).to.equal(DKGActionType.VerifyShares);
			const payload = result.publicUpdate?.payload as VerifySharesPayload;
			expect(payload?.verified).to.be.false;
			expect(payload?.reason).to.contain('Session binding mismatch').and.contain(currentStates[1]!.id);

			expect(result.nextPrivateState).to.exist;
			expect(result.nextPrivateState?.verifiedReceivedShares).to.be.null;
			expect(result.nextPrivateState?.computedFinalShare).to.be.null;
			expect(result.nextPrivateState?.error).to.be.null;
		});

		it('should determine NoAction after successful verification', () => {
			// Run full DKG successfully through verification for p0
			let currentStates = [p0_state, p1_state, p2_state];
			let updates: any[] = [];
			// Commitments
			currentStates.forEach((state, i) => {
				const res = computeKeyholderUpdate(state, deal_3_2, initialStateView);
				updates.push(res.publicUpdate);
				currentStates[i] = res.nextPrivateState!;
			});
			sharedState = applyDKGUpdates(sharedState, updates);
			const stateViewCommitments = createDKGStateView(deal_3_2, sharedState);
			updates = [];
			// Shares
			currentStates.forEach((state, i) => {
				const res = computeKeyholderUpdate(state, deal_3_2, stateViewCommitments);
				updates.push(res.publicUpdate);
				currentStates[i] = res.nextPrivateState!;
			});
			sharedState = applyDKGUpdates(sharedState, updates);
			const stateViewSharesDone = createDKGStateView(deal_3_2, sharedState);
			updates = [];
			// Verification (only p0 computes and updates state)
			const resVerify = computeKeyholderUpdate(currentStates[0]!, deal_3_2, stateViewSharesDone);
			// Check type before accessing payload properties
			expect(resVerify.publicUpdate?.type).to.equal(DKGActionType.VerifyShares);
			if (resVerify.publicUpdate?.type === DKGActionType.VerifyShares) {
				expect((resVerify.publicUpdate.payload as VerifySharesPayload).verified).to.be.true;
			}
			sharedState = applyDKGUpdates(sharedState, [resVerify.publicUpdate]);
			currentStates[0] = resVerify.nextPrivateState!;
			const stateViewP0Verified = createDKGStateView(deal_3_2, sharedState);

			// p0 should now have no action
			const action = determineKeyholderAction(currentStates[0]!.id, deal_3_2, stateViewP0Verified);
			expect(action.type).to.equal(DKGActionType.NoAction);
			// Only check reason if type is NoAction
			if (action.type === DKGActionType.NoAction) {
				expect(action.reason).to.contain('DKG protocol complete');
			}
		});

		it('should compute RevealShare update', () => {
			// Assume p0 completed DKG and has computedFinalShare
			p0_state.computedFinalShare = {
				id: p0_state.id,
				idNum: p0_state.idNum,
				finalShare: 12345n
			};

			const result = computeRevealShareUpdate(p0_state);
			expect(result.error).to.be.undefined;
			expect(result.publicUpdate).to.exist;
			expect(result.publicUpdate?.type).to.equal(DKGActionType.RevealShare);
			expect(result.publicUpdate?.participantId).to.equal(p0_state.id);
			expect(result.publicUpdate?.payload.finalShareData).to.deep.equal(p0_state.computedFinalShare);
		});

		it('should fail RevealShare if final share not computed', () => {
			p0_state.computedFinalShare = null; // Ensure it's null
			const result = computeRevealShareUpdate(p0_state);
			expect(result.publicUpdate).to.be.null;
			expect(result.error).to.contain('Final share not computed');
		});
	});

	describe('End-to-End DKG and Crypto Flow', () => {
		it('should complete DKG, encrypt, and decrypt successfully (3/5)', async () => {
			const n = 5;
			const threshold = 3;
			const message = 'Test message for Vinz!';

			// --- DKG Phase ---
			const deal = await genDKGTerms(n, threshold);
			let privateStates: Record<string, KeyholderPrivateState> = {};
			deal.terms.participantIds.forEach(id => {
				privateStates[id] = initializeKeyholderPrivateState(id, deal);
			});
			let sharedState = createEmptyDKGState(deal);
			let updates: any[] = [];

			// Commitments
			for (const id of deal.terms.participantIds) {
				const stateView = createDKGStateView(deal, sharedState);
				const res = computeKeyholderUpdate(privateStates[id]!, deal, stateView);
				expect(res.publicUpdate?.type).to.equal(DKGActionType.PostCommitments);
				updates.push(res.publicUpdate);
				privateStates[id] = res.nextPrivateState!;
			}
			sharedState = applyDKGUpdates(sharedState, updates);
			updates = [];

			// Shares
			for (const id of deal.terms.participantIds) {
				const stateView = createDKGStateView(deal, sharedState);
				const res = computeKeyholderUpdate(privateStates[id]!, deal, stateView);
				expect(res.publicUpdate?.type).to.equal(DKGActionType.PostShares);
				updates.push(res.publicUpdate);
				privateStates[id] = res.nextPrivateState!;
			}
			sharedState = applyDKGUpdates(sharedState, updates);
			updates = [];

			// Verification
			const successfulIds: string[] = [];
			for (const id of deal.terms.participantIds) {
				const stateView = createDKGStateView(deal, sharedState);
				const res = computeKeyholderUpdate(privateStates[id]!, deal, stateView);
				expect(res.publicUpdate?.type).to.equal(DKGActionType.VerifyShares);
				updates.push(res.publicUpdate);
				// Check type before accessing verified
				if (res.publicUpdate?.type === DKGActionType.VerifyShares && (res.publicUpdate.payload as VerifySharesPayload).verified) {
					successfulIds.push(id);
				}
				privateStates[id] = res.nextPrivateState!;
			}
			sharedState = applyDKGUpdates(sharedState, updates);
			expect(successfulIds.length).to.be.at.least(threshold);

			// Public Key Calculation
			const finalStateView = createDKGStateView(deal, sharedState);
			const compositePublicKey = calculateCompositePublicKey(finalStateView);
			expect(compositePublicKey).to.be.instanceOf(Uint8Array).with.lengthOf(33);
			sharedState.commonState.compositePublicKey = compositePublicKey; // Manually add for state consistency

			// --- Crypto Phase ---
			const encrypted = await encryptData(message, compositePublicKey!);
			expect(encrypted).to.be.instanceOf(Uint8Array);
			expect(encrypted.length).to.be.greaterThan(message.length);

			// Reveal Shares
			const revealUpdates: RevealShareUpdate[] = [];
			const revealingIds = successfulIds.slice(0, threshold);
			for (const id of revealingIds) {
				const state = privateStates[id]!;
				expect(state.computedFinalShare).to.exist;
				const res = computeRevealShareUpdate(state);
				expect(res.error).to.be.undefined;
				revealUpdates.push(res.publicUpdate!);
			}
			sharedState = applyDKGUpdates(sharedState, revealUpdates);
			const stateViewAfterReveal = createDKGStateView(deal, sharedState);

			// Get Shares for Reconstruction
			const revealedSharesBytes: { idNum: bigint, share: Uint8Array }[] = [];
			for (const id of revealingIds) {
				const revealedData = stateViewAfterReveal.commonState.revealedSharesForDecryption[id];
				expect(revealedData).to.exist;
				revealedSharesBytes.push({ idNum: revealedData!.idNum, share: revealedData!.share });
			}
			expect(revealedSharesBytes).to.have.lengthOf(threshold);

			// Reconstruct & Decrypt
			const reconstructedPrivKey = reconstructPrivateKey(revealedSharesBytes, deal.terms.threshold);
			expect(reconstructedPrivKey).to.be.instanceOf(Uint8Array).with.lengthOf(32);

			const decrypted = await decryptDataWithReconstructedKey(encrypted, reconstructedPrivKey);
			expect(decrypted).to.equal(message);
		});
	});

	describe('Edge Cases', () => {
		it('should work with threshold=1 (single participant can reconstruct)', async () => {
			const { deal, privateStates, sharedState, successfulIds, compositePublicKey } = await runFullDKG(3, 1);
			expect(successfulIds).to.have.lengthOf(3);
			expect(compositePublicKey).to.be.instanceOf(Uint8Array).with.lengthOf(33);

			const message = 'threshold-1 test';
			const encrypted = await encryptData(message, compositePublicKey!);

			// Any single participant should be able to reconstruct
			const { revealedShares } = revealShares(privateStates, deal, sharedState, [successfulIds[0]!]);
			const privKey = reconstructPrivateKey(revealedShares, deal.terms.threshold);
			const decrypted = await decryptDataWithReconstructedKey(encrypted, privKey);
			expect(decrypted).to.equal(message);
		});

		it('should work with threshold=n (all participants required)', async () => {
			const n = 4;
			const { deal, privateStates, sharedState, successfulIds, compositePublicKey } = await runFullDKG(n, n);
			expect(successfulIds).to.have.lengthOf(n);

			const message = 'all-required test';
			const encrypted = await encryptData(message, compositePublicKey!);

			// All participants must reveal
			const { revealedShares } = revealShares(privateStates, deal, sharedState, successfulIds);
			const privKey = reconstructPrivateKey(revealedShares, deal.terms.threshold);
			const decrypted = await decryptDataWithReconstructedKey(encrypted, privKey);
			expect(decrypted).to.equal(message);
		});

		it('should work with n=1, t=1 (single participant)', async () => {
			const { deal, privateStates, sharedState, successfulIds, compositePublicKey } = await runFullDKG(1, 1);
			expect(successfulIds).to.have.lengthOf(1);

			const message = 'solo participant';
			const encrypted = await encryptData(message, compositePublicKey!);

			const { revealedShares } = revealShares(privateStates, deal, sharedState, successfulIds);
			const privKey = reconstructPrivateKey(revealedShares, deal.terms.threshold);
			const decrypted = await decryptDataWithReconstructedKey(encrypted, privKey);
			expect(decrypted).to.equal(message);
		});

		it('should work with large n=20 participants', async function () {
			this.timeout(30000);
			const n = 20;
			const threshold = 10;
			const { deal, privateStates, sharedState, successfulIds, compositePublicKey } = await runFullDKG(n, threshold);
			expect(successfulIds).to.have.lengthOf(n);
			expect(compositePublicKey).to.be.instanceOf(Uint8Array).with.lengthOf(33);

			const message = 'large group test';
			const encrypted = await encryptData(message, compositePublicKey!);

			const revealingIds = successfulIds.slice(0, threshold);
			const { revealedShares } = revealShares(privateStates, deal, sharedState, revealingIds);
			const privKey = reconstructPrivateKey(revealedShares, deal.terms.threshold);
			const decrypted = await decryptDataWithReconstructedKey(encrypted, privKey);
			expect(decrypted).to.equal(message);
		});

		it('should deduplicate participant IDs in createDKGTerms', async () => {
			const deal = await createDKGTerms(2, ['alice', 'bob', 'alice', 'bob', 'charlie']);
			expect(deal.terms.participantIds).to.have.lengthOf(3);
			expect(deal.terms.participantIds).to.deep.equal(['alice', 'bob', 'charlie']);
		});
	});

	describe('Error Paths', () => {
		it('should return null from computeKeyholderUpdate with mismatched termsHash', async () => {
			const deal1 = await createDKGTerms(2, ['alice', 'bob', 'charlie']);
			const deal2 = await createDKGTerms(2, ['alice', 'bob', 'dave']);
			const state = initializeKeyholderPrivateState('alice', deal1);
			const sharedState = createEmptyDKGState(deal2);
			const stateView = createDKGStateView(deal2, sharedState);

			// Private state termsHash (from deal1) won't match deal2's termsHash
			const result = computeKeyholderUpdate(state, deal2, stateView);
			expect(result.nextPrivateState).to.be.null;
			expect(result.publicUpdate).to.be.null;
		});

		it('should return null from computeKeyholderUpdate when keyholder already in error state', async () => {
			const deal = await genDKGTerms(3, 2);
			const state = initializeKeyholderPrivateState(deal.terms.participantIds[0]!, deal);
			state.error = 'previous fatal error';
			const sharedState = createEmptyDKGState(deal);
			const stateView = createDKGStateView(deal, sharedState);

			const result = computeKeyholderUpdate(state, deal, stateView);
			expect(result.publicUpdate).to.be.null;
			expect(result.nextPrivateState).to.exist;
			expect(result.nextPrivateState?.error).to.equal('previous fatal error');
		});

		it('should throw from reconstructPrivateKey with fewer than threshold shares', async () => {
			const { deal, privateStates, sharedState, successfulIds } = await runFullDKG(5, 3);
			const { revealedShares } = revealShares(privateStates, deal, sharedState, [successfulIds[0]!]);

			expect(() => reconstructPrivateKey(revealedShares, deal.terms.threshold)).to.throw('Insufficient shares');
		});

		it('should throw from reconstructPrivateKey with duplicate share IDs', async () => {
			const { deal, privateStates, sharedState, successfulIds } = await runFullDKG(5, 3);
			const { revealedShares } = revealShares(privateStates, deal, sharedState, successfulIds.slice(0, 3));
			// Duplicate the first share in place of the second
			const duped = [revealedShares[0]!, revealedShares[0]!, revealedShares[2]!];
			expect(() => reconstructPrivateKey(duped, deal.terms.threshold)).to.throw('duplicate x value');
		});

		it('should throw from decryptDataWithReconstructedKey with truncated ciphertext', async () => {
			const { compositePublicKey } = await runFullDKG(3, 2);
			const encrypted = await encryptData('test', compositePublicKey!);
			// Truncate to less than 33 bytes (ephemeral pubkey size)
			const truncated = encrypted.slice(0, 10);

			await expect(decryptDataWithReconstructedKey(truncated, new Uint8Array(32))).to.be.rejected;
		});

		it('should encrypt and decrypt an empty message', async () => {
			const { deal, privateStates, sharedState, successfulIds, compositePublicKey } = await runFullDKG(3, 2);
			const encrypted = await encryptData('', compositePublicKey!);
			// Encrypted: 33 (ephemeral pubkey) + 12 (nonce) + 16 (AEAD tag) = 61 bytes for empty message
			expect(encrypted).to.have.lengthOf(61);

			const revealingIds = successfulIds.slice(0, 2);
			const { revealedShares } = revealShares(privateStates, deal, sharedState, revealingIds);
			const privKey = reconstructPrivateKey(revealedShares, deal.terms.threshold);
			const decrypted = await decryptDataWithReconstructedKey(encrypted, privKey);
			expect(decrypted).to.equal('');
		});

		it('should throw from encryptData with invalid public key', async () => {
			const badPubKey = new Uint8Array(33).fill(0xFF);
			await expect(encryptData('test', badPubKey)).to.be.rejected;
		});

		it('should throw from bigintToBytes when bigint is too large', () => {
			const tooBig = 2n ** 256n; // Exceeds 32 bytes
			expect(() => bigintToBytes(tooBig)).to.throw('too large');
		});

		it('should throw from lagrangeInterpolateAtZero with duplicate x values', () => {
			const points = [{ x: 1n, y: 5n }, { x: 1n, y: 7n }];
			expect(() => lagrangeInterpolateAtZero(points, 101n)).to.throw('duplicate x value');
		});

		it('should throw from lagrangeInterpolateAtZero with zero points', () => {
			expect(() => lagrangeInterpolateAtZero([], 101n)).to.throw('zero points');
		});
	});

	describe('AEAD Encryption (ChaCha20-Poly1305)', () => {
		let compositePublicKey: Uint8Array;
		let reconstructedPrivKey: Uint8Array;

		before(async () => {
			const { deal, privateStates, sharedState, successfulIds, compositePublicKey: cpk } = await runFullDKG(3, 2);
			compositePublicKey = cpk!;
			const revealingIds = successfulIds.slice(0, 2);
			const { revealedShares } = revealShares(privateStates, deal, sharedState, revealingIds);
			reconstructedPrivKey = reconstructPrivateKey(revealedShares, deal.terms.threshold);
		});

		// Round-trip tests for various message lengths
		for (const [label, len] of [['empty (0)', 0], ['1-byte', 1], ['31-byte', 31], ['32-byte (key-size boundary)', 32], ['33-byte (over key-size)', 33], ['1000-byte (large)', 1000]] as const) {
			it(`should round-trip a ${label} message`, async () => {
				const msg = 'x'.repeat(len);
				const encrypted = await encryptData(msg, compositePublicKey);
				const decrypted = await decryptDataWithReconstructedKey(encrypted, reconstructedPrivKey);
				expect(decrypted).to.equal(msg);
			});
		}

		it('should detect tampered ciphertext bytes', async () => {
			const encrypted = await encryptData('tamper test', compositePublicKey);
			const tampered = new Uint8Array(encrypted);
			// Flip a byte in the ciphertext portion (after 33 pubkey + 12 nonce = 45)
			tampered[50] = tampered[50]! ^ 0xff;
			await expect(decryptDataWithReconstructedKey(tampered, reconstructedPrivKey)).to.be.rejected;
		});

		it('should detect tampered ephemeral public key', async () => {
			const encrypted = await encryptData('pubkey tamper', compositePublicKey);
			const tampered = new Uint8Array(encrypted);
			// Flip a byte in the ephemeral public key (first 33 bytes)
			tampered[5] = tampered[5]! ^ 0xff;
			await expect(decryptDataWithReconstructedKey(tampered, reconstructedPrivKey)).to.be.rejected;
		});

		it('should detect tampered AEAD tag', async () => {
			const encrypted = await encryptData('tag tamper', compositePublicKey);
			const tampered = new Uint8Array(encrypted);
			// Flip the last byte (part of the 16-byte AEAD tag)
			tampered[tampered.length - 1] = tampered[tampered.length - 1]! ^ 0xff;
			await expect(decryptDataWithReconstructedKey(tampered, reconstructedPrivKey)).to.be.rejected;
		});

		it('should reject truncated ciphertext', async () => {
			const encrypted = await encryptData('truncate test', compositePublicKey);
			const truncated = encrypted.slice(0, encrypted.length - 1);
			await expect(decryptDataWithReconstructedKey(truncated, reconstructedPrivKey)).to.be.rejected;
		});

		it('should reject ciphertext shorter than minimum length', async () => {
			const tooShort = new Uint8Array(60);
			await expect(decryptDataWithReconstructedKey(tooShort, reconstructedPrivKey)).to.be.rejectedWith('too short');
		});
	});

	describe('Adversarial Scenarios', () => {
		it('should detect when multiple participants submit bad shares', async () => {
			const deal = await genDKGTerms(4, 3);
			const privateStates: Record<string, KeyholderPrivateState> = {};
			deal.terms.participantIds.forEach(id => {
				privateStates[id] = initializeKeyholderPrivateState(id, deal);
			});
			let sharedState = createEmptyDKGState(deal);
			let updates: any[] = [];

			// Commitments
			for (const id of deal.terms.participantIds) {
				const stateView = createDKGStateView(deal, sharedState);
				const res = computeKeyholderUpdate(privateStates[id]!, deal, stateView);
				updates.push(res.publicUpdate);
				privateStates[id] = res.nextPrivateState!;
			}
			sharedState = applyDKGUpdates(sharedState, updates);
			updates = [];

			// Shares — p1 and p2 send corrupted shares to p0
			for (let i = 0; i < deal.terms.participantIds.length; i++) {
				const id = deal.terms.participantIds[i]!;
				const stateView = createDKGStateView(deal, sharedState);
				const res = computeKeyholderUpdate(privateStates[id]!, deal, stateView);
				if (i === 1 || i === 2) {
					const payload = res.publicUpdate!.payload as PostSharesPayload;
					const badShares = payload.shares.map((s: EncryptedShare, j: number) => {
						if (j === 0) return { ...s, encryptedShare: s.encryptedShare + 99n };
						return s;
					});
					updates.push({ ...res.publicUpdate!, payload: { shares: badShares } });
				} else {
					updates.push(res.publicUpdate);
				}
				privateStates[id] = res.nextPrivateState!;
			}
			sharedState = applyDKGUpdates(sharedState, updates);

			// Verification for p0 should fail (first bad share found)
			const stateView = createDKGStateView(deal, sharedState);
			const result = computeKeyholderUpdate(privateStates[deal.terms.participantIds[0]!]!, deal, stateView);
			const payload = result.publicUpdate?.payload as VerifySharesPayload;
			expect(payload.verified).to.be.false;
			expect(payload.reason).to.contain('does not match commitment');
		});

		it('should be idempotent when participant posts commitments twice', async () => {
			const deal = await genDKGTerms(3, 2);
			const state = initializeKeyholderPrivateState(deal.terms.participantIds[0]!, deal);
			let sharedState = createEmptyDKGState(deal);
			const stateView = createDKGStateView(deal, sharedState);

			const res1 = computeKeyholderUpdate(state, deal, stateView);
			expect(res1.publicUpdate?.type).to.equal(DKGActionType.PostCommitments);
			sharedState = applyDKGUpdates(sharedState, [res1.publicUpdate]);

			// Apply again — should be ignored by applyDKGUpdates
			const stateBeforeDouble = { ...sharedState };
			sharedState = applyDKGUpdates(sharedState, [res1.publicUpdate]);
			expect(sharedState.participantContributions[deal.terms.participantIds[0]!]!.commitments)
				.to.deep.equal(stateBeforeDouble.participantContributions[deal.terms.participantIds[0]!]!.commitments);

			// The keyholder itself should return no update if polynomial already set
			const stateView2 = createDKGStateView(deal, sharedState);
			const res2 = computeKeyholderUpdate(res1.nextPrivateState!, deal, stateView2);
			// Should be NoAction (waiting for other commitments)
			expect(res2.publicUpdate).to.be.null;
		});

		it('should reconstruct correctly with exactly threshold shares', async () => {
			const n = 5;
			const threshold = 3;
			const { deal, privateStates, sharedState, successfulIds, compositePublicKey } = await runFullDKG(n, threshold);

			const message = 'exact threshold';
			const encrypted = await encryptData(message, compositePublicKey!);

			// Exactly threshold shares
			const revealingIds = successfulIds.slice(0, threshold);
			const { revealedShares } = revealShares(privateStates, deal, sharedState, revealingIds);
			expect(revealedShares).to.have.lengthOf(threshold);
			const privKey = reconstructPrivateKey(revealedShares, threshold);
			const decrypted = await decryptDataWithReconstructedKey(encrypted, privKey);
			expect(decrypted).to.equal(message);
		});

		it('should reconstruct correctly with more than threshold shares', async () => {
			const n = 5;
			const threshold = 3;
			const { deal, privateStates, sharedState, successfulIds, compositePublicKey } = await runFullDKG(n, threshold);

			const message = 'excess shares';
			const encrypted = await encryptData(message, compositePublicKey!);

			// More than threshold shares
			const revealingIds = successfulIds.slice(0, threshold + 1);
			const { revealedShares } = revealShares(privateStates, deal, sharedState, revealingIds);
			expect(revealedShares).to.have.lengthOf(threshold + 1);
			// reconstructPrivateKey internally slices to threshold
			const privKey = reconstructPrivateKey(revealedShares, threshold);
			const decrypted = await decryptDataWithReconstructedKey(encrypted, privKey);
			expect(decrypted).to.equal(message);
		});

		it('should fail RevealShare if keyholder has a prior error', () => {
			const state: KeyholderPrivateState = {
				id: 'test',
				idNum: 1n,
				termsHash: 'abc',
				polynomial: null,
				verifiedReceivedShares: null,
				computedFinalShare: { id: 'test', idNum: 1n, finalShare: 42n },
				error: 'something went wrong'
			};
			const result = computeRevealShareUpdate(state);
			expect(result.publicUpdate).to.be.null;
			expect(result.error).to.contain('prior error');
		});
	});

	describe('Cryptographic Correctness', () => {
		it('should reconstruct the same key from all C(n,t) subsets (n=4, t=2)', async function () {
			this.timeout(15000);
			const n = 4;
			const threshold = 2;
			const { deal, privateStates, sharedState, successfulIds, compositePublicKey } = await runFullDKG(n, threshold);
			expect(successfulIds).to.have.lengthOf(n);

			// Reveal all shares once
			const allRevealingIds = successfulIds;
			const { revealedShares: allShares } = revealShares(privateStates, deal, sharedState, allRevealingIds);

			// Generate all C(4,2) = 6 subsets
			const subsets: RevealedShare[][] = [];
			for (let i = 0; i < n; i++) {
				for (let j = i + 1; j < n; j++) {
					subsets.push([allShares[i]!, allShares[j]!]);
				}
			}
			expect(subsets).to.have.lengthOf(6);

			// All subsets should reconstruct the same private key
			const keys = subsets.map(subset => reconstructPrivateKey(subset, threshold));
			const referenceKey = keys[0]!;
			for (let i = 1; i < keys.length; i++) {
				expect(Buffer.from(keys[i]!)).to.deep.equal(Buffer.from(referenceKey));
			}

			// Verify encrypt/decrypt with the reconstructed key
			const message = 'subset correctness test';
			const encrypted = await encryptData(message, compositePublicKey!);
			const decrypted = await decryptDataWithReconstructedKey(encrypted, referenceKey);
			expect(decrypted).to.equal(message);
		});

		it('should produce a composite public key equal to G * reconstructed_private_key', async () => {
			const { deal, privateStates, sharedState, successfulIds, compositePublicKey } = await runFullDKG(5, 3);
			expect(compositePublicKey).to.exist;

			const revealingIds = successfulIds.slice(0, deal.terms.threshold);
			const { revealedShares } = revealShares(privateStates, deal, sharedState, revealingIds);
			const privKeyBytes = reconstructPrivateKey(revealedShares, deal.terms.threshold);

			// G * privKey should equal the composite public key
			const privKeyScalar = utils.normPrivateKeyToScalar(privKeyBytes);
			const derivedPubKey = Point.BASE.multiply(privKeyScalar).toRawBytes(true);
			expect(Buffer.from(derivedPubKey)).to.deep.equal(Buffer.from(compositePublicKey!));
		});

		it('should not reconstruct correct key with fewer than threshold shares', async () => {
			const { deal, privateStates, sharedState, successfulIds, compositePublicKey } = await runFullDKG(5, 3);

			const message = 'cannot decrypt this';
			const encrypted = await encryptData(message, compositePublicKey!);

			// Only 2 shares for threshold=3
			const revealingIds = successfulIds.slice(0, 2);
			const { revealedShares } = revealShares(privateStates, deal, sharedState, revealingIds);

			// reconstructPrivateKey with threshold=2 will reconstruct a *wrong* key
			// (using only 2 points to interpolate a degree-2 polynomial)
			const wrongPrivKey = reconstructPrivateKey(revealedShares, 2);

			// The wrong key should fail AEAD authentication
			await expect(decryptDataWithReconstructedKey(encrypted, wrongPrivKey)).to.be.rejected;
		});

		it('should reconstruct correctly with different subsets of threshold=3 from n=5', async () => {
			const { deal, privateStates, sharedState, successfulIds, compositePublicKey } = await runFullDKG(5, 3);

			const message = 'multi-subset test';
			const encrypted = await encryptData(message, compositePublicKey!);

			// Reveal all shares
			const { revealedShares: allShares } = revealShares(privateStates, deal, sharedState, successfulIds);

			// Try first 3 and last 3
			const subset1 = allShares.slice(0, 3);
			const subset2 = allShares.slice(2, 5);

			const key1 = reconstructPrivateKey(subset1, 3);
			const key2 = reconstructPrivateKey(subset2, 3);

			expect(Buffer.from(key1)).to.deep.equal(Buffer.from(key2));

			const decrypted = await decryptDataWithReconstructedKey(encrypted, key1);
			expect(decrypted).to.equal(message);
		});
	});
});
