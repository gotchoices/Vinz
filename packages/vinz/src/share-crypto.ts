import { ProjectivePoint as Point, utils, CURVE } from '@noble/secp256k1';
import { chacha20poly1305 } from '@noble/ciphers/chacha.js';
import { bigintToBytes, bytesToBigint, hashBytes } from './helpers.js';

/** Expected ciphertext length: 33 (ephemeral pubkey) + 48 (32 plaintext + 16 tag) = 81 bytes */
const SHARE_CIPHERTEXT_LEN = 81;

/** AEAD nonce: 12 zero bytes. Safe because each encryption uses a fresh ephemeral key. */
const ZERO_NONCE = new Uint8Array(12);

/**
 * Encrypts a share value to a recipient's secp256k1 public key using ECIES + ChaCha20-Poly1305.
 *
 * Wire format: ephemeralPubKey (33) || ciphertext+tag (48) = 81 bytes
 *
 * @param shareValue The bigint share value to encrypt.
 * @param recipientPublicKey Compressed secp256k1 public key (33 bytes).
 * @returns 81-byte ciphertext.
 */
export async function encryptShare(shareValue: bigint, recipientPublicKey: Uint8Array): Promise<Uint8Array> {
	const ephemeralPrivBytes = utils.randomPrivateKey();
	const ephemeralPrivScalar = utils.normPrivateKeyToScalar(ephemeralPrivBytes);
	const ephemeralPubPoint = Point.BASE.multiply(ephemeralPrivScalar);
	const ephemeralPubKeyBytes = ephemeralPubPoint.toRawBytes(true);

	const recipientPoint = Point.fromHex(recipientPublicKey);
	recipientPoint.assertValidity();

	const sharedPoint = recipientPoint.multiply(ephemeralPrivScalar);
	const sharedSecretBytes = sharedPoint.toRawBytes(true);
	const encryptionKey = await hashBytes(sharedSecretBytes);

	const plaintext = bigintToBytes(shareValue, 32);
	const sealed = chacha20poly1305(encryptionKey, ZERO_NONCE).encrypt(plaintext);

	const result = new Uint8Array(SHARE_CIPHERTEXT_LEN);
	result.set(ephemeralPubKeyBytes, 0);
	result.set(sealed, 33);
	return result;
}

/**
 * Decrypts a share ciphertext using the recipient's private key.
 *
 * @param ciphertext 81-byte ECIES ciphertext from encryptShare.
 * @param recipientPrivateKey The recipient's secp256k1 private key (32 bytes).
 * @returns The decrypted share value as a bigint.
 * @throws On tampered ciphertext, wrong key, or malformed input.
 */
export async function decryptShare(ciphertext: Uint8Array, recipientPrivateKey: Uint8Array): Promise<bigint> {
	if (ciphertext.length !== SHARE_CIPHERTEXT_LEN) {
		throw new Error(`Invalid share ciphertext length: ${ciphertext.length} (expected ${SHARE_CIPHERTEXT_LEN})`);
	}

	const ephemeralPubKeyBytes = ciphertext.slice(0, 33);
	const sealed = ciphertext.slice(33);

	const ephemeralPubPoint = Point.fromHex(ephemeralPubKeyBytes);
	ephemeralPubPoint.assertValidity();

	const privScalar = utils.normPrivateKeyToScalar(recipientPrivateKey);
	const sharedPoint = ephemeralPubPoint.multiply(privScalar);
	const sharedSecretBytes = sharedPoint.toRawBytes(true);
	const decryptionKey = await hashBytes(sharedSecretBytes);

	const plaintext = chacha20poly1305(decryptionKey, ZERO_NONCE).decrypt(sealed);
	const shareValue = bytesToBigint(plaintext);

	if (shareValue <= 0n || shareValue >= CURVE.n) {
		throw new Error('Decrypted share value is out of valid scalar range');
	}

	return shareValue;
}
