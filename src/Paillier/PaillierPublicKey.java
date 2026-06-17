package Paillier;

import java.math.BigInteger;

/**
 * Public key for the Paillier cryptosystem.
 * @param n The modulus of the plaintext space.
 * @param nSquared Square of the modulus; Used as the modulus of the ciphertext space.
 * @param g The generator; Must divide the order of n.
 */
public record PaillierPublicKey(BigInteger n, BigInteger nSquared, BigInteger g) {
}
