package Paillier;

import java.math.BigInteger;

/**
 * Secret key for the Paillier cryptosystem.
 * @param lambda The secret, i.e. the least common multiple of p and q.
 * @param mu Precomputed decryption key based on lambda and the generator.
 */
public record PaillierSecretKey(BigInteger lambda, BigInteger mu) {
}
