package Paillier;

import java.math.BigInteger;
import java.security.SecureRandom;

/**
 * Implementation of the additively homomorphic cryptosystem by
 * <a href="doi.org/10.1007/3-540-48910-X_16">Pascal Paillier (1999)</a> with some custom extensions.
 * Partially based on the JCA PaillierProvider by
 * <a href="https://github.com/peterstefanov/paillier">Petar Stefanov (2017)</a>.
 */
public class Paillier {

    private final SecureRandom secureRandom;

    public Paillier() {
        this.secureRandom = new SecureRandom();
    }

    public Paillier(SecureRandom secureRandom) {
        this.secureRandom = secureRandom;
    }

    /**
     * Normal key generation.
     * @param bitLength The length of the modulus n in bits.
     * @return The generated keypair.
     */
    public PaillierKeyPair generateBaseKey(int bitLength) {
        // Take random distinct primes p,q each with exactly half the desired bit length for n.
        BigInteger p = new BigInteger(bitLength /2, 64, secureRandom);
        BigInteger q = new BigInteger(bitLength /2, 64, secureRandom);
        while (p.compareTo(q) == 0) {
            q = new BigInteger(bitLength /2, 64, secureRandom);
        }

        // n=pq
        BigInteger n = p.multiply(q);
        BigInteger nSquared = n.multiply(n);

        // Compute lambda = lcm(p-1, q-1) = (p-1)(q-1) / gcd(p-1, q-1)
        BigInteger lambda = p.subtract(BigInteger.ONE).multiply(q.subtract(BigInteger.ONE))
                .divide(p.subtract(BigInteger.ONE).gcd(q.subtract(BigInteger.ONE)));

        // Let g be the default option: n+1
        BigInteger g = n.add(BigInteger.ONE);

        // Pre-compute mu for faster decryption: mu= (L(g^lambda  mod n^2))^(-1)  mod n
        BigInteger mu = g.modPow(lambda, nSquared).subtract(BigInteger.ONE).divide(n).modInverse(n);

        PaillierPublicKey pk = new PaillierPublicKey(n, nSquared, g);
        PaillierSecretKey sk = new PaillierSecretKey(lambda, mu);
        return new PaillierKeyPair(pk, sk);
    }

    /**
     * Generation of a new keypair using a given modulus n. I.e. The generation of a new generator.
     * @param n A previously generated modulus.
     * @param lambda The secret based on the previously generated modulus.
     * @return A new keypair using the same n and lambda.
     */
    public PaillierKeyPair generateKeyGivenN(BigInteger n, BigInteger lambda) {
        BigInteger nSquared = n.multiply(n);

        // Uniformly take a random g from (Z/(n^2)Z)* such that n divides the order of g,
        // i.e. gcd(L(g^lambda  mod n^2), n) == 1
        BigInteger g = new BigInteger(nSquared.bitLength(), secureRandom);
        while (g.compareTo(nSquared) >= 0 || g.gcd(nSquared).intValue() != 1
        || g.modPow(lambda, nSquared).subtract(BigInteger.ONE).divide(n).gcd(n).intValue() != 1) {
            g = new BigInteger(nSquared.bitLength(), secureRandom);
        }

        // Pre-compute mu for faster decryption: mu= (L(g^lambda  mod n^2))^(-1)  mod n
        BigInteger mu = g.modPow(lambda, nSquared).subtract(BigInteger.ONE).divide(n).modInverse(n);

        PaillierPublicKey pk = new PaillierPublicKey(n, nSquared, g);
        PaillierSecretKey sk = new PaillierSecretKey(lambda, mu);
        return new PaillierKeyPair(pk, sk);
    }

    /**
     * Encryption of a message.
     * @param m The message to be encrypted.
     * @param pk The public key to use for encryption.
     * @return A ciphertext of the encrypted message.
     */
    public BigInteger encrypt(BigInteger m, PaillierPublicKey pk) {
        BigInteger n = pk.n();
        BigInteger nSquared = pk.nSquared();
        BigInteger g = pk.g();

        // Ensure the message is in Z/nZ
        if (m.compareTo(BigInteger.ZERO) < 0 || m.compareTo(n) >= 0) {
            throw new IllegalArgumentException("Cannot encrypt: message not in Z/nZ");
        }

        // Uniformly take random r from (Z/nZ)*
        BigInteger r = new BigInteger(n.bitLength(), secureRandom);
        while (r.compareTo(n) >= 0 || r.gcd(n).intValue() != 1) {
            r = new BigInteger(n.bitLength(), secureRandom);
        }

        // Compute c = g^m * r^n  mod n^2
        return (g.modPow(m, nSquared).multiply(r.modPow(n, nSquared))).mod(nSquared);
    }

    /**
     * Decryption of a ciphertext.
     * @param c The ciphertext to be decrypted.
     * @param keyPair The public key that was used to encrypt and the corresponding secret key.
     * @return The original message.
     */
    public BigInteger decrypt(BigInteger c, PaillierKeyPair keyPair) {
        BigInteger lambda = keyPair.sk().lambda();
        BigInteger mu = keyPair.sk().mu();
        BigInteger n = keyPair.pk().n();
        BigInteger nSquared = keyPair.pk().nSquared();

        // Ensure the ciphertext is valid, i.e. it is in (Z/(n^2)Z)*
        if (c.compareTo(nSquared) >= 0 || c.gcd(nSquared).intValue() != 1) {
            throw new IllegalArgumentException("Cannot decrypt: ciphertext not in (Z/(n^2)Z)*");
        }

        // Compute m = L(c^lambda mod n^2) * mu  mod n
        return c.modPow(lambda, nSquared).subtract(BigInteger.ONE).divide(n).multiply(mu).mod(n);
    }

    /**
     * Homomorphically adds two encrypted messages.
     * @param c1 A ciphertext of the first message.
     * @param c2 A ciphertext of the second message.
     * @param n The modulus of the public key used to encrypt the messages.
     * @return A ciphertext representing the addition of the two messages.
     */
    public BigInteger add(BigInteger c1, BigInteger c2, BigInteger n) {
        BigInteger nSquared = n.multiply(n);
        return c1.multiply(c2).mod(nSquared);
    }

    /**
     * Homomorphically multiplies an encrypted message by a plaintext scalar.
     * @param c A ciphertext of the message.
     * @param k The plaintext scalar.
     * @param n The modulus of the public key used to encrypt the message.
     * @return A ciphertext representing the multiplied message and scalar.
     */
    public BigInteger multiplyScalar(BigInteger c, BigInteger k, BigInteger n) {
        BigInteger nSquared = n.multiply(n);
        BigInteger power = k.mod(n);
        return c.modPow(power, nSquared);
    }

    /**
     * Homomorphically subtracts two encrypted messages.
     * @param c1 A ciphertext of the first message.
     * @param c2 A ciphertext of the second message.
     * @param n The modulus of the public key used to encrypt the messages.
     * @return A ciphertext representing the subtraction of the first message by the second.
     */
    public BigInteger subtract(BigInteger c1, BigInteger c2, BigInteger n) {
        return add(c1, multiplyScalar(c2, new BigInteger("-1"), n), n);
    }

    /**
     * Refreshes the randomness on a ciphertext (re-randomisation).
     * @param c The ciphertext.
     * @param n The modulus used to create the ciphertext.
     * @return A new ciphertext of the same message.
     */
    public BigInteger refreshRandomness(BigInteger c, BigInteger n) {
        BigInteger nSquared = n.multiply(n);

        // Uniformly take random r from (Z/nZ)*
        BigInteger r = new BigInteger(n.bitLength(), secureRandom);
        while (r.compareTo(n) >= 0 || r.gcd(n).intValue() != 1) {
            r = new BigInteger(n.bitLength(), secureRandom);
        }
        return c.multiply(r.modPow(n, nSquared)).mod(nSquared);
    }
}
