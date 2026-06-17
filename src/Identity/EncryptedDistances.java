package Identity;

import java.math.BigInteger;

/**
 * Tuple of encryptions of distances between two Bloom filter identities.
 * @param firstnameDist Encrypted distance between the filters encoding the firstname attribute.
 * @param lastnameDist Encrypted distance between the filters encoding the lastname attribute.
 */
public record EncryptedDistances(BigInteger firstnameDist, BigInteger lastnameDist) {
}
