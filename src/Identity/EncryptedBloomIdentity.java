package Identity;


import java.math.BigInteger;

/**
 * Bank account identity encoded as a tuple of encrypted Bloom filters.
 * @param firstname Encrypted Bloom filter encoding the firstname attribute.
 * @param lastname Encrypted Bloom filter encoding the lastname attribute.
 */
public record EncryptedBloomIdentity(BigInteger[] firstname, BigInteger[] lastname) {
}
