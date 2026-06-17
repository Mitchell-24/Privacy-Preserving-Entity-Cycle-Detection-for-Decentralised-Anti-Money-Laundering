package Identity;

import java.util.BitSet;

/**
 * Bank account identity encoded as a tuple of Bloom filters.
 * @param firstname Bloom filter encoding the firstname attribute.
 * @param lastname Bloom filter encoding the lastname attribute.
 */
public record BloomIdentity(BitSet firstname, BitSet lastname) {
}
