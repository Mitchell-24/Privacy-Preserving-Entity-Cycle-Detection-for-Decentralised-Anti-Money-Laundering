package Identity;

/**
 * Tuple of distances between two Bloom filter identities.
 * @param firstname Distance between the filters encoding the firstname attribute.
 * @param lastname Distance between the filters encoding the lastname attribute.
 */
public record PlainDistances(int firstname, int lastname) {
}
