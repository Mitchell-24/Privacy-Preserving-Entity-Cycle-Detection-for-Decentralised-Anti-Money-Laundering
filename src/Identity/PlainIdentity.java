package Identity;

/**
 * Record of the identity associated with the owner of a bank account.
 * @param firstname The first name of the owner.
 * @param lastname The last name of the owner.
 */
public record PlainIdentity(String firstname, String lastname) {
}
