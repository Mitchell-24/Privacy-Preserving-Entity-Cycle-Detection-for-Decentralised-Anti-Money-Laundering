package Paillier;

/**
 * Keypair for the Paillier Cryptosystem.
 * @param pk The Paillier public key.
 * @param sk The Paillier secret key.
 */
public record PaillierKeyPair(PaillierPublicKey pk, PaillierSecretKey sk) {
}
