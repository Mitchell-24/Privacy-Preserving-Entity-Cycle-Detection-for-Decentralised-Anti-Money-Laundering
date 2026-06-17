import Identity.EncryptedDistances;
import Identity.PlainDistances;
import Paillier.Paillier;
import Paillier.*;

import java.math.BigInteger;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

/**
 * Semi-trusted third party.
 */
public class SemiTrustedThirdParty {

    private final int numFunctions;

    private final Paillier paillier;
    private PaillierKeyPair sttpKeys;

    private final Map<BigInteger, PaillierKeyPair> keyStore;

    /**
     * Constructor.
     * @param numFunctions The number of hash functions the bank accounts use to create the Bloom filters.
     */
    public SemiTrustedThirdParty(int numFunctions) {
        this.numFunctions = numFunctions;
        this.paillier = new Paillier();
        this.keyStore = new HashMap<BigInteger, PaillierKeyPair>();
    }

    /**
     * Generates a Paillier keypair for itself.
     * @param kekLength The length of the modulus of the key in bits.
     * @return The public key in the generated keypair.
     */
    public PaillierPublicKey generateKey(int kekLength) {
        this.sttpKeys = paillier.generateBaseKey(kekLength);
        return sttpKeys.pk();
    }

    /**
     * Handles a request for generating a keypair for a vertex.
     * The keypair will re-use the modulus from our own key.
     * @param accountId The ID of the vertex that sent the message.
     * @return The public key in the generated keypair.
     */
    public PaillierPublicKey handleKeyRequest(BigInteger accountId) {
        PaillierKeyPair keyPair = paillier.generateKeyGivenN(sttpKeys.pk().n(), sttpKeys.sk().lambda());
        keyStore.put(accountId, keyPair);
        return keyPair.pk();
    }

    /**
     * Handles a matching request from an initiating vertex.
     * @param account The initiating vertex.
     * @param accountId The ID of the initiating vertex.
     * @param nonce A nonce used to track the request.
     * @param maskedEncryptedDistances A tuple of encrypted distances between two Bloom filter identities, all blinded.
     * @param doubleMaskedEncryptedPath A list of encrypted IDs, for all the ciphertext and value blinded separately.
     * @param encryptedMasks List of the encrypted blinding factors used on the distances and path ciphertexts.
     */
    public void handleMatchingRequest(BankAccount account, BigInteger accountId, BigInteger nonce,
                                      EncryptedDistances maskedEncryptedDistances,
                                      List<BigInteger> doubleMaskedEncryptedPath,
                                      List<BigInteger> encryptedMasks) {
        List<BigInteger> masks = encryptedMasks.stream().map(x -> paillier.decrypt(x, sttpKeys)).toList();
        EncryptedDistances encryptedDistances = unmaskEncryptedDistances(maskedEncryptedDistances, masks);

        PaillierKeyPair accountKeyPair = keyStore.get(accountId);
        PlainDistances distances = decryptDistances(encryptedDistances, accountKeyPair);

        boolean match = decideMatch(distances);
        if (match) {
            List<BigInteger> encryptedInnerMaskedPath = removeOuterMasks(doubleMaskedEncryptedPath, masks);
            List<BigInteger> maskedPath = encryptedInnerMaskedPath.stream()
                    .map(x -> paillier.decrypt(x, sttpKeys)).toList();
            account.handleFoundMatch(nonce, maskedPath);
        } else {
            account.handleFoundMatch(nonce, new ArrayList<>());
        }
    }

    /**
     * Removes the outer/ciphertext blinding factors from all the encrypted distances.
     * @param maskedEncryptedDistances The blinded encrypted distances.
     * @param masks List of blinding factors.
     * @return Unblinded ciphertexts of the distances.
     */
    private EncryptedDistances unmaskEncryptedDistances(EncryptedDistances maskedEncryptedDistances,
                                                        List<BigInteger> masks) {
        BigInteger nSquared = sttpKeys.pk().nSquared();
        BigInteger firstnameDist = maskedEncryptedDistances.firstnameDist();
        BigInteger lastnameDist = maskedEncryptedDistances.lastnameDist();
        for (BigInteger mask : masks) {
            BigInteger inverseMask = mask.modInverse(nSquared);
            firstnameDist = firstnameDist.multiply(inverseMask).mod(nSquared);
            lastnameDist = lastnameDist.multiply(inverseMask).mod(nSquared);
        }
        return new EncryptedDistances(firstnameDist, lastnameDist);
    }

    /**
     * Decrypts the encrypted distances.
     * @param encryptedDistances Tuple of the encrypted distances.
     * @param keys The keypair of the initiating vertex.
     * @return Tuple of plain distances.
     */
    private PlainDistances decryptDistances(EncryptedDistances encryptedDistances, PaillierKeyPair keys) {
        int firstnameDist = paillier.decrypt(encryptedDistances.firstnameDist(), keys).intValue();
        int lastnameDist = paillier.decrypt(encryptedDistances.lastnameDist(), keys).intValue();
        return new PlainDistances(firstnameDist, lastnameDist);
    }

    /**
     * Simple matching function for deciding a match between two Bloom filter identities.
     * @param distances List of distances between identity attributes encodes as Bloom filters.
     * @return Boolean indicating if there is a match or not.
     */
    private boolean decideMatch(PlainDistances distances) {
        return distances.firstname() / (numFunctions*2) < 2 && distances.lastname() / (numFunctions*2) < 4;
    }

    /**
     * Removes the outer/ciphertext blinding factors from all the encrypted IDs.
     * @param doubleMaskedEncryptedPath A list of encrypted IDs, for all the ciphertext and value blinded separately.
     * @param masks The list of blinding factors used to blind the ciphertext.
     * @return List of encrypted blinded IDs.
     */
    private List<BigInteger> removeOuterMasks(List<BigInteger> doubleMaskedEncryptedPath, List<BigInteger> masks) {
        BigInteger nSquared = sttpKeys.pk().nSquared();
        List<BigInteger> encryptedMaskedPath = new ArrayList<>();
        for (int i=0; i<masks.size(); i++) {
            BigInteger inverseMask = masks.get(i).modInverse(nSquared);
            encryptedMaskedPath.add(doubleMaskedEncryptedPath.get(i).multiply(inverseMask).mod(nSquared));
        }
        return encryptedMaskedPath;
    }

    /**
     * Creates a new thread and handles a matching request from an initiating vertex.
     * @param account The initiating vertex.
     * @param accountId The ID of the initiating vertex.
     * @param nonce A nonce used to track the request.
     * @param maskedEncryptedDistances A tuple of encrypted distances between two Bloom filter identities, all blinded.
     * @param doubleMaskedEncryptedPath A list of encrypted IDs, for all the ciphertext and value blinded separately.
     * @param encryptedMasks List of the encrypted blinding factors used on the distances and path ciphertexts.
     */
    public void handleMatchingRequestThreaded(BankAccount account, BigInteger accountId, BigInteger nonce,
                                      EncryptedDistances maskedEncryptedDistances,
                                      List<BigInteger> doubleMaskedEncryptedPath,
                                      List<BigInteger> encryptedMasks) {
        new Thread(new Runnable() {
            private BankAccount account;
            private BigInteger accountId;
            private BigInteger nonce;
            private EncryptedDistances maskedEncryptedDistances;
            private List<BigInteger> doubleMaskedEncryptedPath;
            private List<BigInteger> encryptedMasks;
            public Runnable init(BankAccount account, BigInteger accountId, BigInteger nonce,
                                 EncryptedDistances maskedEncryptedDistances,
                                 List<BigInteger> doubleMaskedEncryptedPath,
                                 List<BigInteger> encryptedMasks) {
                this.account = account;
                this.accountId = accountId;
                this.nonce = nonce;
                this.maskedEncryptedDistances = maskedEncryptedDistances;
                this.doubleMaskedEncryptedPath = doubleMaskedEncryptedPath;
                this.encryptedMasks = encryptedMasks;
                return this;
            }

            @Override
            public void run() {
                List<BigInteger> masks = encryptedMasks.stream().map(x -> paillier.decrypt(x, sttpKeys)).toList();
                EncryptedDistances encryptedDistances = unmaskEncryptedDistances(maskedEncryptedDistances, masks);

                PaillierKeyPair accountKeyPair = keyStore.get(accountId);
                PlainDistances distances = decryptDistances(encryptedDistances, accountKeyPair);

                boolean match = decideMatch(distances);
                if (match) {
                    List<BigInteger> encryptedInnerMaskedPath = removeOuterMasks(doubleMaskedEncryptedPath, masks);
                    List<BigInteger> maskedPath = encryptedInnerMaskedPath.stream()
                            .map(x -> paillier.decrypt(x, sttpKeys)).toList();
                    account.handleFoundMatchThreaded(nonce, maskedPath);
                } else {
                    account.handleFoundMatchThreaded(nonce, new ArrayList<>());
                }
            }

        }.init(account, accountId, nonce, maskedEncryptedDistances, doubleMaskedEncryptedPath, encryptedMasks)).start();

    }

}
