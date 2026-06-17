import Paillier.PaillierPublicKey;

import java.util.List;

/**
 * Set up and start an instance of the protocol.
 */
public class Protocol {

    List<BankAccount> bankAccounts;
    SemiTrustedThirdParty sttp;

    /**
     * Constructor.
     * @param bankAccounts The transaction network. The first vertex will be the initiating vertex.
     * @param sttp The semi-trusted third party.
     */
    public Protocol(List<BankAccount> bankAccounts, SemiTrustedThirdParty sttp) {
        this.bankAccounts = bankAccounts;
        this.sttp = sttp;
        bankAccounts.forEach(x -> x.setSttp(sttp));
    }

    /**
     * Set up the parties.
     * @param numFunctions The number of independent hash functions used to create the Bloom filters.
     * @param filterSize The length of the Bloom filters in bits.
     * @param minTTL The minimum number of hops to the initiating vertex required to send a response.
     * @param maxTTL The maximum number of hops from the initiating vertex a message can be propagated.
     * @param keyLength The length of the modulus in the encryption key in number of bits.
     */
    public void runSetup(int numFunctions, int filterSize, int minTTL, int maxTTL, int keyLength) {
        PaillierPublicKey sttpPublicKey = sttp.generateKey(keyLength);
        bankAccounts.forEach(x -> x.setParameters(numFunctions, filterSize, minTTL, maxTTL, sttpPublicKey));
        bankAccounts.forEach(BankAccount::encodeIdentity);
    }

    /**
     * Start an instance of the protocol.
     * @param threaded Boolean indicating if the protocol should be run in parallel or not.
     */
    public void startInstance(boolean threaded) {
        BankAccount account = bankAccounts.get(0);
        if (threaded) {
            account.initiateProtocolThreaded();
        } else {
            account.initiateProtocol();
        }
    }
}
