import Identity.BloomIdentity;
import Identity.EncryptedBloomIdentity;
import Identity.EncryptedDistances;
import Identity.PlainIdentity;
import Paillier.*;

import java.math.BigInteger;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.util.*;
import java.util.stream.Collectors;

/**
 * Bank account / vertex in the transaction network.
 */
public class BankAccount {
    private final BigInteger id;
    private PlainIdentity plainIdentity;
    private List<BankAccount> inNeighbours;
    private List<BankAccount> outNeighbours;
    private final SecureRandom secureRandom;
    private final Paillier paillier;
    private SemiTrustedThirdParty sttp;
    private int numFunctions;
    private int filterLength;
    private int minTTL;
    private int maxTTL;
    private PaillierPublicKey sttpPublicKey;
    private BloomIdentity bloomIdentity;
    private PaillierPublicKey ownPublicKey;
    private Set<String> initiatedMessages;
    private Map<String, String> origin;
    private Map<BigInteger, List<BigInteger>> masks;

    /**
     * Constructor.
     * @param id The identifier (ID) of the account/vertex.
     * @param plainIdentity The identity associated with the account.
     */
    public BankAccount(BigInteger id, PlainIdentity plainIdentity) {
        this.id = id;
        this.plainIdentity = plainIdentity;
        this.inNeighbours = new ArrayList<>();
        this.outNeighbours = new ArrayList<>();
        this.secureRandom = new SecureRandom();
        this.paillier = new Paillier(secureRandom);
        this.initiatedMessages = new HashSet<>();
        this.origin = new HashMap<>();
        this.masks = new HashMap<>();
    }

    /**
     * Constructor.
     * @param id The identifier (ID) of the account/vertex.
     * @param plainIdentity The identity associated with the account.
     * @param inNeighbours The set of in-neighbours.
     * @param outNeighbours The set of out-neighbours.
     */
    public BankAccount(BigInteger id, PlainIdentity plainIdentity, List<BankAccount> inNeighbours,
                       List<BankAccount> outNeighbours) {
        this.id = id;
        this.plainIdentity = plainIdentity;
        this.inNeighbours = inNeighbours;
        this.outNeighbours = outNeighbours;
        this.secureRandom = new SecureRandom();
        this.paillier = new Paillier(secureRandom);
        this.initiatedMessages = new HashSet<>();
        this.origin = new HashMap<>();
        this.masks = new HashMap<>();
    }

    public BigInteger getId() {
        return id;
    }

    public PlainIdentity getPlainIdentity() {
        return plainIdentity;
    }

    public List<BankAccount> getInNeighbours() {
        return inNeighbours;
    }

    public List<BankAccount> getOutNeighbours() {
        return outNeighbours;
    }

    public SemiTrustedThirdParty getSttp() {
        return sttp;
    }

    public int getNumFunctions() {
        return numFunctions;
    }

    public int getFilterLength() {
        return filterLength;
    }

    public int getMinTTL() {
        return minTTL;
    }

    public int getMaxTTL() {
        return maxTTL;
    }

    public PaillierPublicKey getSttpPublicKey() {
        return sttpPublicKey;
    }

    public void setPlainIdentity(PlainIdentity plainIdentity) {
        this.plainIdentity = plainIdentity;
    }

    public void setInNeighbours(List<BankAccount> inNeighbours) {
        this.inNeighbours = inNeighbours;
    }

    public void setOutNeighbours(List<BankAccount> outNeighbours) {
        this.outNeighbours = outNeighbours;
    }

    public void setSttp(SemiTrustedThirdParty sttp) {
        this.sttp = sttp;
    }

    public void setNumFunctions(int numFunctions) {
        this.numFunctions = numFunctions;
    }

    public void setFilterLength(int filterLength) {
        this.filterLength = filterLength;
    }

    public void setMinTTL(int minTTL) {
        this.minTTL = minTTL;
    }

    public void setMaxTTL(int maxTTL) {
        this.maxTTL = maxTTL;
    }

    public void setSttpPublicKey(PaillierPublicKey sttpPublicKey) {
        this.sttpPublicKey = sttpPublicKey;
    }

    public void addInNeighbour(BankAccount neighbour) {
        inNeighbours.add(neighbour);
    }

    public void addOutNeighbour(BankAccount neighbour) {
        outNeighbours.add(neighbour);
    }

    /**
     * Sets the protocol parameters.
     * @param numFunctions The number of indenpendent hash functions used to create the Bloom filters.
     * @param filterLength The length of the Bloom filters in bits.
     * @param minTTL The minimum number of hops to the initiating vertex required to send a response.
     * @param maxTTL The maximum number of hops to the initiating vertex allowed to send a response.
     * @param sttpPublicKey The public key of the STTP.
     */
    public void setParameters(int numFunctions, int filterLength, int minTTL, int maxTTL,
                              PaillierPublicKey sttpPublicKey) {
        this.numFunctions = numFunctions;
        this.filterLength = filterLength;
        this.minTTL = minTTL;
        this.maxTTL = maxTTL;
        this.sttpPublicKey = sttpPublicKey;
    }

    /**
     * Encodes all attributes in the account's identity into Bloom filters.
     * @return The identity as a tuple of Bloom filters.
     */
    public BloomIdentity encodeIdentity() {
        BitSet firstnameFilter = toBloomFilter(plainIdentity.firstname(), numFunctions, filterLength);
        BitSet lastnameFilter = toBloomFilter(plainIdentity.lastname(), numFunctions, filterLength);
        this.bloomIdentity = new BloomIdentity(firstnameFilter, lastnameFilter);
        return bloomIdentity;
    }

    /**
     * Start an instance of the protocol as the initiating vertex.
     */
    public void initiateProtocol() {
        this.ownPublicKey = sttp.handleKeyRequest(id);
        EncryptedBloomIdentity encryptedIdentity = encryptBloomIdentity(ownPublicKey);
        BigInteger encryptedOne = paillier.encrypt(BigInteger.ONE, ownPublicKey);
        for (BankAccount account : outNeighbours) {
            BigInteger nonce_ij = new BigInteger(100, secureRandom);
            initiatedMessages.add(account.getId() + "-" + nonce_ij);
            account.handleMessage(id, nonce_ij, encryptedIdentity, encryptedOne, maxTTL -1);
        }
    }

    /**
     * Handle an incoming message.
     * @param senderId The ID of the neighbour that sent the message.
     * @param nonce_ij The nonce used to track the instance.
     * @param encryptedIdentity The identity of the initiating vertex, encoded as Bloom filters and encrypted.
     * @param encryptedOne An encrypted of the value one created with the key of the initiating vertex.
     * @param TTL The time-to-live counter on the message.
     */
    public void handleMessage(BigInteger senderId, BigInteger nonce_ij, EncryptedBloomIdentity encryptedIdentity,
                              BigInteger encryptedOne, int TTL) {
        if (TTL <= maxTTL - minTTL) {
            EncryptedDistances encryptedDistances = computeDistances(encryptedIdentity, encryptedOne);
            BigInteger mask = generateOuterMask();
            EncryptedDistances maskedEncryptedDistances = maskEncryptedDistances(encryptedDistances, mask);
            BigInteger maskedEncryptedId = encryptAndMaskId(mask);
            BigInteger encryptedMask = paillier.encrypt(mask, sttpPublicKey);

            List<BigInteger> maskedEncryptedPath = new ArrayList<>();
            maskedEncryptedPath.add(maskedEncryptedId);
            List<BigInteger> encryptedMasks = new ArrayList<>();
            encryptedMasks.add(encryptedMask);

            BankAccount sender = inNeighbours.stream().filter(x -> x.getId().equals(senderId)).toList().get(0);
            sender.handleResponse(id, nonce_ij, maskedEncryptedDistances, maskedEncryptedPath,
                    encryptedMasks);
        }
        if (TTL > 0) {
            EncryptedBloomIdentity reRandomisedEncryptedIdentity = refreshRandomness(encryptedIdentity);
            BigInteger reRandomisedEncryptedOne = paillier.refreshRandomness(encryptedOne, sttpPublicKey.n());
            for (BankAccount account : outNeighbours) {
                BigInteger nonce_jk = new BigInteger(100, secureRandom);
                origin.put(account.getId() + "-" + nonce_jk, senderId + "-" + nonce_ij);
                account.handleMessage(id, nonce_jk, reRandomisedEncryptedIdentity, reRandomisedEncryptedOne,
                        TTL -1);
            }
        }
    }

    /**
     * Handle an incoming response.
     * @param senderId The ID of the neighbour that sent the message.
     * @param nonce_jk The nonce used to track the instance.
     * @param maskedEncryptedDistances Distances between two sets of Bloom filters, encrypted and blinded.
     * @param maskedEncryptedPath List of encrypted IDs of the vertices that handled the response, blinded with the same
     *                            factors as the distances.
     * @param encryptedMasks List of encrypted blinding factors created by each of the vertices handling the response.
     */
    public void handleResponse(BigInteger senderId, BigInteger nonce_jk, EncryptedDistances maskedEncryptedDistances,
                               List<BigInteger> maskedEncryptedPath, List<BigInteger> encryptedMasks) {
        if (!initiatedMessages.contains(senderId + "-" + nonce_jk)) {
            EncryptedDistances rerandomisedMaskedEncryptedDistances = refreshRandomness(maskedEncryptedDistances);
            List<BigInteger> reRandomisedMaskedEncryptedPath = maskedEncryptedPath.stream()
                    .map(x -> paillier.refreshRandomness(x, sttpPublicKey.n())).collect(Collectors.toList());
            List<BigInteger> reRandomisedEncryptedMasks = encryptedMasks.stream()
                    .map(x -> paillier.refreshRandomness(x, sttpPublicKey.n())).collect(Collectors.toList());
            BigInteger mask = generateOuterMask();
            EncryptedDistances reMaskedRerandomisedEncryptedDistances
                    = maskEncryptedDistances(rerandomisedMaskedEncryptedDistances, mask);
            BigInteger maskedEncryptedId = encryptAndMaskId(mask);
            BigInteger encryptedMask = paillier.encrypt(mask, sttpPublicKey);
            reRandomisedMaskedEncryptedPath.add(maskedEncryptedId);
            reRandomisedEncryptedMasks.add(encryptedMask);

            String originNeighbourAndNonce = origin.get(senderId + "-" + nonce_jk);
            BankAccount originNeighbour = inNeighbours.stream()
                    .filter(x -> x.getId().toString().equals(originNeighbourAndNonce.split("-")[0]))
                    .toList().get(0);
            BigInteger nonce_ij = new BigInteger(originNeighbourAndNonce.split("-")[1]);

            originNeighbour.handleResponse(id, nonce_ij, reMaskedRerandomisedEncryptedDistances,
                    reRandomisedMaskedEncryptedPath, reRandomisedEncryptedMasks);
        } else {
            BigInteger nonce_sttp = new BigInteger(100, secureRandom);
            List<BigInteger> doubleMaskedEncryptedPath = addInnerMasks(maskedEncryptedPath, nonce_sttp);
            sttp.handleMatchingRequest(this, id, nonce_sttp, maskedEncryptedDistances,
                    doubleMaskedEncryptedPath, encryptedMasks);
        }
    }

    /**
     * Handle a result from the STTP indicating that there is a match.
     * @param nonce_sttp The nonce used to track the message to the STTP.
     * @param maskedPath The blinded list of IDs of all vertices in the path to the matching vertex.
     */
    public void handleFoundMatch(BigInteger nonce_sttp, List<BigInteger> maskedPath) {
        if (!maskedPath.isEmpty()) {
            List<BigInteger> masks = this.masks.get(nonce_sttp);
            List<BigInteger> path = removeInnerMasks(maskedPath, masks);
            if (path.get(0).equals(this.id)) {
                System.out.println("Found cycle. path: " + path);
            } else if (!path.contains(this.id)) {
                System.out.println("Found match with node: " + path.get(0) + "   path: " + path);
            }

        }
        this.masks.remove(nonce_sttp);
    }

    /**
     * Encode a string as a Bloom filter.
     * @param input The input string.
     * @param numFunctions The number of hash functions to be used.
     * @param filterLength The required length of the filter.
     * @return A Bloom filter representing the input string.
     */
    private BitSet toBloomFilter(String input, int numFunctions, int filterLength) {
        input = input.toLowerCase();
        char[] characters = input.toCharArray();
        List<String> bigrams = new ArrayList<>();
        bigrams.add("_" + characters[0]);
        for (int i=0; i<input.length() - 1; i++) {
            bigrams.add("" + characters[i] + characters[i+1]);
        }
        bigrams.add(characters[input.length()-1] + "_");

        BitSet filter = new BitSet();
        for (String bigram : bigrams) {
            int[] positions = compositeHashFunction(bigram, numFunctions, filterLength);
            for (int position : positions) {
                filter.set(position);
            }
        }
        return filter;
    }

    /**
     * Hashes a string multiple times using a composite hash function.
     * @param input The string to be hashed.
     * @param k The number of hash functions to use.
     * @param l The modulus limiting the co-domain.
     * @return A hash value of the input.
     */
    private int[] compositeHashFunction(String input, int k, int l) {
        int[] result = new int[k];
        try {
            MessageDigest SHA1 = MessageDigest.getInstance("SHA-1");
            MessageDigest MD5 = MessageDigest.getInstance("MD5");
            for (int i=0; i<k; i++) {
                BigInteger SHA1Val = new BigInteger(1, SHA1.digest(input.getBytes()));
                BigInteger MD5Val = new BigInteger(1, MD5.digest(input.getBytes()));
                BigInteger hashVal =  SHA1Val.add(MD5Val.multiply(BigInteger.valueOf(i))).mod(BigInteger.valueOf(l));
                result[i] = hashVal.intValue();
            }
            return result;
        } catch (NoSuchAlgorithmException e) {
            throw new RuntimeException(e);
        }
    }

    /**
     * Encrypt all attributes encoded as Bloom filters.
     * @param pk The public key to use for encryption.
     * @return The encrypted Bloom filters.
     */
    private EncryptedBloomIdentity encryptBloomIdentity(PaillierPublicKey pk) {
        BigInteger[] encryptedFirstname = encryptBloomFilter(bloomIdentity.firstname(), pk);
        BigInteger[] encryptedLastname = encryptBloomFilter(bloomIdentity.lastname(), pk);
        return new EncryptedBloomIdentity(encryptedFirstname, encryptedLastname);
    }

    /**
     * Encrypts a Bloom filter.
     * @param filter The filter to be encrypted.
     * @param pk The public key to use.
     * @return The encrypted filter.
     */
    private BigInteger[] encryptBloomFilter(BitSet filter, PaillierPublicKey pk) {
        BigInteger[] result = new BigInteger[filterLength];
        for (int i=0; i<filterLength; i++) {
            if (filter.get(i)) {
                result[i] = paillier.encrypt(BigInteger.ONE, pk);
            } else {
                result[i] = paillier.encrypt(BigInteger.ZERO, pk);
            }
        }
        return result;
    }

    /**
     * Homomorphically computes the distances between our Bloom filter attributes and encrypted ones.
     * @param encryptedIdentity The tuple of encrypted filters.
     * @param encryptedOne A value one encrypted with the same key.
     * @return A tuple of encrypted distances between the attributes.
     */
    private EncryptedDistances computeDistances(EncryptedBloomIdentity encryptedIdentity, BigInteger encryptedOne) {
        BigInteger firstnameDist = computeDistance(encryptedIdentity.firstname(), bloomIdentity.firstname(),
                encryptedOne);
        BigInteger lastnameDist = computeDistance(encryptedIdentity.lastname(), bloomIdentity.lastname(),
                encryptedOne);
        return new EncryptedDistances(firstnameDist, lastnameDist);
    }

    /**
     * Homomophically computes the Hamming distance between an encrypted and plain Bloom filter.
     * @param encryptedBloomFilter The encrypted filter.
     * @param plainBloomFilter The plain filter.
     * @param encryptedOne A value one encrypted with the same key as the filter.
     * @return An encryption of the Hamming distance between the filters.
     */
    private BigInteger computeDistance(BigInteger[] encryptedBloomFilter, BitSet plainBloomFilter,
                                       BigInteger encryptedOne) {
        BigInteger n = sttpPublicKey.n();

        // Initialise a,b,c at 0.
        BigInteger a = paillier.subtract(encryptedOne, encryptedOne, n);
        BigInteger b = paillier.add(a, a, n);
        BigInteger c = paillier.add(a, a, n);

        // Find a,b,c
        for (int i=0; i<plainBloomFilter.length(); i++) {
            if (plainBloomFilter.get(i)) {
                a = paillier.add(a, encryptedBloomFilter[i], n);
                c = paillier.add(c, encryptedOne, n);
            } else {
                b = paillier.add(b, encryptedBloomFilter[i], n);
            }
        }
        c = paillier.subtract(c, a, n);

        // Hamming distance d = b+c
        return paillier.add(b, c, n);
    }

    /**
     * Generates a blinding factor (mask).
     * @return The blinding factor.
     */
    private BigInteger generateOuterMask() {
        BigInteger n = sttpPublicKey.n();
        BigInteger nSquared = sttpPublicKey.nSquared();

        // Take a random mask such that it is in Z/nZ and is in (Z/(n^2)Z)*
        BigInteger mask = new BigInteger(n.bitLength(), secureRandom);
        while (mask.compareTo(n) >= 0 || mask.gcd(nSquared).intValue() != 1) {
            mask = new BigInteger(n.bitLength(), secureRandom);
        }
        return mask;
    }

    /**
     * Applies a blinding factor to a tuple of encrypted distances.
     * @param encryptedDistances The encrypted distances.
     * @param mask The blinding factor.
     * @return A tuple of blinded encrypted distances.
     */
    private EncryptedDistances maskEncryptedDistances(EncryptedDistances encryptedDistances, BigInteger mask) {
        BigInteger nSquared = sttpPublicKey.nSquared();
        BigInteger firstnameDist = encryptedDistances.firstnameDist().multiply(mask).mod(nSquared);
        BigInteger lastnameDist = encryptedDistances.lastnameDist().multiply(mask).mod(nSquared);
        return new EncryptedDistances(firstnameDist, lastnameDist);
    }

    /**
     * Encrypts our ID with the public key of the STTP and blinds it with a blinding factor.
     * @param mask The blinding factor.
     * @return Blinded encryption of our ID.
     */
    private BigInteger encryptAndMaskId(BigInteger mask) {
        BigInteger nSquared = sttpPublicKey.nSquared();
        BigInteger encryptedId = paillier.encrypt(id, sttpPublicKey);
        BigInteger maskedEncryptedId = encryptedId.multiply(mask).mod(nSquared);
        return maskedEncryptedId;
    }

    /**
     * Refreshes the randomness on all encrypted attributes in an identity.
     * @param encryptedBloomIdentity The tuple of encrypted Bloom filters representing the identity.
     * @return Tuple of fresh ciphertexts of the identity attribute filters.
     */
    private EncryptedBloomIdentity refreshRandomness(EncryptedBloomIdentity encryptedBloomIdentity) {
        BigInteger n = sttpPublicKey.n();
        BigInteger[] firstname = Arrays.stream(encryptedBloomIdentity.firstname())
                .map(x -> paillier.refreshRandomness(x, n)).toArray(BigInteger[]::new);
        BigInteger[] lastname = Arrays.stream(encryptedBloomIdentity.lastname())
                .map(x -> paillier.refreshRandomness(x, n)).toArray(BigInteger[]::new);
        return new EncryptedBloomIdentity(firstname, lastname);
    }

    /**
     * Refreshes the randomness on all encrypted distances.
     * @param encryptedDistances The tuple of encrypted distances.
     * @return Tuple of fresh ciphertexts of the distances.
     */
    private EncryptedDistances refreshRandomness(EncryptedDistances encryptedDistances) {
        BigInteger n = sttpPublicKey.n();
        BigInteger firstnameDist = paillier.refreshRandomness(encryptedDistances.firstnameDist(), n);
        BigInteger lastnameDist = paillier.refreshRandomness(encryptedDistances.lastnameDist(), n);
        return new EncryptedDistances(firstnameDist, lastnameDist);
    }

    /**
     * Homomorphically add a blinding factor to all encrypted IDs in a path.
     * @param maskedEncryptedPath The list of encryped IDs representing the path to the responding vertex.
     * @param nonce_sttp A nonce used to track the request to the STTP.
     * @return List of encrypted IDs, where both the ciphertext and the underlying value is blinded.
     */
    private List<BigInteger> addInnerMasks(List<BigInteger> maskedEncryptedPath, BigInteger nonce_sttp) {
        BigInteger n = sttpPublicKey.n();
        List<BigInteger> innerMasks = new ArrayList<>();
        List<BigInteger> doubleMaskedEncryptedPath = new ArrayList<>();
        for (BigInteger id : maskedEncryptedPath) {
            BigInteger mask = new BigInteger(n.bitLength(), secureRandom);
            while (mask.compareTo(n) >= 0) {
                mask = new BigInteger(n.bitLength(), secureRandom);
            }
            innerMasks.add(mask);
            BigInteger encryptedMask = paillier.encrypt(mask, sttpPublicKey);
            BigInteger doubleMaskedEncryptedId = paillier.add(id, encryptedMask, n);
            doubleMaskedEncryptedPath.add(doubleMaskedEncryptedId);
        }
        masks.put(nonce_sttp, innerMasks);
        return doubleMaskedEncryptedPath;
    }

    /**
     * Remove the previously added blinding factors from the list of IDs.
     * @param maskedPath The list of (plain) IDs.
     * @param masks The blinding factors to be removed.
     * @return The unblinded list of IDs.
     */
    private List<BigInteger> removeInnerMasks(List<BigInteger> maskedPath, List<BigInteger> masks) {
        List<BigInteger> path = new ArrayList<>();
        for (int i=0; i<maskedPath.size(); i++) {
            path.add(maskedPath.get(i).subtract(masks.get(i)));
        }
        return path;
    }


    /**
     * Creates a thread and starts an instance of the protocol as the initiating vertex.
     */
    public void initiateProtocolThreaded() {
        this.ownPublicKey = sttp.handleKeyRequest(id);
        EncryptedBloomIdentity encryptedIdentity = encryptBloomIdentity(ownPublicKey);
        BigInteger encryptedOne = paillier.encrypt(BigInteger.ONE, ownPublicKey);
        for (BankAccount account : outNeighbours) {
            BigInteger nonce_ij = new BigInteger(100, secureRandom);
            initiatedMessages.add(account.getId() + "-" + nonce_ij);
            account.handleMessageThreaded(id, nonce_ij, encryptedIdentity, encryptedOne, maxTTL -1);
        }
    }

    /**
     * Creates a new thread and handles an incoming message.
     * @param senderId The ID of the neighbour that sent the message.
     * @param nonce_ij The nonce used to track the instance.
     * @param encryptedIdentity The identity of the initiating vertex, encoded as Bloom filters and encrypted.
     * @param encryptedOne An encrypted of the value one created with the key of the initiating vertex.
     * @param TTL The time-to-live counter on the message.
     */
    public void handleMessageThreaded(BigInteger senderId, BigInteger nonce_ij,
                                      EncryptedBloomIdentity encryptedIdentity, BigInteger encryptedOne, int TTL) {
        new Thread(new Runnable() {
            private BigInteger senderId;
            private BigInteger nonce_ij;
            private EncryptedBloomIdentity encryptedIdentity;
            private BigInteger encryptedOne;
            private int TTL;
            public Runnable init(BigInteger senderId, BigInteger nonce_ij, EncryptedBloomIdentity encryptedIdentity,
                                 BigInteger encryptedOne, int TTL) {
                this.senderId = senderId;
                this.nonce_ij = nonce_ij;
                this.encryptedIdentity = encryptedIdentity;
                this.encryptedOne = encryptedOne;
                this.TTL = TTL;
                return this;
            }

            @Override
            public void run() {
                if (TTL <= maxTTL - minTTL) {
                    EncryptedDistances encryptedDistances = computeDistances(encryptedIdentity, encryptedOne);
                    BigInteger mask = generateOuterMask();
                    EncryptedDistances maskedEncryptedDistances = maskEncryptedDistances(encryptedDistances, mask);
                    BigInteger maskedEncryptedId = encryptAndMaskId(mask);
                    BigInteger encryptedMask = paillier.encrypt(mask, sttpPublicKey);

                    List<BigInteger> maskedEncryptedPath = new ArrayList<>();
                    maskedEncryptedPath.add(maskedEncryptedId);
                    List<BigInteger> encryptedMasks = new ArrayList<>();
                    encryptedMasks.add(encryptedMask);

                    BankAccount sender = inNeighbours.stream().filter(x -> x.getId().equals(senderId)).toList().get(0);
                    sender.handleResponseThreaded(id, nonce_ij, maskedEncryptedDistances, maskedEncryptedPath,
                            encryptedMasks);
                }
                if (TTL > 0) {
                    EncryptedBloomIdentity reRandomisedEncryptedIdentity = refreshRandomness(encryptedIdentity);
                    BigInteger reRandomisedEncryptedOne = paillier.refreshRandomness(encryptedOne, sttpPublicKey.n());
                    for (BankAccount account : outNeighbours) {
                        BigInteger nonce_jk = new BigInteger(100, secureRandom);
                        origin.put(account.getId() + "-" + nonce_jk, senderId + "-" + nonce_ij);
                        account.handleMessageThreaded(id, nonce_jk, reRandomisedEncryptedIdentity,
                                reRandomisedEncryptedOne, TTL -1);
                    }
                }
            }
        }.init(senderId, nonce_ij, encryptedIdentity, encryptedOne, TTL)).start();
    }

    /**
     * Creates a new thread and handles an incoming response.
     * @param senderId The ID of the neighbour that sent the message.
     * @param nonce_jk The nonce used to track the instance.
     * @param maskedEncryptedDistances Distances between two sets of Bloom filters, encrypted and blinded.
     * @param maskedEncryptedPath List of encrypted IDs of the vertices that handled the response, blinded with the same
     *                            factors as the distances.
     * @param encryptedMasks List of encrypted blinding factors created by each of the vertices handling the response.
     */
    public void handleResponseThreaded(BigInteger senderId, BigInteger nonce_jk,
                                       EncryptedDistances maskedEncryptedDistances,
                                       List<BigInteger> maskedEncryptedPath, List<BigInteger> encryptedMasks) {
        new Thread(new Runnable() {
            private BankAccount self;
            private BigInteger senderId;
            private BigInteger nonce_jk;
            private EncryptedDistances maskedEncryptedDistances;
            private List<BigInteger> maskedEncryptedPath;
            private List<BigInteger> encryptedMasks;
            public Runnable init(BankAccount self, BigInteger senderId, BigInteger nonce_jk,
                                 EncryptedDistances maskedEncryptedDistances, List<BigInteger> maskedEncryptedPath,
                                 List<BigInteger> encryptedMasks) {
                this.self = self;
                this.senderId = senderId;
                this.nonce_jk = nonce_jk;
                this.maskedEncryptedDistances = maskedEncryptedDistances;
                this.maskedEncryptedPath = maskedEncryptedPath;
                this.encryptedMasks = encryptedMasks;
                return this;
            }

            @Override
            public void run() {
                if (!initiatedMessages.contains(senderId + "-" + nonce_jk)) {
                    EncryptedDistances rerandomisedMaskedEncryptedDistances
                            = refreshRandomness(maskedEncryptedDistances);
                    List<BigInteger> reRandomisedMaskedEncryptedPath = maskedEncryptedPath.stream()
                            .map(x -> paillier.refreshRandomness(x, sttpPublicKey.n())).collect(Collectors.toList());
                    List<BigInteger> reRandomisedEncryptedMasks = encryptedMasks.stream()
                            .map(x -> paillier.refreshRandomness(x, sttpPublicKey.n())).collect(Collectors.toList());
                    BigInteger mask = generateOuterMask();
                    EncryptedDistances reMaskedRerandomisedEncryptedDistances
                            = maskEncryptedDistances(rerandomisedMaskedEncryptedDistances, mask);
                    BigInteger maskedEncryptedId = encryptAndMaskId(mask);
                    BigInteger encryptedMask = paillier.encrypt(mask, sttpPublicKey);
                    reRandomisedMaskedEncryptedPath.add(maskedEncryptedId);
                    reRandomisedEncryptedMasks.add(encryptedMask);

                    String originNeighbourAndNonce = origin.get(senderId + "-" + nonce_jk);
                    BankAccount originNeighbour = inNeighbours.stream()
                            .filter(x -> x.getId().toString().equals(originNeighbourAndNonce.split("-")[0]))
                            .toList().get(0);
                    BigInteger nonce_ij = new BigInteger(originNeighbourAndNonce.split("-")[1]);

                    originNeighbour.handleResponseThreaded(id, nonce_ij, reMaskedRerandomisedEncryptedDistances,
                            reRandomisedMaskedEncryptedPath, reRandomisedEncryptedMasks);
                } else {
                    BigInteger nonce_sttp = new BigInteger(100, secureRandom);
                    List<BigInteger> doubleMaskedEncryptedPath = addInnerMasks(maskedEncryptedPath, nonce_sttp);
                    sttp.handleMatchingRequestThreaded(self, id, nonce_sttp, maskedEncryptedDistances,
                            doubleMaskedEncryptedPath, encryptedMasks);
                }
            }
        }.init(this, senderId, nonce_jk, maskedEncryptedDistances, maskedEncryptedPath, encryptedMasks)).start();
    }

    /**
     * Creates a new thread and handles a result from the STTP indicating that there is a match.
     * @param nonce_sttp The nonce used to track the message to the STTP.
     * @param maskedPath The blinded list of IDs of all vertices in the path to the matching vertex.
     */
    public void handleFoundMatchThreaded(BigInteger nonce_sttp, List<BigInteger> maskedPath) {
        new Thread(new Runnable() {
            private BankAccount self;
            private BigInteger nonce_sttp;
            private List<BigInteger> maskedPath;
            public Runnable init(BankAccount self, BigInteger nonce_sttp, List<BigInteger> maskedPath) {
                this.self = self;
                this.nonce_sttp = nonce_sttp;
                this.maskedPath = maskedPath;
                return this;
            }

            @Override
            public void run() {
                if (!maskedPath.isEmpty()) {
                    List<BigInteger> masks = self.masks.get(nonce_sttp);
                    List<BigInteger> path = removeInnerMasks(maskedPath, masks);
                    if (path.get(0).equals(self.id)) {
                        System.out.println("Found cycle. path: " + path);
                    } else if (!path.contains(self.id)) {
                        System.out.println("Found match with node: " + path.get(0) + "   path: " + path);
                    }

                }
                self.masks.remove(nonce_sttp);
            }

        }.init(this, nonce_sttp, maskedPath)).start();

    }

}
