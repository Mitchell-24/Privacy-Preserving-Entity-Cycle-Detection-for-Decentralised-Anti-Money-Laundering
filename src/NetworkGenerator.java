import Identity.PlainIdentity;

import java.math.BigInteger;
import java.util.ArrayList;
import java.util.LinkedList;
import java.util.List;
import java.util.Random;

/**
 * Generates a synthetic transaction network shaped like a tree.
 */
public class NetworkGenerator {

    private static final PlainIdentity rootIdentity = new PlainIdentity("Alice", "Smith");
    private static final Random random = new Random();

    /**
     * Generates a network.
     * @param numNeighbours The number of out-neighbours all vertices should have.
     * @param depth The depth of the tree.
     * @param matching If the identities of all other vertices should match the root vertex.
     * @return The network.
     */
    public static List<BankAccount> generateNetwork(int numNeighbours, int depth, boolean matching) {
        List<BankAccount> result = new LinkedList<>();
        List<List<BankAccount>> layers = new ArrayList<>();
        List<BankAccount> layer0 = new LinkedList<>();
        BankAccount root = new BankAccount(BigInteger.ZERO, rootIdentity);
        result.add(root);
        layer0.add(root);
        layers.add(layer0);
        BigInteger counter = BigInteger.ONE;
        for (int i=0; i<depth; i++) {
            List<BankAccount> layer = layers.get(i);
            List<BankAccount> nextLayer = new LinkedList<>();
            layers.add(nextLayer);
            for (BankAccount v: layer) {
                for (int j=0; j<numNeighbours; j++) {
                    BankAccount neighbour = new BankAccount(counter, generateIdentity(matching));
                    result.add(neighbour);
                    nextLayer.add(neighbour);
                    v.addOutNeighbour(neighbour);
                    neighbour.addInNeighbour(v);
                    counter = counter.add(BigInteger.ONE);
                }
            }
        }
        return result;

    }

    /**
     * Generates an identity consisting of a first name and last name.
     * Permutation of the root identity if it should be matching, random otherwise.
     * @param matching Boolean indicating if the identity should match the root identity.
     * @return The generated identity.
     */
    private static PlainIdentity generateIdentity(boolean matching) {
        if (matching) {
            int positionFirstname = random.nextInt(rootIdentity.firstname().length());
            int positionLastname = random.nextInt(rootIdentity.lastname().length());
            int shiftFirstname = random.nextInt(26);
            int shiftLastname = random.nextInt(26);
            char newFirstnameChar = (char) (((((int) rootIdentity.firstname().toLowerCase().charAt(positionFirstname))
                    - 97 + shiftFirstname) % 26) + 97);
            char newLastnameChar = (char) (((((int) rootIdentity.firstname().toLowerCase().charAt(positionLastname))
                    - 97 + shiftLastname) % 26) + 97);
            String newFirstname = rootIdentity.firstname().substring(0, positionFirstname) + newFirstnameChar
                    + rootIdentity.firstname().substring(positionFirstname + 1);
            String newLastname = rootIdentity.lastname().substring(0, positionLastname) + newLastnameChar
                    + rootIdentity.lastname().substring(positionLastname + 1);
            return new PlainIdentity(newFirstname.substring(0, 1).toUpperCase() + newFirstname.substring(1),
                    newLastname.substring(0, 1).toUpperCase() + newLastname.substring(1));
        } else {
            String newFirstname = Long.toHexString(random.nextLong(4294967296L));
            String newLastname = Long.toHexString(random.nextLong(4294967296L));
            return new PlainIdentity(newFirstname, newLastname);
        }
    }
}
