import Identity.PlainIdentity;

import java.math.BigInteger;
import java.util.List;

public class Main {

    /**
     * Entry point.
     * @param args Array of command line arguments specifying network size (0) and protocol max depth (1).
     */
    public static void main(String[] args) {

        int numNeighbours = Integer.parseInt(args[0]);
        int depth = Integer.parseInt(args[1]);

        List<BankAccount> network = NetworkGenerator.generateNetwork(numNeighbours,depth, true);

        List<BankAccount> accounts = network;
        SemiTrustedThirdParty sttp = new SemiTrustedThirdParty(15);
        Protocol protocol = new Protocol(accounts, sttp);

        protocol.runSetup(15, 500, 1, 6, 2048);

        protocol.startInstance(true);
    }

    /**
     * Basic network for testing.
     * @return Basic transactio network.
     */
    private static List<BankAccount> simpleTopo() {
        PlainIdentity identityA = new PlainIdentity("Alice", "Smith");
        PlainIdentity identityB = new PlainIdentity("Bob", "Young");
        PlainIdentity identityC = new PlainIdentity("Charlie", "Foo");
        PlainIdentity identityD = new PlainIdentity("Alicia", "Smyth");
        PlainIdentity identityE = new PlainIdentity("Erin", "Bar");
        PlainIdentity identityF = new PlainIdentity("Frank", "Baz");
        PlainIdentity identityG = new PlainIdentity("Álice", "Smyth");

        BankAccount A = new BankAccount(BigInteger.valueOf(0), identityA);
        BankAccount B = new BankAccount(BigInteger.valueOf(1), identityB);
        BankAccount C = new BankAccount(BigInteger.valueOf(2), identityC);
        BankAccount D = new BankAccount(BigInteger.valueOf(3), identityD);
        BankAccount E = new BankAccount(BigInteger.valueOf(4), identityE);
        BankAccount F = new BankAccount(BigInteger.valueOf(5), identityF);
        BankAccount G = new BankAccount(BigInteger.valueOf(6), identityG);

        A.addOutNeighbour(B);
        B.addInNeighbour(A);

        B.addOutNeighbour(C);
        C.addInNeighbour(B);

        C.addOutNeighbour(D);
        D.addInNeighbour(C);

        D.addOutNeighbour(E);
        E.addInNeighbour(D);

        E.addOutNeighbour(F);
        F.addInNeighbour(E);

        F.addOutNeighbour(G);
        G.addInNeighbour(F);

        return List.of(A, B, C, D, E, F, G);
    }

    /**
     * Medium basic network for testing.
     * @return Transaction network.
     */
    private static List<BankAccount> mediumTopo() {
        PlainIdentity identityA = new PlainIdentity("Alice", "Smith");
        PlainIdentity identityB = new PlainIdentity("Bob", "Young");
        PlainIdentity identityC = new PlainIdentity("Charlie", "Foo");
        PlainIdentity identityD = new PlainIdentity("Alicia", "Smyth");
        PlainIdentity identityE = new PlainIdentity("Erin", "Bar");
        PlainIdentity identityF = new PlainIdentity("Frank", "Baz");
        PlainIdentity identityG = new PlainIdentity("Grega", "Bazz");
        PlainIdentity identityH = new PlainIdentity("Álice", "Smyth");
        PlainIdentity identityI = new PlainIdentity("Álice", "Smyth");
        PlainIdentity identityJ = new PlainIdentity("Álice", "Smyth");
        PlainIdentity identityK = new PlainIdentity("Karen", "Bazzz");
        PlainIdentity identityL = new PlainIdentity("Luke", "Bazzzz");
        PlainIdentity identityM = new PlainIdentity("Maria", "Bazzzzz");
        PlainIdentity identityN = new PlainIdentity("Álice", "Smyth");

        BankAccount A = new BankAccount(BigInteger.valueOf(0), identityA);
        BankAccount B = new BankAccount(BigInteger.valueOf(1), identityB);
        BankAccount C = new BankAccount(BigInteger.valueOf(2), identityC);
        BankAccount D = new BankAccount(BigInteger.valueOf(3), identityD);
        BankAccount E = new BankAccount(BigInteger.valueOf(4), identityE);
        BankAccount F = new BankAccount(BigInteger.valueOf(5), identityF);
        BankAccount G = new BankAccount(BigInteger.valueOf(6), identityG);
        BankAccount H = new BankAccount(BigInteger.valueOf(7), identityH);
        BankAccount I = new BankAccount(BigInteger.valueOf(8), identityI);
        BankAccount J = new BankAccount(BigInteger.valueOf(9), identityJ);
        BankAccount K = new BankAccount(BigInteger.valueOf(10), identityK);
        BankAccount L = new BankAccount(BigInteger.valueOf(11), identityL);
        BankAccount M = new BankAccount(BigInteger.valueOf(12), identityM);
        BankAccount N = new BankAccount(BigInteger.valueOf(13), identityN);

        A.addOutNeighbour(B);
        B.addInNeighbour(A);

        B.addOutNeighbour(C);
        C.addInNeighbour(B);

        C.addOutNeighbour(D);
        D.addInNeighbour(C);

        D.addOutNeighbour(H);
        H.addInNeighbour(D);

        H.addOutNeighbour(N);
        N.addInNeighbour(H);

        B.addOutNeighbour(E);
        E.addInNeighbour(B);

        E.addOutNeighbour(F);
        F.addInNeighbour(E);

        F.addOutNeighbour(G);
        G.addInNeighbour(F);

        G.addOutNeighbour(H);
        H.addInNeighbour(G);

        F.addOutNeighbour(D);
        D.addInNeighbour(F);

        A.addOutNeighbour(I);
        I.addInNeighbour(A);

        I.addOutNeighbour(J);
        J.addInNeighbour(I);

        A.addOutNeighbour(K);
        K.addInNeighbour(A);

        K.addOutNeighbour(L);
        L.addInNeighbour(K);

        L.addOutNeighbour(M);
        M.addInNeighbour(L);

        M.addOutNeighbour(A);
        A.addInNeighbour(M);


        return List.of(A, B, C, D, E, F, G, H, I, J, K, L, M, N);
    }

    /**
     * Network used for accuracy evaluation.
     * @return Transaction network.
     */
    private static List<BankAccount> evaluationTopo() {
        PlainIdentity identityA = new PlainIdentity("Álice", "de Vrij");
        PlainIdentity identityB = new PlainIdentity("Álice", "de Vrij");
        PlainIdentity identityC = new PlainIdentity("Charlie", "Foo");
        PlainIdentity identityD = new PlainIdentity("David", "Bar");
        PlainIdentity identityE = new PlainIdentity("Alice", "Devry");
        PlainIdentity identityF = new PlainIdentity("Frank", "Baz");
        PlainIdentity identityG = new PlainIdentity("Alice", "de Vrij");
        PlainIdentity identityH = new PlainIdentity("Hendrick", "Bazz");
        PlainIdentity identityI = new PlainIdentity("Alin", "Devon");
        PlainIdentity identityJ = new PlainIdentity("John", "Smith");
        PlainIdentity identityK = new PlainIdentity("Karen", "Bazzz");
        PlainIdentity identityL = new PlainIdentity("Alice", "Vrij");
        PlainIdentity identityM = new PlainIdentity("Maria", "Bazzzzz");
        PlainIdentity identityN = new PlainIdentity("Nick", "Bazzzzzz");
        PlainIdentity identityO = new PlainIdentity("Olivia", "Oracle");

        BankAccount A = new BankAccount(BigInteger.valueOf(0), identityA);
        BankAccount B = new BankAccount(BigInteger.valueOf(1), identityB);
        BankAccount C = new BankAccount(BigInteger.valueOf(2), identityC);
        BankAccount D = new BankAccount(BigInteger.valueOf(3), identityD);
        BankAccount E = new BankAccount(BigInteger.valueOf(4), identityE);
        BankAccount F = new BankAccount(BigInteger.valueOf(5), identityF);
        BankAccount G = new BankAccount(BigInteger.valueOf(6), identityG);
        BankAccount H = new BankAccount(BigInteger.valueOf(7), identityH);
        BankAccount I = new BankAccount(BigInteger.valueOf(8), identityI);
        BankAccount J = new BankAccount(BigInteger.valueOf(9), identityJ);
        BankAccount K = new BankAccount(BigInteger.valueOf(10), identityK);
        BankAccount L = new BankAccount(BigInteger.valueOf(11), identityL);
        BankAccount M = new BankAccount(BigInteger.valueOf(12), identityM);
        BankAccount N = new BankAccount(BigInteger.valueOf(13), identityN);
        BankAccount O = new BankAccount(BigInteger.valueOf(14), identityO);

        A.addOutNeighbour(B);
        B.addInNeighbour(A);

        B.addOutNeighbour(C);
        C.addInNeighbour(B);

        C.addOutNeighbour(D);
        D.addInNeighbour(C);

        D.addOutNeighbour(E);
        E.addInNeighbour(D);

        E.addOutNeighbour(F);
        F.addInNeighbour(E);

        F.addOutNeighbour(G);
        G.addInNeighbour(F);

        B.addOutNeighbour(H);
        H.addInNeighbour(B);

        H.addOutNeighbour(I);
        I.addInNeighbour(H);

        I.addOutNeighbour(J);
        J.addInNeighbour(I);

        J.addOutNeighbour(E);
        E.addInNeighbour(J);

        A.addOutNeighbour(K);
        K.addInNeighbour(A);

        K.addOutNeighbour(L);
        L.addInNeighbour(K);

        A.addOutNeighbour(M);
        M.addInNeighbour(A);

        M.addOutNeighbour(N);
        N.addInNeighbour(M);

        N.addOutNeighbour(O);
        O.addInNeighbour(N);

        O.addOutNeighbour(A);
        A.addInNeighbour(O);

        return List.of(A, B, C, D, E, F, G, H, I, J, K, L, M, N, O);
    }
}