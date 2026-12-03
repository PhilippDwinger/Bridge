package net.bridge4;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

/**
 * Merkle tree of the network log (RFC 6962 §2.1; verification as RFC 9162 §2.1.4; docs/06 §5) - what a client needs to
 * check the join anchor of a link (docs/06 §7): leaf hashes, roots and consistency proofs. Same as
 * {@code bridge_core::merkle} (test vectors {@code merkle}).
 */
public final class Merkle {
    public static final long MAX_TREE_SIZE = 1L << 32;
    public static final int MAX_PROOF_HASHES = 64;

    private Merkle() {
    }

    /** SHA-256(0x00 ‖ data). */
    public static byte[] leafHash(byte[] data) {
        return Crypto.sha256(Enc.concat(new byte[] {0}, data));
    }

    /** SHA-256(0x01 ‖ left ‖ right). */
    public static byte[] nodeHash(byte[] left, byte[] right) {
        return Crypto.sha256(Enc.concat(new byte[] {1}, left, right));
    }

    public static byte[] emptyRoot() {
        return Crypto.sha256(new byte[0]);
    }

    /** Merkle Tree Hash over leaf hashes, without recursion (complete subtrees merged on a stack, folded from the right). */
    public static byte[] root(List<byte[]> leaves) {
        List<Integer> heights = new ArrayList<>();
        List<byte[]> hashes = new ArrayList<>();
        for (byte[] leaf : leaves) {
            int height = 0;
            byte[] value = leaf;
            while (!heights.isEmpty() && heights.get(heights.size() - 1) == height) {
                heights.remove(heights.size() - 1);
                value = nodeHash(hashes.remove(hashes.size() - 1), value);
                height++;
            }
            heights.add(height);
            hashes.add(value);
        }
        if (hashes.isEmpty()) return emptyRoot();
        byte[] value = hashes.get(hashes.size() - 1);
        for (int i = hashes.size() - 2; i >= 0; i--) value = nodeHash(hashes.get(i), value);
        return value;
    }

    /** The tree of size {@code m} with root {@code rootM} is a prefix of the tree of size {@code n} with root {@code rootN}. */
    public static boolean verifyConsistency(long m, long n, byte[] rootM, byte[] rootN, List<byte[]> proof) {
        if (m < 0 || m > n || n > MAX_TREE_SIZE || proof.size() > MAX_PROOF_HASHES) return false;
        if (m == n) return proof.isEmpty() && Arrays.equals(rootM, rootN);
        if (m == 0) return proof.isEmpty() && Arrays.equals(rootM, emptyRoot());
        List<byte[]> path = new ArrayList<>();
        if (Long.bitCount(m) == 1) path.add(rootM);
        path.addAll(proof);
        if (path.isEmpty()) return false;
        long fnode = m - 1, snode = n - 1;
        while ((fnode & 1) == 1) {
            fnode >>= 1;
            snode >>= 1;
        }
        byte[] firstRoot = path.get(0), secondRoot = path.get(0);
        for (byte[] value : path.subList(1, path.size())) {
            if (snode == 0) return false;
            if ((fnode & 1) == 1 || fnode == snode) {
                firstRoot = nodeHash(value, firstRoot);
                secondRoot = nodeHash(value, secondRoot);
                while ((fnode & 1) == 0 && fnode != 0) {
                    fnode >>= 1;
                    snode >>= 1;
                }
            } else {
                secondRoot = nodeHash(secondRoot, value);
            }
            fnode >>= 1;
            snode >>= 1;
        }
        return Arrays.equals(firstRoot, rootM) && Arrays.equals(secondRoot, rootN) && snode == 0;
    }
}
