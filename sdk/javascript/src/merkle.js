// Merkle tree of the network log (RFC 6962 §2.1; verification as RFC 9162 §2.1.4; docs/06 §5) - what a client needs to
// check the join anchor of a link (docs/06 §7): leaf hashes, roots and consistency proofs. Same as
// `bridge_core::merkle` (test vectors `merkle`). Sizes stay far below 2^53, so plain numbers are exact.

import { sha256 } from './crypto.js';
import { concat, equalBytes } from './encoding.js';

export const MAX_TREE_SIZE = 2 ** 32;
export const MAX_PROOF_HASHES = 64;

/** SHA-256(0x00 ‖ data). */
export const leafHash = (data) => sha256(concat(Uint8Array.of(0), data));
/** SHA-256(0x01 ‖ left ‖ right). */
export const nodeHash = (left, right) => sha256(concat(Uint8Array.of(1), left, right));
export const emptyRoot = () => sha256(new Uint8Array(0));

/** Merkle Tree Hash over leaf hashes, without recursion (complete subtrees merged on a stack, folded from the right). */
export function root(leaves) {
  const stack = [];
  for (const leaf of leaves) {
    let height = 0;
    let value = leaf;
    while (stack.length && stack[stack.length - 1][0] === height) {
      value = nodeHash(stack.pop()[1], value);
      height++;
    }
    stack.push([height, value]);
  }
  if (!stack.length) return emptyRoot();
  let value = stack[stack.length - 1][1];
  for (let i = stack.length - 2; i >= 0; i--) value = nodeHash(stack[i][1], value);
  return value;
}

/** The tree of size `m` with root `rootM` is a prefix of the tree of size `n` with root `rootN`. Never throws. */
export function verifyConsistency(m, n, rootM, rootN, proof) {
  if (!Number.isSafeInteger(m) || !Number.isSafeInteger(n) || m < 0 || m > n || n > MAX_TREE_SIZE
    || !Array.isArray(proof) || proof.length > MAX_PROOF_HASHES) return false;
  if (m === n) return proof.length === 0 && equalBytes(rootM, rootN);
  if (m === 0) return proof.length === 0 && equalBytes(rootM, emptyRoot());
  // Shifts on numbers would cut to 32 bits: halve with Math.floor instead.
  const isPowerOfTwo = (x) => {
    let power = 1;
    while (power < x) power *= 2;
    return power === x;
  };
  const path = (isPowerOfTwo(m) ? [rootM] : []).concat(proof);
  if (!path.length) return false;
  let fnode = m - 1;
  let snode = n - 1;
  const odd = (x) => x % 2 === 1;
  while (odd(fnode)) {
    fnode = Math.floor(fnode / 2);
    snode = Math.floor(snode / 2);
  }
  let firstRoot = path[0];
  let secondRoot = path[0];
  for (const value of path.slice(1)) {
    if (snode === 0) return false;
    if (odd(fnode) || fnode === snode) {
      firstRoot = nodeHash(value, firstRoot);
      secondRoot = nodeHash(value, secondRoot);
      while (!odd(fnode) && fnode !== 0) {
        fnode = Math.floor(fnode / 2);
        snode = Math.floor(snode / 2);
      }
    } else {
      secondRoot = nodeHash(secondRoot, value);
    }
    fnode = Math.floor(fnode / 2);
    snode = Math.floor(snode / 2);
  }
  return equalBytes(firstRoot, rootM) && equalBytes(secondRoot, rootN) && snode === 0;
}
