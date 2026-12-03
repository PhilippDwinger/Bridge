"""Merkle tree of the network log (RFC 6962 §2.1; verification as RFC 9162 §2.1.4; docs/06 §5) - what a client needs to
check the join anchor of a link (docs/06 §7): leaf hashes, roots and consistency proofs. Same as ``bridge_core::merkle``
(test vectors ``merkle``)."""

from .crypto import sha256

MAX_TREE_SIZE = 1 << 32
MAX_PROOF_HASHES = 64


def leaf_hash(data: bytes) -> bytes:
    """SHA-256(0x00 ‖ data)."""
    return sha256(b"\x00" + bytes(data))


def node_hash(left: bytes, right: bytes) -> bytes:
    """SHA-256(0x01 ‖ left ‖ right)."""
    return sha256(b"\x01" + left + right)


def empty_root() -> bytes:
    return sha256(b"")


def root(leaves) -> bytes:
    """Merkle Tree Hash over leaf hashes, without recursion: complete subtrees are merged on a stack, then folded from
    the right."""
    stack = []
    for leaf in leaves:
        height, value = 0, leaf
        while stack and stack[-1][0] == height:
            value = node_hash(stack.pop()[1], value)
            height += 1
        stack.append((height, value))
    if not stack:
        return empty_root()
    value = stack[-1][1]
    for _, left in reversed(stack[:-1]):
        value = node_hash(left, value)
    return value


def verify_consistency(m, n, root_m: bytes, root_n: bytes, proof) -> bool:
    """The tree of size ``m`` with root ``root_m`` is a prefix of the tree of size ``n`` with root ``root_n``. Never
    raises: every malformed input is simply not valid."""
    if (not isinstance(m, int) or not isinstance(n, int) or isinstance(m, bool) or isinstance(n, bool) or m < 0
            or m > n or n > MAX_TREE_SIZE or len(proof) > MAX_PROOF_HASHES):
        return False
    if m == n:
        return len(proof) == 0 and root_m == root_n
    if m == 0:
        return len(proof) == 0 and root_m == empty_root()
    path = ([root_m] if m & (m - 1) == 0 else []) + list(proof)
    if not path:
        return False
    fnode, snode = m - 1, n - 1
    while fnode & 1:
        fnode >>= 1
        snode >>= 1
    first_root = second_root = path[0]
    for value in path[1:]:
        if snode == 0:
            return False
        if fnode & 1 or fnode == snode:
            first_root = node_hash(value, first_root)
            second_root = node_hash(value, second_root)
            while not fnode & 1 and fnode != 0:
                fnode >>= 1
                snode >>= 1
        else:
            second_root = node_hash(second_root, value)
        fnode >>= 1
        snode >>= 1
    return first_root == root_m and second_root == root_n and snode == 0
