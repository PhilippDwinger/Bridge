package net.bridge4;

/** A join anchor (docs/06 §7): {@code size} entries (1 to 2^32) and the Merkle {@code root} (32 bytes) of the first ones. */
public final class LogAnchor {
    public final long size;
    public final byte[] root;

    public LogAnchor(long size, byte[] root) {
        this.size = size;
        this.root = root.clone();
    }

    /** {@code <size>.<root>}: decimal without leading zeros, canonical Base64url of 32 bytes - one spelling only. */
    public static LogAnchor parse(String text) throws BridgeException {
        int dot = text.indexOf('.');
        String size = dot < 0 ? "" : text.substring(0, dot);
        if (!size.matches("[1-9][0-9]{0,9}") || Long.parseLong(size) > Merkle.MAX_TREE_SIZE) {
            throw BridgeException.format("join link: head must be <size>.<root>");
        }
        return new LogAnchor(Long.parseLong(size), Enc.b64Fixed(text.substring(dot + 1), "join link: head root", 32));
    }

    @Override
    public String toString() {
        return size + "." + Enc.b64(root);
    }
}
