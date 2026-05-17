package uz.swe.capture;

import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ConcurrentLinkedDeque;

public final class PacketDedupCache {

    private final int maxEntries;
    private final ConcurrentHashMap<Long, Boolean> seen = new ConcurrentHashMap<>();
    private final ConcurrentLinkedDeque<Long> order = new ConcurrentLinkedDeque<>();

    public PacketDedupCache(int maxEntries) {
        this.maxEntries = Math.max(1, maxEntries);
    }

    public boolean shouldAccept(long hash) {
        if (seen.putIfAbsent(hash, Boolean.TRUE) != null) {
            return false;
        }
        order.addLast(hash);
        trim();
        return true;
    }

    private void trim() {
        while (seen.size() > maxEntries) {
            Long oldest = order.pollFirst();
            if (oldest == null) return;
            seen.remove(oldest);
        }
    }
}

