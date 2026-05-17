package uz.swe.capture;

import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.LongAdder;

public final class PacketStats {

    private final LongAdder total = new LongAdder();
    private final LongAdder tcp = new LongAdder();
    private final LongAdder udp = new LongAdder();
    private final LongAdder icmp = new LongAdder();
    private final LongAdder other = new LongAdder();

    private final ConcurrentHashMap<String, LongAdder> srcCounts = new ConcurrentHashMap<>();

    public void onPacket(String srcIp, String protocol) {
        total.increment();
        if (srcIp != null) {
            srcCounts.computeIfAbsent(srcIp, k -> new LongAdder()).increment();
        }
        if (protocol == null) {
            other.increment();
            return;
        }
        String p = protocol.toUpperCase();
        if (p.startsWith("TCP")) tcp.increment();
        else if (p.startsWith("UDP")) udp.increment();
        else if (p.contains("ICMP")) icmp.increment();
        else other.increment();
    }

    public Snapshot snapshotAndFormat(long elapsedMillis, long previousTotal) {
        long nowTotal = total.sum();
        long delta = nowTotal - previousTotal;
        double seconds = Math.max(0.001d, elapsedMillis / 1000.0d);
        double pps = delta / seconds;

        long tcpN = tcp.sum();
        long udpN = udp.sum();
        long icmpN = icmp.sum();
        long otherN = other.sum();

        List<TopIp> top = top5();
        return new Snapshot(nowTotal, pps, top, tcpN, udpN, icmpN, otherN);
    }

    private List<TopIp> top5() {
        Map<String, Long> copy = new HashMap<>();
        for (Map.Entry<String, LongAdder> e : srcCounts.entrySet()) {
            copy.put(e.getKey(), e.getValue().sum());
        }
        List<Map.Entry<String, Long>> list = new ArrayList<>(copy.entrySet());
        list.sort((a, b) -> Long.compare(b.getValue(), a.getValue()));
        List<TopIp> out = new ArrayList<>(5);
        for (int i = 0; i < Math.min(5, list.size()); i++) {
            out.add(new TopIp(list.get(i).getKey(), list.get(i).getValue()));
        }
        return out;
    }

    public record TopIp(String ip, long count) {}

    public record Snapshot(
            long totalPackets,
            double packetsPerSecond,
            List<TopIp> top5SrcIps,
            long tcp,
            long udp,
            long icmp,
            long other
    ) {
        public String format() {
            long sum = Math.max(1, tcp + udp + icmp + other);
            String top = top5SrcIps.stream()
                    .sorted(Comparator.comparingLong(TopIp::count).reversed())
                    .map(t -> t.ip() + "(" + t.count() + ")")
                    .reduce((a, b) -> a + ", " + b)
                    .orElse("-");
            return String.format(
                    "stats total=%d pps=%.1f topSrc=[%s] proto=tcp=%d(%.0f%%) udp=%d(%.0f%%) icmp=%d(%.0f%%) other=%d(%.0f%%)",
                    totalPackets,
                    packetsPerSecond,
                    top,
                    tcp, (tcp * 100.0d / sum),
                    udp, (udp * 100.0d / sum),
                    icmp, (icmp * 100.0d / sum),
                    other, (other * 100.0d / sum)
            );
        }
    }
}

