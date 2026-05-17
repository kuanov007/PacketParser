package uz.swe.capture;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.pcap4j.core.*;
import org.pcap4j.packet.*;
import org.pcap4j.packet.namednumber.DataLinkType;
import uz.swe.parser.HexDump;
import uz.swe.parser.SniffedPacketParser;
import uz.swe.config.SnifferConfig;
import uz.swe.model.dto.SniffedPacket;

import java.time.Instant;
import java.time.ZoneId;
import java.time.format.DateTimeFormatter;
import java.util.List;
import java.util.Optional;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;

public class PacketCaptureService {

    private static final Logger log =
            LoggerFactory.getLogger(PacketCaptureService.class);

    private final SniffedPacketParser parser =
            new SniffedPacketParser();

    private final String bpfFilter;
    private final List<String> interfaceAllowList;
    private final SnifferConfig.LogMode logMode;
    private final PacketDedupCache dedup;
    private final PacketStats stats = new PacketStats();

    private final String pcapOutPath;

    private final ExecutorService captureExecutor =
            Executors.newCachedThreadPool();
    private final ExecutorService processingExecutor =
            Executors.newFixedThreadPool(8);

    private final ScheduledExecutorService statsExecutor =
            Executors.newSingleThreadScheduledExecutor();

    private static final DateTimeFormatter TS_FMT =
            DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss.SSS").withZone(ZoneId.systemDefault());

    public PacketCaptureService() {
        this(null, null);
    }
    public PacketCaptureService(String bpfFilter) {
        this(bpfFilter, null);
    }

    public PacketCaptureService(String bpfFilter, List<String> interfaceAllowList) {
        this(bpfFilter, interfaceAllowList, SnifferConfig.LogMode.ALL, 0);
    }

    public PacketCaptureService(String bpfFilter, List<String> interfaceAllowList, SnifferConfig.LogMode logMode, long dedupMs) {
        this(bpfFilter, interfaceAllowList, logMode, dedupMs, null);
    }

    public PacketCaptureService(String bpfFilter, List<String> interfaceAllowList, SnifferConfig.LogMode logMode, long dedupMs, String pcapOutPath) {
        this.bpfFilter = (bpfFilter == null || bpfFilter.isBlank()) ? "tcp or udp" : bpfFilter.trim();
        this.interfaceAllowList = interfaceAllowList;
        this.logMode = (logMode == null) ? SnifferConfig.LogMode.HTTP_ONLY : logMode;
        this.dedup = new PacketDedupCache(1000);
        this.pcapOutPath = pcapOutPath;
    }

    public void start() throws Exception {

        List<PcapNetworkInterface> interfaces =
                Pcaps.findAllDevs();

        log.info("Available interfaces:");

        for (PcapNetworkInterface nif : interfaces) {
            log.info("{} -> {}", nif.getName(), nif.getDescription());
        }

        startStatsTicker();

        for (PcapNetworkInterface nif : interfaces) {

            String name = nif.getName();

            if (!isAllowedInterface(name)) {
                continue;
            }

            captureExecutor.submit(() -> {
                try {
                    startCapture(nif);
                } catch (Exception e) {
                    log.warn("Capture failed on interface: {}", nif.getName(), e);
                    System.err.println("Capture failed on interface: " + nif.getName() + " error=" + e);
                }
            });
        }
    }

    private void startCapture(PcapNetworkInterface nif)
            throws Exception {

        PcapHandle handle = nif.openLive(
                65536,
                PcapNetworkInterface.PromiscuousMode.PROMISCUOUS,
                10
        );

        log.info("Capturing on interface: {}", nif.getName());

        final DataLinkType dlt = handle.getDlt();
        log.info("Interface {} DLT: {}", nif.getName(), dlt);

        if (bpfFilter != null && !bpfFilter.isBlank()) {
            try {
                handle.setFilter(bpfFilter, BpfProgram.BpfCompileMode.OPTIMIZE);
                log.info("Interface {} BPF: {}", nif.getName(), bpfFilter);
            } catch (PcapNativeException | NotOpenException e) {
                log.warn("Failed to apply BPF filter on iface={} filter={}", nif.getName(), bpfFilter, e);
            }
        }

        final PcapDumper dumper;
        PcapDumper dumper1;
        if (pcapOutPath != null && !pcapOutPath.isBlank()) {
            try {
                dumper1 = handle.dumpOpen(pcapOutPath);
                log.info("PCAP export enabled: {}", pcapOutPath);
            } catch (Exception e) {
                log.warn("Failed to enable PCAP export path={}", pcapOutPath, e);
                dumper1 = null;
            }
        } else {
            dumper1 = null;
        }

        dumper = dumper1;
        PacketListener listener = packet -> {
            long tsMillis = 0L;
            try {
                java.sql.Timestamp ts = handle.getTimestamp();
                if (ts != null) {
                    tsMillis = ts.getTime();
                }
            } catch (Exception ignored) {
            }

            if (dumper != null) {
                try {
                    java.sql.Timestamp ts = new java.sql.Timestamp(tsMillis);
                    dumper.dump(packet, ts);
                } catch (Exception ignored) {
                }
            }

            final long finalTsMillis = tsMillis;
            processingExecutor.submit(() -> processPacket(packet, nif.getName(), dlt, finalTsMillis));
        };

        handle.loop(-1, listener);
    }

    private void processPacket(Packet packet, String iface, DataLinkType dlt, long timestampMillis) {

        try {

            Optional<SniffedPacket> parsed =
                    parser.parse(packet, iface, dlt, timestampMillis);

            if (parsed.isEmpty()) {
                return;
            }

            SniffedPacket p = parsed.get();
            stats.onPacket(p.srcIp(), p.protocol());

            var http = p.http();
            var dns = p.dns();
            var icmp = p.icmp();

            if (logMode == SnifferConfig.LogMode.HTTP_ONLY && http == null) {
                return;
            }

            long h = packetHash(p);
            if (!dedup.shouldAccept(h)) {
                return;
            }

            String capTs = formatTs(p.timestampMillis());

            if (http != null) {
                log.debug(
                        "ts={} iface={} {}:{} -> {}:{} proto={} http=\"{}\"",
                        capTs, p.iface(), p.srcIp(), p.srcPort(), p.dstIp(), p.dstPort(), p.protocol(),
                        http.toLogString()
                );
                return;
            }

            if (dns != null) {
                log.debug(
                        "ts={} iface={} {}:{} -> {}:{} proto={} dns=\"{} id={} qname={} qtype={} rcode={}\"",
                        capTs, p.iface(), p.srcIp(), p.srcPort(), p.dstIp(), p.dstPort(), p.protocol(),
                        dns.response() ? "response" : "query",
                        dns.id(), dns.qname(), dns.qtype(), dns.rcode()
                );
                return;
            }

            if (icmp != null) {
                log.debug(
                        "ts={} iface={} {} -> {} proto={} icmp=\"{} type={} code={}\"",
                        capTs, p.iface(), p.srcIp(), p.dstIp(), p.protocol(),
                        icmp.kind(), icmp.type(), icmp.code()
                );
                return;
            }

            if (p.transportPayload() != null && p.transportPayload().length > 0 && p.protocol().toUpperCase().startsWith("TCP")) {
                String dump = HexDump.dump(p.transportPayload(), 64);
                log.debug(
                        "ts={} iface={} {}:{} -> {}:{} proto={} payload=\n{}",
                        capTs, p.iface(), p.srcIp(), p.srcPort(), p.dstIp(), p.dstPort(), p.protocol(), dump
                );
                return;
            }

            log.debug(
                    "ts={} iface={} {}:{} -> {}:{} proto={}",
                    capTs, p.iface(), p.srcIp(), p.srcPort(), p.dstIp(), p.dstPort(), p.protocol()
            );

        } catch (Exception e) {
            log.debug("Failed to parse packet on iface={}", iface, e);
        }
    }

    private boolean isSupportedInterface(String name) {
        if (name == null || name.isBlank()) {
            return false;
        }

        String n = name.toLowerCase();
        if (isPseudoInterface(n)) {
            return false;
        }

        return n.equals("lo")
                || n.startsWith("wl")
                || n.startsWith("wlp")
                || n.startsWith("en")
                || n.startsWith("eth");
    }

    private boolean isAllowedInterface(String name) {
        if (name == null || name.isBlank()) {
            return false;
        }
        if (interfaceAllowList != null && !interfaceAllowList.isEmpty()) {
            for (String allowed : interfaceAllowList) {
                if (name.equals(allowed)) {
                    return true;
                }
            }
            return false;
        }
        return isSupportedInterface(name);
    }

    private static boolean isPseudoInterface(String nameLower) {
        if (nameLower == null) return true;
        return nameLower.equals("any")
                || nameLower.equals("nflog")
                || nameLower.equals("nfqueue")
                || nameLower.equals("bluetooth-monitor")
                || nameLower.equals("dbus-system")
                || nameLower.equals("dbus-session")
                || nameLower.contains("bluetooth")
                || nameLower.contains("dbus");
    }

    private static String formatTs(long millis) {
        if (millis <= 0L) return "?";
        return TS_FMT.format(Instant.ofEpochMilli(millis));
    }

    private static long packetHash(SniffedPacket p) {
        long h = 1469598103934665603L;
        h = fnv(h, p.srcIp());
        h = fnv(h, p.dstIp());
        h = fnv(h, p.protocol());
        h = fnv(h, p.srcPort());
        h = fnv(h, p.dstPort());
        h = fnv(h, p.timestampMillis());
        return h;
    }

    private static long fnv(long h, String s) {
        if (s == null) return h;
        for (int i = 0; i < s.length(); i++) {
            h ^= s.charAt(i);
            h *= 1099511628211L;
        }
        return h;
    }

    private static long fnv(long h, int v) {
        h ^= (v & 0xFF);
        h *= 1099511628211L;
        h ^= ((v >>> 8) & 0xFF);
        h *= 1099511628211L;
        h ^= ((v >>> 16) & 0xFF);
        h *= 1099511628211L;
        h ^= ((v >>> 24) & 0xFF);
        h *= 1099511628211L;
        return h;
    }

    private static long fnv(long h, long v) {
        for (int i = 0; i < 8; i++) {
            h ^= (v & 0xFF);
            h *= 1099511628211L;
            v >>>= 8;
        }
        return h;
    }

    private void startStatsTicker() {
        final long[] prevTotal = {0L};
        final long[] prevAt = {System.currentTimeMillis()};
        statsExecutor.scheduleAtFixedRate(() -> {
            try {
                long now = System.currentTimeMillis();
                long elapsed = now - prevAt[0];
                PacketStats.Snapshot snap = stats.snapshotAndFormat(elapsed, prevTotal[0]);
                prevTotal[0] = snap.totalPackets();
                prevAt[0] = now;
                log.info(snap.format());
            } catch (Exception e) {
                log.debug("Stats ticker failed", e);
            }
        }, 10, 10, TimeUnit.SECONDS);
    }
}
