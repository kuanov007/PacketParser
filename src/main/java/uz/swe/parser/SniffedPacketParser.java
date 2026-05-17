package uz.swe.parser;

import org.pcap4j.packet.*;
import org.pcap4j.packet.namednumber.DataLinkType;
import org.pcap4j.packet.namednumber.IpNumber;
import uz.swe.model.dto.DnsInfo;
import uz.swe.model.dto.HttpInfo;
import uz.swe.model.dto.IcmpInfo;
import uz.swe.model.dto.SniffedPacket;

import java.util.Optional;

public class SniffedPacketParser {

    private static final int DLT_LINUX_SLL = 113;
    private static final int DLT_LINUX_SLL2 = 276;

    public Optional<SniffedPacket> parse(Packet packet, String iface, DataLinkType dlt, long timestampMillis) {
        if (packet == null) {
            return Optional.empty();
        }

        Packet decoded = decodeLinkLayerIfNeeded(packet, dlt);

        IpV4Packet v4 = decoded.get(IpV4Packet.class);
        if (v4 != null) {
            return parseIpv4(decoded, iface, v4, timestampMillis);
        }

        IpV6Packet v6 = decoded.get(IpV6Packet.class);
        if (v6 != null) {
            return parseIpv6(decoded, iface, v6, timestampMillis);
        }

        return Optional.empty();
    }

    private Optional<SniffedPacket> parseIpv4(Packet decoded, String iface, IpV4Packet ip, long timestampMillis) {
        String srcIp = ip.getHeader().getSrcAddr().getHostAddress();
        String dstIp = ip.getHeader().getDstAddr().getHostAddress();

        if (decoded.contains(TcpPacket.class)) {
            TcpPacket tcp = decoded.get(TcpPacket.class);
            int srcPort = tcp.getHeader().getSrcPort().valueAsInt();
            int dstPort = tcp.getHeader().getDstPort().valueAsInt();
            HttpInfo http = sniffHttp(tcp);
            byte[] payload = transportPayload(tcp);
            return Optional.of(new SniffedPacket(timestampMillis, iface, srcIp, srcPort, dstIp, dstPort, "TCP", http, null, null, payload));
        }

        if (decoded.contains(UdpPacket.class)) {
            UdpPacket udp = decoded.get(UdpPacket.class);
            int srcPort = udp.getHeader().getSrcPort().valueAsInt();
            int dstPort = udp.getHeader().getDstPort().valueAsInt();
            DnsInfo dns = sniffDns(udp);
            byte[] payload = transportPayload(udp);
            return Optional.of(new SniffedPacket(timestampMillis, iface, srcIp, srcPort, dstIp, dstPort, "UDP", null, dns, null, payload));
        }

        IpNumber proto = ip.getHeader().getProtocol();
        IcmpInfo icmp = sniffIcmpV4(decoded);
        return Optional.of(new SniffedPacket(timestampMillis, iface, srcIp, 0, dstIp, 0, proto != null ? proto.name() : "IPv4", null, null, icmp, null));
    }

    private Optional<SniffedPacket> parseIpv6(Packet decoded, String iface, IpV6Packet ip, long timestampMillis) {
        String srcIp = ip.getHeader().getSrcAddr().getHostAddress();
        String dstIp = ip.getHeader().getDstAddr().getHostAddress();

        if (decoded.contains(TcpPacket.class)) {
            TcpPacket tcp = decoded.get(TcpPacket.class);
            int srcPort = tcp.getHeader().getSrcPort().valueAsInt();
            int dstPort = tcp.getHeader().getDstPort().valueAsInt();
            HttpInfo http = sniffHttp(tcp);
            byte[] payload = transportPayload(tcp);
            return Optional.of(new SniffedPacket(timestampMillis, iface, srcIp, srcPort, dstIp, dstPort, "TCP6", http, null, null, payload));
        }

        if (decoded.contains(UdpPacket.class)) {
            UdpPacket udp = decoded.get(UdpPacket.class);
            int srcPort = udp.getHeader().getSrcPort().valueAsInt();
            int dstPort = udp.getHeader().getDstPort().valueAsInt();
            DnsInfo dns = sniffDns(udp);
            byte[] payload = transportPayload(udp);
            return Optional.of(new SniffedPacket(timestampMillis, iface, srcIp, srcPort, dstIp, dstPort, "UDP6", null, dns, null, payload));
        }

        IcmpInfo icmp = sniffIcmpV6(decoded);
        return Optional.of(new SniffedPacket(timestampMillis, iface, srcIp, 0, dstIp, 0, "IPv6", null, null, icmp, null));
    }

    private Packet decodeLinkLayerIfNeeded(Packet packet, DataLinkType dlt) {
        if (!(packet instanceof UnknownPacket) || dlt == null) {
            return packet;
        }

        byte[] raw = packet.getRawData();
        if (raw == null || raw.length == 0) {
            return packet;
        }

        try {
            int v = dlt.value();
            if (v == DLT_LINUX_SLL) {
                return LinuxSllPacket.newPacket(raw, 0, raw.length);
            }
            if (v == DLT_LINUX_SLL2) {
                return decodeLinuxSll2Reflective(raw);
            }
        } catch (Exception ignored) {
        }

        return packet;
    }

    private HttpInfo sniffHttp(TcpPacket tcp) {
        if (tcp == null || tcp.getPayload() == null) {
            return null;
        }
        try {
            byte[] payload = tcp.getPayload().getRawData();
            return HttpMessageSniffer.sniff(payload);
        } catch (Exception ignored) {
            return null;
        }
    }

    private DnsInfo sniffDns(UdpPacket udp) {
        if (udp == null || udp.getPayload() == null) return null;
        try {
            Class<?> dnsCls = Class.forName("org.pcap4j.packet.DnsPacket");
            Packet dns = udp.getPayload();
            if (!dnsCls.isInstance(dns)) {
                return null;
            }
            Object header = dnsCls.getMethod("getHeader").invoke(dns);
            boolean response = (boolean) header.getClass().getMethod("isResponse").invoke(header);
            Object idObj = header.getClass().getMethod("getId").invoke(header);
            int id = (idObj instanceof Number n) ? n.intValue() : 0;

            int rcode = 0;
            Object rcodeObj = header.getClass().getMethod("getRcode").invoke(header);
            if (rcodeObj instanceof Number n) {
                rcode = n.intValue();
            } else if (rcodeObj != null) {
                try {
                    Object v = rcodeObj.getClass().getMethod("value").invoke(rcodeObj);
                    if (v instanceof Number n2) rcode = n2.intValue();
                } catch (Exception ignored) {
                }
            }

            String qname = null;
            String qtype = null;
            Object qds = header.getClass().getMethod("getQuestions").invoke(header);
            if (qds instanceof java.util.List<?> list && !list.isEmpty()) {
                Object q = list.get(0);
                Object name = q.getClass().getMethod("getQName").invoke(q);
                Object type = q.getClass().getMethod("getQType").invoke(q);
                if (name != null) qname = name.toString();
                if (type != null) qtype = type.toString();
            }

            return new DnsInfo(response, id, qname, qtype, rcode);
        } catch (Exception ignored) {
            return null;
        }
    }

    private IcmpInfo sniffIcmpV4(Packet decoded) {
        try {
            IcmpV4CommonPacket icmp = decoded.get(IcmpV4CommonPacket.class);
            if (icmp == null) return null;
            int type = icmp.getHeader().getType().value() & 0xFF;
            int code = icmp.getHeader().getCode().value() & 0xFF;
            String kind = icmp.getHeader().getType().name();
            return new IcmpInfo(type, code, kind);
        } catch (Exception ignored) {
            return null;
        }
    }

    private IcmpInfo sniffIcmpV6(Packet decoded) {
        try {
            IcmpV6CommonPacket icmp = decoded.get(IcmpV6CommonPacket.class);
            if (icmp == null) return null;
            int type = icmp.getHeader().getType().value() & 0xFF;
            int code = icmp.getHeader().getCode().value() & 0xFF;
            String kind = icmp.getHeader().getType().name();
            return new IcmpInfo(type, code, kind);
        } catch (Exception ignored) {
            return null;
        }
    }

    private static byte[] transportPayload(TcpPacket tcp) {
        try {
            return (tcp != null && tcp.getPayload() != null) ? tcp.getPayload().getRawData() : null;
        } catch (Exception ignored) {
            return null;
        }
    }

    private static byte[] transportPayload(UdpPacket udp) {
        try {
            return (udp != null && udp.getPayload() != null) ? udp.getPayload().getRawData() : null;
        } catch (Exception ignored) {
            return null;
        }
    }

    private Packet decodeLinuxSll2Reflective(byte[] raw) {
        try {
            Class<?> cls = Class.forName("org.pcap4j.packet.LinuxSll2Packet");
            return (Packet) cls
                    .getMethod("newPacket", byte[].class, int.class, int.class)
                    .invoke(null, raw, 0, raw.length);
        } catch (Exception ignored) {
            return new UnknownPacket.Builder().rawData(raw).build();
        }
    }
}
