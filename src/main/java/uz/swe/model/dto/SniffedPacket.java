package uz.swe.model.dto;

public record SniffedPacket(
        long timestampMillis,
        String iface,
        String srcIp,
        int srcPort,
        String dstIp,
        int dstPort,
        String protocol,
        HttpInfo http,
        DnsInfo dns,
        IcmpInfo icmp,
        byte[] transportPayload
) {}

