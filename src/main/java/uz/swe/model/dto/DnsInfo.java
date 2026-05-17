package uz.swe.model.dto;

public record DnsInfo(
        boolean response,
        int id,
        String qname,
        String qtype,
        int rcode
) {}

