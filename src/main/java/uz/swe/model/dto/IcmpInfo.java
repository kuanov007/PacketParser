package uz.swe.model.dto;

public record IcmpInfo(
        int type,
        int code,
        String kind
) {}

