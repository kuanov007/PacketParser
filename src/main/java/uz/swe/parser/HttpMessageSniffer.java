package uz.swe.parser;

import uz.swe.model.dto.HttpInfo;

import java.nio.charset.StandardCharsets;

public final class HttpMessageSniffer {

    private HttpMessageSniffer() {}

    public static HttpInfo sniff(byte[] payload) {
        if (payload == null || payload.length < 14) {
            return null;
        }

        int b0 = payload[0] & 0xFF;
        int b1 = payload[1] & 0xFF;
        if (b0 == 0x16 && b1 == 0x03) {
            return null;
        }

        int limit = Math.min(payload.length, 4096);
        String s = new String(payload, 0, limit, StandardCharsets.US_ASCII);

        int lineEnd = s.indexOf("\r\n");
        if (lineEnd <= 0) {
            return null;
        }

        String startLine = s.substring(0, lineEnd).trim();

        if (startLine.startsWith("GET ")
                || startLine.startsWith("POST ")
                || startLine.startsWith("PUT ")
                || startLine.startsWith("DELETE ")
                || startLine.startsWith("PATCH ")
                || startLine.startsWith("HEAD ")
                || startLine.startsWith("OPTIONS ")) {
            String[] parts = startLine.split(" ", 3);
            String method = parts.length >= 1 ? parts[0] : null;
            String path = parts.length >= 2 ? parts[1] : null;
            String host = headerValue(s, "Host");
            String contentType = headerValue(s, "Content-Type");
            Long contentLength = parseLong(headerValue(s, "Content-Length"));
            return new HttpInfo(true, method, path, host, null, null, contentType, contentLength);
        }

        if (startLine.startsWith("HTTP/1.")) {
            String[] parts = startLine.split(" ", 3);
            Integer code = null;
            if (parts.length >= 2) {
                try {
                    code = Integer.parseInt(parts[1].trim());
                } catch (Exception ignored) {
                }
            }
            String reason = (parts.length >= 3) ? parts[2].trim() : null;
            String contentType = headerValue(s, "Content-Type");
            Long contentLength = parseLong(headerValue(s, "Content-Length"));
            return new HttpInfo(false, null, null, null, code, reason, contentType, contentLength);
        }

        return null;
    }

    private static String headerValue(String http, String headerName) {
        String needle = "\r\n" + headerName + ":";
        int idx = http.indexOf(needle);
        if (idx < 0) {
            needle = headerName + ":";
            if (!http.startsWith(needle)) {
                return null;
            }
            idx = -2;
        }

        int start = idx + 2 + headerName.length() + 1;
        while (start < http.length() && http.charAt(start) == ' ') {
            start++;
        }
        int end = http.indexOf("\r\n", start);
        if (end < 0) {
            end = http.length();
        }
        String v = http.substring(start, end).trim();
        return v.isEmpty() ? null : v;
    }

    private static Long parseLong(String s) {
        if (s == null) return null;
        try {
            return Long.parseLong(s.trim());
        } catch (Exception ignored) {
            return null;
        }
    }
}
