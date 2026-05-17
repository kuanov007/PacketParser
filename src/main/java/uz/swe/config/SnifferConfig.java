package uz.swe.config;

import java.io.InputStream;
import java.util.ArrayList;
import java.util.List;
import java.util.Properties;

public final class SnifferConfig {

    private SnifferConfig() {}

    public static Loaded load() {
        Properties p = new Properties();
        try (InputStream is = SnifferConfig.class.getClassLoader().getResourceAsStream("sniffer.properties")) {
            if (is != null) {
                p.load(is);
            }
        } catch (Exception ignored) {
        }

        String bpf = trimToNull(p.getProperty("sniffer.bpf"));
        String ports = trimToNull(p.getProperty("sniffer.ports"));
        String ifaces = trimToNull(p.getProperty("sniffer.interfaces"));
        String logModeRaw = trimToNull(p.getProperty("sniffer.log_mode"));
        String dedupMsRaw = trimToNull(p.getProperty("sniffer.dedup_ms"));

        String effectiveBpf = (bpf != null) ? bpf : buildBpfFromPorts(ports);
        List<String> effectiveIfaces = parseCsv(ifaces);
        LogMode logMode = LogMode.from(logModeRaw);
        long dedupMs = parseLongOrDefault(dedupMsRaw, 200L);

        return new Loaded(effectiveBpf, effectiveIfaces, logMode, dedupMs);
    }

    private static String buildBpfFromPorts(String portsCsv) {
        List<String> ports = parseCsv(portsCsv);
        if (ports.isEmpty()) {
            return null;
        }
        StringBuilder sb = new StringBuilder();
        sb.append("tcp and (");
        for (int i = 0; i < ports.size(); i++) {
            if (i > 0) sb.append(" or ");
            sb.append("port ").append(ports.get(i));
        }
        sb.append(")");
        return sb.toString();
    }

    private static List<String> parseCsv(String csv) {
        List<String> out = new ArrayList<>();
        if (csv == null || csv.isBlank()) {
            return out;
        }
        for (String part : csv.split(",")) {
            String t = trimToNull(part);
            if (t != null) out.add(t);
        }
        return out;
    }

    private static String trimToNull(String s) {
        if (s == null) return null;
        String t = s.trim();
        return t.isEmpty() ? null : t;
    }

    private static long parseLongOrDefault(String s, long def) {
        if (s == null) return def;
        try {
            return Long.parseLong(s);
        } catch (Exception ignored) {
            return def;
        }
    }

    public enum LogMode {
        HTTP_ONLY,
        ALL;

        static LogMode from(String s) {
            if (s == null) return HTTP_ONLY;
            String v = s.trim().toLowerCase();
            if (v.equals("all")) return ALL;
            if (v.equals("http_only") || v.equals("http-only") || v.equals("http")) return HTTP_ONLY;
            return HTTP_ONLY;
        }
    }

    public record Loaded(String bpf, List<String> interfaces, LogMode logMode, long dedupMs) {}
}
