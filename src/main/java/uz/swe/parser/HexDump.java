package uz.swe.parser;

public final class HexDump {

    private HexDump() {}

    public static String dump(byte[] data, int maxBytes) {
        if (data == null || data.length == 0) return "";
        int len = Math.min(data.length, Math.max(0, maxBytes));
        StringBuilder sb = new StringBuilder(len * 4);
        int offset = 0;
        while (offset < len) {
            int rowLen = Math.min(16, len - offset);
            sb.append(String.format("%04x  ", offset));
            for (int i = 0; i < 16; i++) {
                if (i < rowLen) {
                    sb.append(String.format("%02x ", data[offset + i] & 0xFF));
                } else {
                    sb.append("   ");
                }
                if (i == 7) sb.append(' ');
            }
            sb.append(" |");
            for (int i = 0; i < rowLen; i++) {
                int b = data[offset + i] & 0xFF;
                char c = (b >= 32 && b <= 126) ? (char) b : '.';
                sb.append(c);
            }
            sb.append('|');
            offset += rowLen;
            if (offset < len) sb.append('\n');
        }
        return sb.toString();
    }
}

