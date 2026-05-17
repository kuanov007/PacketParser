package uz.swe.model.dto;

public record HttpInfo(
        boolean request,
        String method,
        String path,
        String host,
        Integer statusCode,
        String reasonPhrase,
        String contentType,
        Long contentLength
) {
    public String toLogString() {
        if (request) {
            StringBuilder sb = new StringBuilder();
            sb.append(method != null ? method : "?");
            sb.append(' ');
            sb.append(path != null ? path : "/");
            if (host != null) sb.append(" host=").append(host);
            if (contentType != null) sb.append(" ct=").append(contentType);
            if (contentLength != null) sb.append(" len=").append(contentLength);
            return sb.toString();
        }
        StringBuilder sb = new StringBuilder();
        sb.append("HTTP ");
        sb.append(statusCode != null ? statusCode : "?");
        if (reasonPhrase != null && !reasonPhrase.isBlank()) sb.append(' ').append(reasonPhrase);
        if (contentType != null) sb.append(" ct=").append(contentType);
        if (contentLength != null) sb.append(" len=").append(contentLength);
        return sb.toString();
    }
}

