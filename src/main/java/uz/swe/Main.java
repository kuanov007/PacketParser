package uz.swe;

import uz.swe.capture.PacketCaptureService;
import uz.swe.config.SnifferConfig;

public class Main {
    public static void main(String[] args) throws Exception {
        String filterFromArgs = (args != null && args.length > 0 && !args[0].startsWith("--")) ? args[0] : null;
        String filterFromEnv = System.getenv("BPF");
        String filter = (filterFromArgs != null && !filterFromArgs.isBlank()) ? filterFromArgs : filterFromEnv;

        String pcapOut = null;
        if (args != null) {
            for (int i = 0; i < args.length; i++) {
                if ("--pcap-out".equals(args[i]) || "--pcap".equals(args[i])) {
                    if (i + 1 < args.length) {
                        pcapOut = args[i + 1];
                    }
                }
            }
        }

        SnifferConfig.Loaded cfg = SnifferConfig.load();
        String effectiveFilter = (filter != null && !filter.isBlank()) ? filter : cfg.bpf();

        PacketCaptureService service = new PacketCaptureService(
                effectiveFilter,
                cfg.interfaces(),
                cfg.logMode(),
                cfg.dedupMs(),
                pcapOut
        );

        service.start();
    }
}
