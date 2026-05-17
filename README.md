# PacketParser

Oddiy packet sniffer: tarmoq interfeyslaridan trafikni ushlaydi, IPv4/IPv6 paketlarni parse qiladi va logga chiqaradi. TCP payload?dan HTTP request/response?ni ?sniff? qiladi, UDP ichidan DNS query/response?ni ajratadi, ICMP uchun type/code?ni ko?rsatadi. Xohlasangiz ushlangan paketlarni `.pcap` faylga ham yozib boradi.

## Talablar

- Java 21
- `libpcap` (Linux) yoki Npcap/WinPcap (Windows) `pcap4j` ishlashi uchun

## Ishga tushirish

Build (fat jar):

```bash
mvn -DskipTests package
```

Run:

```bash
java -jar target/PacketParser-1.0-SNAPSHOT-jar-with-dependencies.jar
```

## Filter va sozlamalar

BPF filter ketma-ketligi:
1. Birinchi argument (agar `--...` bilan boshlanmasa)
2. `BPF` environment variable
3. `src/main/resources/sniffer.properties`

Misol:

```bash
java -jar target/PacketParser-1.0-SNAPSHOT-jar-with-dependencies.jar "tcp and port 443"
```

Yoki:

```bash
BPF="udp and port 53" java -jar target/PacketParser-1.0-SNAPSHOT-jar-with-dependencies.jar
```

`sniffer.properties`:
- `sniffer.bpf` (ixtiyoriy) to'g'ridan-to'g'ri BPF
- `sniffer.ports` (ixtiyoriy) agar `sniffer.bpf` bo'lmasa: `tcp and (port 8080 or port 8085)` ko'rinishida yig'iladi
- `sniffer.interfaces` (ixtiyoriy) vergul bilan: faqat shu interfeyslar (nomi aynan mos bo'lishi kerak)
- `sniffer.log_mode`: `http_only` (default) yoki `all`
- `sniffer.dedup_ms`: hozircha TTL emas, faqat cache size bilan dedup bor (1000 ta hash)

## PCAP export

```bash
java -jar target/PacketParser-1.0-SNAPSHOT-jar-with-dependencies.jar --pcap-out out.pcap
```

## Loglar

`slf4j-simple` ishlatiladi (`src/main/resources/simplelogger.properties`).
Loglar har 10 soniyada stats ham chiqaradi: total, pps, top src IP?lar va proto bo'yicha taqsimot.

