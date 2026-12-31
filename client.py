import socket
import struct
import sys

SERVER_IP = "localhost"  # 問い合わせ先 (起動時の引数で上書き可能)
SERVER_PORT = 53


def encode_domain_name(name: str) -> bytes:
    """ドメイン名をDNSラベル形式にエンコード"""
    res = b""
    for part in name.strip(".").split("."):
        res += bytes([len(part)]) + part.encode("ascii")
    return res + b"\x00"


def decode_domain_name(data: bytes, offset: int):
    """名前圧縮(0xC0ポインタ)に対応してドメイン名を読み取る"""
    labels = []
    jumped = False
    original_offset = offset

    while True:
        length = data[offset]
        if length == 0:
            offset += 1
            break
        if (length & 0xC0) == 0xC0:
            if not jumped:
                original_offset = offset + 2
                jumped = True
            offset = struct.unpack("!H", data[offset : offset + 2])[0] & 0x3FFF
        else:
            offset += 1
            labels.append(data[offset : offset + length].decode("ascii"))
            offset += length

    return ".".join(labels), (original_offset if jumped else offset)


def _send_udp_query(domain: str, qtype: int):
    """UDPで権威サーバに直接問い合わせて、レスポンスとAnswer先頭オフセットを返す"""
    header = struct.pack("!HHHHHH", 0x1234, 0x0100, 1, 0, 0, 0)
    question = encode_domain_name(domain) + struct.pack("!HH", qtype, 1)

    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.sendto(header + question, (SERVER_IP, SERVER_PORT))
    resp, _ = sock.recvfrom(512)
    sock.close()

    _, flags, _, ancount, _, _ = struct.unpack("!HHHHHH", resp[:12])
    rcode = flags & 0x000F
    _, offset = decode_domain_name(resp, 12)
    offset += 4
    return resp, rcode, ancount, offset


def query_os_a(domain: str):
    """Aレコード問い合わせ (OSの名前解決を利用)"""
    try:
        infos = socket.getaddrinfo(domain, None, socket.AF_INET, socket.SOCK_STREAM)
        print(f"=== A {domain} ===")
        for info in infos:
            ip = info[4][0]
            print(f"  {domain}  A  {ip}")
    except (socket.gaierror):
        print(f"=== A {domain} ===")
        print(f"ERR domain:{domain} is not exited.")


def query_a(domain: str):
    """Aレコード問い合わせ (OS/フルリゾルバを使わず権威サーバに直接問い合わせ)"""
    resp, rcode, ancount, offset = _send_udp_query(domain, 1)
    print(f"=== A {domain} (RCODE={rcode}, ANCOUNT={ancount}) ===")

    for _ in range(ancount):
        name, offset = decode_domain_name(resp, offset)
        rtype, _, ttl, rdlength = struct.unpack("!HHIH", resp[offset : offset + 10])
        offset += 10
        if rtype == 1:  # A レコード (CNAME等は読み飛ばす)
            ip = socket.inet_ntoa(resp[offset : offset + rdlength])
            print(f"  {name}  TTL={ttl}  A  {ip}")
        offset += rdlength



def query_ns(domain: str):
    """NSレコード問い合わせ"""
    resp, rcode, ancount, offset = _send_udp_query(domain, 2)
    print(f"=== NS {domain} (RCODE={rcode}, ANCOUNT={ancount}) ===")

    for _ in range(ancount):
        name, offset = decode_domain_name(resp, offset)
        _, _, ttl, rdlength = struct.unpack("!HHIH", resp[offset : offset + 10])
        offset += 10
        ns_name, _ = decode_domain_name(resp, offset)
        offset += rdlength
        print(f"  {name}  TTL={ttl}  NS  {ns_name}")


def query_soa(domain: str):
    """SOAレコード問い合わせ"""
    resp, rcode, ancount, offset = _send_udp_query(domain, 6)
    print(f"=== SOA {domain} (RCODE={rcode}, ANCOUNT={ancount}) ===")

    for _ in range(ancount):
        name, offset = decode_domain_name(resp, offset)
        _, _, ttl, rdlength = struct.unpack("!HHIH", resp[offset : offset + 10])
        offset += 10
        mname, pos = decode_domain_name(resp, offset)
        rname, pos = decode_domain_name(resp, pos)
        serial, refresh, retry, expire, minimum = struct.unpack(
            "!IIIII", resp[pos : pos + 20]
        )
        offset += rdlength
        print(
            f"  {name}  TTL={ttl}  SOA  {mname} {rname} "
            f"(serial={serial}, refresh={refresh}, retry={retry}, expire={expire}, min={minimum})"
        )


if __name__ == "__main__":
    # python client.py xxx.example.com               # 問合せドメイン名
    # python client.py xxx.example.com 127.0.0.1     # 問合せドメイン名 + DNSサーバIP
    # 第1引数で問い合わせるドメイン名を指定 (必須)
    if len(sys.argv) < 2:
        print("usage: python client.py <domain> [server]", file=sys.stderr)
        sys.exit(1)
    domain = sys.argv[1]
    # 第2引数で問い合わせ先サーバを指定 (省略時は SERVER_IP の既定値)
    if len(sys.argv) > 2:
        SERVER_IP = sys.argv[2]
    print(f"(server={SERVER_IP}:{SERVER_PORT}, domain={domain})")

    query_ns(domain)
    query_soa(domain)
    query_a(domain)
    query_os_a(domain)

