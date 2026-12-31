import socket
import struct
import threading
import sys
import time

LISTEN_IP = "0.0.0.0"
LISTEN_PORT = 53

DOMAIN = "example.com"
SERVER_IP = "203.0.113.10"  # EC2のElastic IP
NS_NAMES = ["ns1.example.com", "ns2.example.com"]  # 正副の2つ

def encode_domain_name(name: str) -> bytes:
    """ドメイン名をDNSラベル形式にエンコード (例: example.com -> \x07example\x03com\x00)"""
    res = b""
    for part in name.strip(".").split("."):
        res += bytes([len(part)]) + part.encode("ascii")
    return res + b"\x00"


def parse_qname(data: bytes, offset: int):
    """パケットからドメイン名(QNAME)を読み取り、小文字の文字列と次のオフセットを返す"""
    labels = []
    while True:
        length = data[offset]
        if length == 0:
            offset += 1
            break
        labels.append(data[offset + 1 : offset + 1 + length].decode("ascii"))
        offset += 1 + length
    return ".".join(labels).lower(), offset


def build_response(query: bytes, proto: str = "UDP") -> bytes:
    # 1. ヘッダと質問セクションのパース
    tx_id = query[:2]
    qname, offset = parse_qname(query, 12)
    qtype, qclass = struct.unpack("!HH", query[offset : offset + 4])
    question_section = query[12 : offset + 4]

    

    answer = b""
    ancount = 0

    if qclass == 1:  # IN (Internet)
        # 1. NSレコード (DOMAIN への問い合わせ)
        #   dig 表示:  example.com.  60  IN  NS  ns1.example.com.
        #
        #   要求の仕様 (Question セクション):
        #     QNAME  ... 問い合わせるドメイン名 (example.com)
        #     QTYPE  ... レコード種別 = 2 (NS)
        #     QCLASS ... クラス       = 1 (IN)
        #
        #   応答の仕様 (Resource Record):
        #     NAME     ... 対象ドメイン名 (ここでは \xc0\x0c = 質問名への圧縮ポインタ)
        #     TYPE     ... 2 (NS)
        #     CLASS    ... 1 (IN)
        #     TTL      ... キャッシュ可能秒数 (32bit)
        #     RDLENGTH ... RDATA のバイト長 (16bit)
        #     RDATA    ... NSDNAME = 権威サーバのドメイン名 1つ
        if qtype == 2 and qname == DOMAIN:
            for ns_name in NS_NAMES:
                rdata = encode_domain_name(ns_name)
                answer += (
                    b"\xc0\x0c"
                    + struct.pack("!HHIH", 2, 1, 60, len(rdata))
                    + rdata
                )
            ancount = len(NS_NAMES)
            print(f"[{proto}] Query: {qname} TYPE={qtype} CLASS={qclass} NS NS_NAMES={NS_NAMES}")

        # 2. SOAレコード (DOMAIN への問い合わせ)
        #   dig 表示:  example.com.  60  IN  SOA  ns1.example.com. admin.example.com. (
        #                 2026010101 3600 600 86400 60 )
        #
        #   要求の仕様 (Question セクション):
        #     QNAME  ... 問い合わせるドメイン名 (example.com)
        #     QTYPE  ... レコード種別 = 6 (SOA)
        #     QCLASS ... クラス       = 1 (IN)
        #
        #   応答の仕様 (Resource Record):
        #     NAME     ... 対象ドメイン名 (\xc0\x0c = 質問名への圧縮ポインタ)
        #     TYPE     ... 6 (SOA)
        #     CLASS    ... 1 (IN)
        #     TTL      ... キャッシュ可能秒数 (32bit)
        #     RDLENGTH ... RDATA のバイト長 (16bit)
        #     RDATA    ... MNAME   = プライマリ権威サーバのドメイン名
        #                  RNAME   = 管理者メールアドレス (@ を . に置換)
        #                  SERIAL  = ゾーンのシリアル番号          (32bit)
        #                  REFRESH = セカンダリの更新確認間隔       (32bit, 秒)
        #                  RETRY   = 更新失敗時の再試行間隔         (32bit, 秒)
        #                  EXPIRE  = セカンダリがゾーンを破棄する期限 (32bit, 秒)
        #                  MINIMUM = ネガティブキャッシュのTTL      (32bit, 秒)
        elif qtype == 6 and qname == DOMAIN:
            mname = encode_domain_name(NS_NAMES[0])
            rname = encode_domain_name(f"admin.{DOMAIN}")
            soa_timers = struct.pack("!IIIII", 2026010101, 3600, 600, 86400, 60)
            rdata = mname + rname + soa_timers
            answer = (
                b"\xc0\x0c"
                + struct.pack("!HHIH", 6, 1, 60, len(rdata))
                + rdata
            )
            ancount = 1
            print(f"[{proto}] Query: {qname} TYPE={qtype} CLASS={qclass} SOA")

        # 3. Aレコード (DOMAIN, NS_NAMES, その他未登録のドメイン名すべて)
        #   dig 表示:  example.com.  60  IN  A  203.0.113.10
        #
        #   要求の仕様 (Question セクション):
        #     QNAME  ... 問い合わせるドメイン名 (example.com)
        #     QTYPE  ... レコード種別 = 1 (A)
        #     QCLASS ... クラス       = 1 (IN)
        #
        #   応答の仕様 (Resource Record):
        #     NAME     ... 対象ドメイン名 (\xc0\x0c = 質問名への圧縮ポインタ)
        #     TYPE     ... 1 (A)
        #     CLASS    ... 1 (IN)
        #     TTL      ... キャッシュ可能秒数 (32bit)
        #     RDLENGTH ... RDATA のバイト長 (16bit) = 4
        #     RDATA    ... ADDRESS = IPv4アドレス (32bit = 4バイト)
        elif qtype == 1:
            rdata = socket.inet_aton(SERVER_IP)
            answer = (
                b"\xc0\x0c"
                + struct.pack("!HHIH", 1, 1, 60, len(rdata))
                + rdata
            )
            ancount = 1
            print(f"[{proto}] Query: {qname} TYPE={qtype} CLASS={qclass} A IP={SERVER_IP}")

    # 非対応のレコード種別（AAAAなど）は ancount=0 の NODATA (flags: 0x8400) で応答
    flags = 0x8400
    header = tx_id + struct.pack("!HHHHH", flags, 1, ancount, 0, 0)
    return header + question_section + answer


def run_udp_server():
    """UDP/53 待ち受けループ"""
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind((LISTEN_IP, LISTEN_PORT))
    print(f"Listening on UDP {LISTEN_IP}:{LISTEN_PORT}...")

    while True:
        data, addr = sock.recvfrom(512)
        if len(data) < 12:
            continue
        response = build_response(data, proto="UDP")
        sock.sendto(response, addr)


def recv_exact(conn: socket.socket, n: int) -> bytes:
    """TCPストリームから指定バイト数(n)を確実に読み取る"""
    buf = b""
    while len(buf) < n:
        chunk = conn.recv(n - len(buf))
        if not chunk:
            break
        buf += chunk
    return buf


def handle_tcp_client(conn: socket.socket):
    """TCPクライアントからのDNSクエリを処理"""
    try:
        conn.settimeout(5.0)
        # TCPのDNSメッセージは先頭2バイトにメッセージ長が付与される
        length_bytes = recv_exact(conn, 2)
        if len(length_bytes) < 2:
            return
        (msg_len,) = struct.unpack("!H", length_bytes)

        data = recv_exact(conn, msg_len)
        if len(data) < 12:
            return

        response = build_response(data, proto="TCP")
        # 応答時も先頭に2バイトのメッセージ長を付与して送信
        conn.sendall(struct.pack("!H", len(response)) + response)
    except (socket.timeout, OSError):
        pass
    finally:
        conn.close()


def run_tcp_server():
    """TCP/53 待ち受けループ"""
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind((LISTEN_IP, LISTEN_PORT))
    sock.listen(10)
    print(f"Listening on TCP {LISTEN_IP}:{LISTEN_PORT}...")

    while True:
        conn, _ = sock.accept()
        threading.Thread(
            target=handle_tcp_client, args=(conn,), daemon=True
        ).start()


def main():
    # UDPとTCPをそれぞれ別スレッドで起動
    udp_thread = threading.Thread(target=run_udp_server, daemon=True)
    tcp_thread = threading.Thread(target=run_tcp_server, daemon=True)

    udp_thread.start()
    tcp_thread.start()

    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        print("\nShutting down...")


if __name__ == "__main__":
    # python server.py example.com 203.0.113.10 ns1.example.com ns2.example.com  # 保有ドメイン名 + 保有ネームサーバ名 + 
    # python server.py
    if len(sys.argv) > 4:
        DOMAIN = sys.argv[1]
        SERVER_IP = sys.argv[2]
        NS_NAMES[0] = sys.argv[3]
        NS_NAMES[1] = sys.argv[4]
    print(F"(DOMAIN={DOMAIN}, NS_NAMES={NS_NAMES}, SERVER_IP={SERVER_IP})")
    main()

