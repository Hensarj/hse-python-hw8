"""ДЗ8. HTTP и Scapy. Только собственный локальный Google Gruyere."""
import gzip
import re
import socket
from urllib.parse import urlsplit
from pathlib import Path
from scapy.all import IP, TCP, sniff, wrpcap, rdpcap


def capture(output, seconds=60):
    """Пассивный захват только локального учебного порта; firewall не меняется."""
    output = Path(output)
    if output.exists():
        raise FileExistsError(output)
    packets = sniff(iface='lo', filter='tcp port 8008 and host 127.0.0.1',
                    timeout=seconds, store=True)
    if not packets:
        raise RuntimeError('Пакеты не получены; пустой pcap не создается')
    wrpcap(str(output), packets)
    return len(packets)


def exchange(url, method='GET', body=b''):
    """Обычное TCP-соединение: возвращает реально отправленные/принятые байты."""
    target = urlsplit(url)
    if target.scheme != 'http' or target.hostname != '127.0.0.1' or target.port != 8008:
        raise ValueError('Разрешен только http://127.0.0.1:8008')
    if method not in ('GET', 'POST'):
        raise ValueError('Поддерживаются GET и POST')
    path = target.path + ('?' + target.query if target.query else '')
    headers = [f'{method} {path} HTTP/1.0', 'Host: 127.0.0.1:8008',
               'User-Agent: HSE-HW8-local-lab', 'Accept-Encoding: gzip', 'Connection: close']
    if method == 'POST':
        headers += ['Content-Type: application/x-www-form-urlencoded',
                    f'Content-Length: {len(body)}']
    request = ('\r\n'.join(headers) + '\r\n\r\n').encode('ascii') + body
    with socket.create_connection(('127.0.0.1', 8008), timeout=10) as connection:
        connection.sendall(request)
        parts = []
        while True:
            part = connection.recv(65536)
            if not part:
                break
            parts.append(part)
    return request, b''.join(parts)


def join_segments(segments):
    """Сборка одного направления TCP; дубли loopback/ретрансляции не удваиваются."""
    if not segments:
        return b''
    segments = sorted(segments)
    start = segments[0][0]
    result = bytearray()
    for sequence, data in segments:
        offset = sequence - start
        if offset > len(result):
            raise ValueError('TCP gap: в захвате пропущены байты')
        overlap = min(len(data), len(result) - offset)
        if result[offset:offset + overlap] != data[:overlap]:
            raise ValueError('Противоречащие TCP сегменты')
        result.extend(data[overlap:])
    return bytes(result)


def analyze_pcap(path):
    """Для коротких HTTP/1.0 соединений Gruyere: один обмен на TCP-поток.

    Не предназначено для TLS, HTTP/2, pipelining, IP-фрагментации и TCP seq wrap.
    Полный разбор реального pcap требует повторной проверки после выдачи прав.
    """
    packets = rdpcap(str(path))
    flows = {}
    for packet in packets:
        if IP not in packet or TCP not in packet:
            continue
        ip, tcp = packet[IP], packet[TCP]
        if ip.src != '127.0.0.1' or ip.dst != '127.0.0.1':
            continue
        if 8008 not in (tcp.sport, tcp.dport):
            continue
        payload = bytes(tcp.payload)
        if not payload:
            continue
        key = (ip.src, tcp.sport, ip.dst, tcp.dport)
        flows.setdefault(key, []).append((tcp.seq, payload))
    result = []
    for key, segments in flows.items():
        raw = join_segments(segments)
        if not raw.startswith((b'GET ', b'POST ', b'HTTP/')):
            raise ValueError('Поток не начинается с HTTP; возможно, захват неполный')
        item = parse_http(raw)
        item['flow'] = list(key)
        result.append(item)
    return {'packet_count': len(packets), 'http_streams': result}


def parse_http(raw):
    """Одно полное HTTP-сообщение; GET/POST, identity/gzip.

    Content-Length проверяется до распаковки. Transfer-Encoding и повторные
    заголовки длины/кодирования отклоняются. Ответ без Content-Length допустим
    только для полного соединения до закрытия: по одним байтам тела нельзя
    доказать полноту захвата или отличить HTTP-текст от второго ответа.
    """
    head, body = raw.split(b'\r\n\r\n', 1)
    lines = head.decode('iso-8859-1').split('\r\n')
    headers = {}
    for line in lines[1:]:
        name, value = line.split(':', 1)
        name = name.lower()
        if name in headers and name in ('content-length', 'content-encoding', 'transfer-encoding'):
            raise ValueError('Повторяющийся заголовок длины/кодирования: ' + name)
        headers[name] = value.strip()
    if 'transfer-encoding' in headers:
        raise ValueError('Transfer-Encoding (включая chunked) не поддерживается')
    content_encoding = headers.get('content-encoding', 'identity').lower()
    if content_encoding not in ('identity', 'gzip'):
        raise ValueError('Поддерживаются только Content-Encoding: identity и gzip')
    wire_size = len(body)
    if 'content-length' in headers:
        length = headers['content-length']
        if not re.fullmatch(r'[0-9]+', length):
            raise ValueError('Некорректный Content-Length')
        # Длина относится к байтам на проводе, до распаковки gzip.
        if int(length) != wire_size:
            raise ValueError('Content-Length не совпадает: обрыв, лишние байты или pipelining')
    elif not lines[0].startswith('HTTP/') and body:
        raise ValueError('Тело запроса без Content-Length или pipelining не поддерживается')
    if content_encoding == 'gzip':
        body = gzip.decompress(body)
    charset = re.search(r'charset=[\"\']?([^;\"\' ]+)', headers.get('content-type', ''))
    encoding = charset.group(1) if charset else 'utf-8'
    return {'start_line': lines[0], 'headers': headers,
            'body': body.decode(encoding, errors='replace'), 'wire_body_bytes': wire_size}


if __name__ == '__main__':
    import argparse
    import json

    parser = argparse.ArgumentParser(description='Локальный захват и анализ HTTP Google Gruyere')
    commands = parser.add_subparsers(dest='command', required=True)
    capture_parser = commands.add_parser('capture', help='Захват только 127.0.0.1:8008 на lo')
    capture_parser.add_argument('--output', default='Абаляев_Олег_ДЗ8.pcap')
    capture_parser.add_argument('--seconds', type=int, default=180)
    analyze_parser = commands.add_parser('analyze', help='Анализ существующего pcap')
    analyze_parser.add_argument('pcap')
    analyze_parser.add_argument('--output', default='analysis.json')
    args = parser.parse_args()
    if args.command == 'capture':
        if not 1 <= args.seconds <= 3600:
            parser.error('--seconds должен быть от 1 до 3600')
        try:
            count = capture(args.output, args.seconds)
        except PermissionError:
            parser.exit(1, 'Нет прав захвата. Нужен разрешённый локальный захват; pcap не создан.\n')
        print(f'Сохранено пакетов: {count}; файл: {args.output}')
    else:
        destination = Path(args.output)
        if destination.exists():
            parser.error('Файл результата уже существует; выберите другое имя')
        result = analyze_pcap(args.pcap)
        destination.write_text(json.dumps(result, ensure_ascii=False, indent=2), encoding='utf-8')
        print(f'Результат сохранён: {destination}')
