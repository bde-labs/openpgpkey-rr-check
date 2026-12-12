import os
import sys

LIMIT = 262144
ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/'


def check_bytes(data: bytes) -> str:
    if len(data) > LIMIT:
        return 'error too-long'
    if b'\0' in data:
        return 'error bad-encoding'
    try:
        line = data.decode('utf-8')
    except UnicodeDecodeError:
        return 'error bad-encoding'
    if line.endswith('\n'):
        line = line[:-1]
    if any((ch != '\t' and not ' ' <= ch <= '~') or ch in '()' for ch in line):
        return 'error bad-shape'
    tokens = [token for token in line.replace('\t', ' ').split(' ') if token]
    if tokens and all('A' <= ch <= 'Z' or 'a' <= ch <= 'z' for ch in tokens[0]):
        folded = ''.join(chr(ord(ch) + 32) if 'A' <= ch <= 'Z' else ch for ch in tokens[0])
        if folded != 'openpgpkey':
            return 'error bad-type'
        tokens.pop(0)
    if len(tokens) != 1:
        return 'error bad-shape'
    key = tokens[0]
    pad = len(key) - len(key.rstrip('='))
    if (pad > 2 or any(ch not in ALPHABET for ch in key[:len(key) - pad])
            or len(key) % 4 != 0 or not 1 <= len(key) // 4 * 3 - pad <= 65535):
        return 'error bad-key'
    return ''


def main() -> int:
    if len(sys.argv) != 2:
        sys.stderr.write('usage\n')
        return 2
    fd = None
    try:
        fd = 0 if sys.argv[1] == '-' else os.open(sys.argv[1], os.O_RDONLY)
        chunks = []
        remaining = LIMIT + 1
        while remaining:
            chunk = os.read(fd, remaining)
            if not chunk:
                break
            chunks.append(chunk)
            remaining -= len(chunk)
    except OSError:
        sys.stderr.write('unreadable\n')
        return 2
    finally:
        if fd is not None and fd != 0:
            try:
                os.close(fd)
            except OSError:
                pass
    result = check_bytes(b''.join(chunks))
    if result:
        sys.stdout.write(result + '\n')
        return 1
    return 0


if __name__ == '__main__':
    sys.exit(main())
