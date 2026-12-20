"""Independent parser of ord inscription envelopes (Python 3.9 stdlib), for T21.

ord envelope inside a tapscript: OP_FALSE OP_IF <push "ord"> (<push tag> <push value>)* OP_0 <body pushes>* OP_ENDIF
Tag 1 = content type. Written from the format described in third_party/ord-0.29.2/docs/src/inscriptions.md;
this parser does not use ord code.
"""


def _ops(script: bytes):
    i, n = 0, len(script)
    while i < n:
        op = script[i]
        i += 1
        if 1 <= op <= 75:
            yield op, script[i:i + op]
            i += op
        elif op == 0x4C:
            ln = script[i]; i += 1
            yield op, script[i:i + ln]; i += ln
        elif op == 0x4D:
            ln = int.from_bytes(script[i:i + 2], "little"); i += 2
            yield op, script[i:i + ln]; i += ln
        elif op == 0x4E:
            ln = int.from_bytes(script[i:i + 4], "little"); i += 4
            yield op, script[i:i + ln]; i += ln
        elif op == 0x00:
            yield op, b""
        elif 0x51 <= op <= 0x60:
            yield op, bytes([op - 0x50])
        else:
            yield op, None


def parse(script: bytes):
    """Return (fields: dict tag->list[bytes], body: bytes) of the first ord envelope, or None."""
    ops = list(_ops(script))
    for k in range(len(ops) - 2):
        if ops[k][0] == 0x00 and ops[k + 1][0] == 0x63 and ops[k + 2][1] == b"ord":
            j = k + 3
            fields = {}
            while j < len(ops) and not (ops[j][0] == 0x00 and ops[j][1] == b""):
                if ops[j][0] == 0x68:
                    return fields, b""
                tag, val = ops[j][1], ops[j + 1][1]
                fields.setdefault(int.from_bytes(tag, "little") if tag else 0, []).append(val)
                j += 2
            j += 1
            body = b""
            while j < len(ops) and ops[j][0] != 0x68:
                body += ops[j][1] or b""
                j += 1
            return fields, body
    return None


def inscription_from_tx(rpc, inscription_id: str):
    """Fetch '<txid>i<n>' from the node (getrawtransaction) and return (content_type, body)."""
    txid, idx = inscription_id.split("i")
    tx = rpc.call("getrawtransaction", txid, True)
    # ord 0.29: inscription index n counts envelopes in input order; single-inscription reveals use input 0
    found = []
    for vin in tx["vin"]:
        w = vin.get("txinwitness") or []
        if len(w) < 2:
            continue
        r = parse(bytes.fromhex(w[-2]))
        if r is not None:
            found.append(r)
    fields, body = found[int(idx)]
    ct = fields.get(1, [b""])[0].decode()
    return ct, body
