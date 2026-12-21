"""Independent parser of ord inscription envelopes (Python 3.9 stdlib), for the bootstrap of spec §9.

ord envelope inside a tapscript:
    OP_FALSE OP_IF <push "ord"> (<push tag> <push value>)* OP_0 <body pushes>* OP_ENDIF
Tag 1 is the content type. Written from the format described in
third_party/ord-0.29.2/docs/src/inscriptions.md; this parser does not use ord code. Whatever it
returns is checked against a SHA256 pin by the caller, so a parsing mistake cannot pass as content.
"""

OP_FALSE, OP_IF, OP_ENDIF = 0x00, 0x63, 0x68


def _ops(script: bytes):
    """(opcode, pushed data or None) for each instruction; stops at a truncated push."""
    i, n = 0, len(script)
    while i < n:
        op = script[i]
        i += 1
        if op == OP_FALSE:
            yield op, b""
            continue
        if 1 <= op <= 75:
            size = op
        elif op in (0x4C, 0x4D, 0x4E):
            width = {0x4C: 1, 0x4D: 2, 0x4E: 4}[op]
            if i + width > n:
                return
            size = int.from_bytes(script[i:i + width], "little")
            i += width
        elif 0x51 <= op <= 0x60:
            yield op, bytes([op - 0x50])
            continue
        else:
            yield op, None
            continue
        if i + size > n:
            return
        yield op, script[i:i + size]
        i += size


def envelopes(script: bytes):
    """Every complete ord envelope of a tapscript, in order: a list of (fields, body), where fields
    maps a tag number to the list of its values."""
    ops = list(_ops(script))
    out = []
    k = 0
    while k + 2 < len(ops):
        if not (ops[k][0] == OP_FALSE and ops[k + 1][0] == OP_IF and ops[k + 2][1] == b"ord"):
            k += 1
            continue
        j = k + 3
        fields, body, in_body, complete = {}, b"", False, False
        while j < len(ops):
            op, data = ops[j]
            if op == OP_ENDIF:
                complete = True
                break
            if data is None:
                break
            if in_body:
                body += data
                j += 1
            elif op == OP_FALSE:
                in_body = True
                j += 1
            else:
                if j + 1 >= len(ops) or ops[j + 1][1] is None:
                    break
                fields.setdefault(int.from_bytes(data, "little"), []).append(ops[j + 1][1])
                j += 2
        if complete:
            out.append((fields, body))
        k = j + 1
    return out


def inscription_from_tx(rpc, inscription_id: str):
    """Fetch '<txid>i<n>' from the node (getrawtransaction, needs -txindex) and return
    (content_type, body). The index n counts the envelopes of the transaction in input order."""
    txid, idx = inscription_id.split("i")
    tx = rpc.call("getrawtransaction", txid, True)
    found = []
    for vin in tx["vin"]:
        w = vin.get("txinwitness") or []
        if len(w) >= 2:
            found += envelopes(bytes.fromhex(w[-2]))
    fields, body = found[int(idx)]
    return fields.get(1, [b""])[0].decode("ascii", "replace"), body
