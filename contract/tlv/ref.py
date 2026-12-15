#!/usr/bin/env python3
# Bridge between the Go contract test and the connectedhomeip python TLV codec.
# stdin:  {"encode": [[node, ...], ...], "decode": ["hex", ...]}
# stdout: {"encode": [{"hex"} | {"error"}], "decode": [{"values"} | {"error"}]}
# A node is {"tag": {"kind", "vendor", "profile", "num"}, "k", "i", "u", "b", "bits", "hex", "c", "w"}.

import json
import os
import struct
import sys
from collections import OrderedDict

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)),
                                "..", "..", "third_party", "connectedhomeip", "python-tlv"))

from matter.tlv import TLVList, TLVReader, TLVWriter, float32, uint  # noqa: E402


def py_tag(t):
    k = t["kind"]
    if k == "anon":
        return None
    if k == "ctx":
        return t.get("num", 0)
    if k == "common":
        return (0, t.get("num", 0))
    if k == "implicit":
        return (None, t.get("num", 0))
    if k == "fq":
        return ((t.get("vendor", 0) << 16) | t.get("profile", 0), t.get("num", 0))
    raise ValueError("unknown tag kind " + k)


def py_val(n):
    k = n["k"]
    children = n.get("c") or []
    if k == "int":
        return int(n.get("i", 0))
    if k == "uint":
        return uint(n.get("u", 0))
    if k == "bool":
        return bool(n.get("b", False))
    if k == "f32":
        return float32(struct.unpack("<f", struct.pack("<I", n.get("bits", 0)))[0])
    if k == "f64":
        return struct.unpack("<d", struct.pack("<Q", n.get("bits", 0)))[0]
    if k == "str":
        return bytes.fromhex(n.get("hex", "")).decode("utf-8")
    if k == "bytes":
        return bytes.fromhex(n.get("hex", ""))
    if k == "null":
        return None
    if k == "struct":
        return OrderedDict((py_tag(c["tag"]), py_val(c)) for c in children)
    if k == "array":
        return [py_val(c) for c in children]
    if k == "list":
        return TLVList([(py_tag(c["tag"]), py_val(c)) for c in children])
    raise ValueError("unknown kind " + k)


def encode(nodes):
    w = TLVWriter()
    for n in nodes:
        w.put(py_tag(n["tag"]), py_val(n))
    return bytes(w.encoding).hex()


def node_tag(d):
    tc = d["tagControl"]
    if tc == "Anonymous":
        return {"kind": "anon"}
    if tc == "Context 1-byte":
        return {"kind": "ctx", "num": d["tag"]}
    profile, num = d["profileTag"]
    if tc.startswith("Common"):
        return {"kind": "common", "num": num}
    if tc.startswith("Implicit"):
        return {"kind": "implicit", "num": num}
    return {"kind": "fq", "vendor": profile >> 16, "profile": profile & 0xFFFF, "num": num}


def width(t):
    for w in (1, 2, 4, 8):
        if "%d-byte" % w in t:
            return w
    return 0


def node(d):
    t = d["type"]
    v = d["value"]
    n = {"tag": node_tag(d), "w": width(t)}
    if t.startswith("Signed Integer"):
        n.update(k="int", i=v)
    elif t.startswith("Unsigned Integer"):
        n.update(k="uint", u=int(v))
    elif t.startswith("Boolean"):
        n.update(k="bool", b=v)
    elif t == "Floating Point 4-byte value":
        n.update(k="f32", bits=struct.unpack("<I", struct.pack("<f", v))[0])
    elif t == "Floating Point 8-byte value":
        n.update(k="f64", bits=struct.unpack("<Q", struct.pack("<d", v))[0])
    elif t.startswith("UTF-8 String"):
        if isinstance(v, (bytes, bytearray)):
            n.update(k="str", hex=bytes(v).hex(), badutf8=True)
        else:
            n.update(k="str", hex=v.encode("utf-8").hex())
    elif t.startswith("Byte String"):
        n.update(k="bytes", hex=bytes(v).hex())
    elif t == "Null":
        n.update(k="null")
    elif t in ("Structure", "Array", "Path"):
        kind = {"Structure": "struct", "Array": "array", "Path": "list"}[t]
        n.update(k=kind, c=nodes(d[t]))
    else:
        raise ValueError("unexpected element " + t)
    return n


def nodes(decodings):
    return [node(d) for d in decodings if d["type"] != "End of Collection"]


def decode(h):
    r = TLVReader(bytes.fromhex(h))
    r.get()
    return nodes(r.decoding)


def main():
    req = json.load(sys.stdin)
    out = {"encode": [], "decode": []}
    for tree in req.get("encode") or []:
        try:
            out["encode"].append({"hex": encode(tree)})
        except Exception as e:
            out["encode"].append({"error": "%s: %s" % (type(e).__name__, e)})
    for h in req.get("decode") or []:
        try:
            out["decode"].append({"values": decode(h)})
        except Exception as e:
            out["decode"].append({"error": "%s: %s" % (type(e).__name__, e)})
    json.dump(out, sys.stdout)


if __name__ == "__main__":
    main()
