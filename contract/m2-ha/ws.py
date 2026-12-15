"""Minimal python-matter-server WebSocket client for contract/m2-ha (runs in its container).

  ws.py URL commission CODE
  ws.py URL command NODE ENDPOINT CLUSTER NAME [JSON]
  ws.py URL read NODE PATH
  ws.py URL node NODE
  ws.py URL attrs NODE            all attributes of the node, "endpoint/cluster/attribute" keys
  ws.py URL listen SECONDS        prints attribute_updated and node events

Prints one JSON line per result or event; exits 1 on an error result.
"""

import asyncio
import json
import sys

import aiohttp


async def call(ws, mid, command, **args):
    await ws.send_json({"message_id": str(mid), "command": command, "args": args})
    while True:
        msg = await ws.receive_json()
        if msg.get("message_id") == str(mid):
            return msg


async def main(url, op, *rest):
    async with aiohttp.ClientSession() as s:
        async with s.ws_connect(url, timeout=aiohttp.ClientWSTimeout(ws_close=10), max_msg_size=0) as ws:
            await ws.receive_json()  # server info
            if op == "listen":
                await ws.send_json({"message_id": "l", "command": "start_listening"})
                end = asyncio.get_running_loop().time() + float(rest[0])
                while (left := end - asyncio.get_running_loop().time()) > 0:
                    try:
                        msg = await ws.receive_json(timeout=left)
                    except (asyncio.TimeoutError, TypeError):
                        break
                    ev = msg.get("event")
                    if ev in ("attribute_updated", "node_updated", "node_event"):
                        data = msg["data"]
                        if ev == "node_updated":
                            data = {"node_id": data["node_id"], "available": data["available"]}
                        print(json.dumps({"event": ev, "data": data}), flush=True)
                    elif ev:
                        print(json.dumps({"event": ev}), flush=True)
                return 0
            if op == "commission":
                r = await call(ws, 1, "commission_with_code", code=rest[0], network_only=True)
                if "result" in r and r["result"]:
                    r["result"] = {"node_id": r["result"]["node_id"], "available": r["result"]["available"]}
            elif op == "command":
                payload = json.loads(rest[4]) if len(rest) > 4 else {}
                r = await call(ws, 1, "device_command", node_id=int(rest[0]), endpoint_id=int(rest[1]),
                               cluster_id=int(rest[2]), command_name=rest[3], payload=payload)
            elif op == "read":
                r = await call(ws, 1, "read_attribute", node_id=int(rest[0]), attribute_path=rest[1])
            elif op == "node":
                r = await call(ws, 1, "get_node", node_id=int(rest[0]))
                if r.get("result"):
                    n = r["result"]
                    r["result"] = {"node_id": n["node_id"], "available": n["available"],
                                   "fabrics": n["attributes"].get("0/62/1"), "onoff": n["attributes"].get("1/6/0"),
                                   "level": n["attributes"].get("1/8/0")}
            elif op == "attrs":
                r = await call(ws, 1, "get_node", node_id=int(rest[0]))
                if r.get("result"):
                    r["result"] = r["result"]["attributes"]
            else:
                print("unknown op", op, file=sys.stderr)
                return 2
            print(json.dumps(r), flush=True)
            return 1 if "error_code" in r else 0


if __name__ == "__main__":
    sys.exit(asyncio.run(main(*sys.argv[1:])))
