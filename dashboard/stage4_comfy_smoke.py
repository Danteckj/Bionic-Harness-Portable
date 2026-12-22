"""One fixed opt-in LIVE acceptance of ComfyUI queue/artifact, not GPU capacity."""
import argparse
import hashlib
import ipaddress
import json
import re
import struct
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
import zlib
from pathlib import Path

from stage4_resources import collect_snapshot, load_host_profile, valid_host_profile, verified_worker
W = H = 256
RGB = (32, 96, 160)
PREFIX = "Bionic_Stage4_QA"
CAP = 2 * 1024 * 1024
EVIDENCE = Path(__file__).resolve().parent / "evidence" / "acceptance" / "comfy"


class Stop(Exception):
    """Contains a bounded diagnostic code; never raw server prompts."""


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        raise Stop("UNEXPECTED_REDIRECT")


def comfy_base(profile):
    if not valid_host_profile(profile):raise Stop("HOST_PROFILE_UNCONFIGURED")
    # Windows probe's loopback is not the Mac controller's loopback.
    # Require explicit owner-pinned remote private endpoint; never guess one.
    if not profile.comfy_queue_url:raise Stop("COMFY_REMOTE_ENDPOINT_UNCONFIGURED")
    u=urllib.parse.urlsplit(profile.comfy_queue_url)
    if ipaddress.ip_address(u.hostname).is_loopback:raise Stop("COMFY_REMOTE_ENDPOINT_UNCONFIGURED")
    return f"{u.scheme}://{u.netloc}"

def _checked_request(path,doc,binary):
    if path in ("/queue","/object_info/EmptyImage","/object_info/SaveImage") or re.fullmatch(r"/history/[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}",path):
        if doc is None and not binary:return
    elif path=="/prompt":
        if type(doc)is dict and not binary:
            try:
                prefix=doc["prompt"]["2"]["inputs"]["filename_prefix"];client=doc["client_id"]
                if re.fullmatch(re.escape(PREFIX)+r"_[a-f0-9]{32}",prefix) and re.fullmatch(r"[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}",client) and doc==graph(prefix,client):return
            except (KeyError,TypeError):pass
    elif path.startswith("/view?") and doc is None and binary:
        q=urllib.parse.parse_qs(path[6:],keep_blank_values=True,strict_parsing=True)
        if set(q)=={"filename","subfolder","type"} and q["subfolder"]==[""] and q["type"]==["output"] and len(q["filename"])==1 and re.fullmatch(re.escape(PREFIX)+r"_[a-f0-9]{32}_[0-9]{5,8}_\.png",q["filename"][0]):return
    raise Stop("UNAPPROVED_SMOKE_REQUEST")

_SUBMIT=object()
def request(path, doc=None, binary=False, *, profile=None, authorization=None):
    profile=profile if profile is not None else load_host_profile()
    base=comfy_base(profile)
    if doc is not None and authorization is not _SUBMIT:raise Stop("LIVE_PREFLIGHT_REQUIRED")
    try:_checked_request(path,doc,binary)
    except (TypeError,ValueError):raise Stop("UNAPPROVED_SMOKE_REQUEST") from None
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect())
    payload = None if doc is None else json.dumps(doc).encode()
    req = urllib.request.Request(base + path, data=payload,
                                 headers={"Content-Type": "application/json"} if payload else {})
    try:
        with opener.open(req, timeout=5) as res:
            blob = res.read(CAP + 1)
            if binary and res.headers.get_content_type() != "image/png":
                raise Stop("VIEW_NOT_PNG")
        if len(blob) > CAP:
            raise Stop("RESPONSE_TOO_LARGE")
        return blob if binary else json.loads(blob)
    except urllib.error.HTTPError as e:
        raise Stop("HTTP_" + str(e.code)) from e
    except (OSError, ValueError) as e:
        raise Stop("NETWORK_OR_BAD_JSON") from e


def add_json(out, name, data):
    with (out / name).open("x", encoding="utf-8") as f:
        f.write(json.dumps(data, sort_keys=True, indent=2) + "\n")


def schema(profile=None):
    specs = {"EmptyImage": {"width": "INT", "height": "INT", "batch_size": "INT", "color": "INT"},
             "SaveImage": {"images": "IMAGE", "filename_prefix": "STRING"}}
    proof = {}
    for name, expected in specs.items():
        a = request("/object_info/" + name,profile=profile)
        try:
            n = a[name]
            required = n["input"]["required"]
            actual = {k: v[0] for k, v in required.items()}
            if n["python_module"] != "nodes" or actual != expected:
                raise Stop("UNSUPPORTED_NODE_SCHEMA")
            if name == "EmptyImage":
                if n["output"][0] != "IMAGE":
                    raise Stop("UNSUPPORTED_NODE_SCHEMA")
                for k, val in zip(("width", "height", "batch_size", "color"), (W, H, 1, int(bytes(RGB).hex(), 16))):
                    if not required[k][1]["min"] <= val <= required[k][1]["max"]:
                        raise Stop("UNSUPPORTED_NODE_SCHEMA")
            proof[name] = {"module": n["python_module"], "required": actual}
        except (KeyError, TypeError, IndexError):
            raise Stop("UNSUPPORTED_NODE_SCHEMA") from None
    return proof


def queue(profile=None):
    d = request("/queue",profile=profile)
    if not isinstance(d, dict) or not all(isinstance(d.get(k), list) for k in ("queue_running", "queue_pending")):
        raise Stop("UNKNOWN_QUEUE")
    return {"running": len(d["queue_running"]), "pending": len(d["queue_pending"])}


def graph(prefix, client):
    return {"client_id": client, "prompt": {
        "1": {"class_type": "EmptyImage", "inputs": {
            "width": W, "height": H, "batch_size": 1, "color": int(bytes(RGB).hex(), 16)}},
        "2": {"class_type": "SaveImage", "inputs": {"images": ["1", 0], "filename_prefix": prefix}},
    }}


def verify_png(data):
    """Verify CRCs, raster bytes, dimensions, and every pixel; no external decoder."""
    if len(data) > CAP or not data.startswith(b"\x89PNG\r\n\x1a\n"):
        raise Stop("INVALID_PNG")
    i, headers, ended, chunks = 8, None, False, []
    while i + 12 <= len(data):
        n = struct.unpack_from(">I", data, i)[0]
        if i + n + 12 > len(data):
            raise Stop("INVALID_PNG")
        k, body = data[i + 4:i + 8], data[i + 8:i + 8 + n]
        crc = struct.unpack_from(">I", data, i + 8 + n)[0]
        if zlib.crc32(k + body) != crc:
            raise Stop("PNG_CRC_MISMATCH")
        i += n + 12
        if headers is None and (k != b"IHDR" or n != 13):
            raise Stop("PNG_NO_HEADER")
        if k == b"IHDR":
            if headers is not None or n != 13:
                raise Stop("PNG_DUPLICATE_OR_INVALID_HEADER")
            headers = struct.unpack(">IIBBBBB", body)
            if headers != (W, H, 8, 2, 0, 0, 0):
                raise Stop("PNG_UNEXPECTED_FORMAT")
        elif k == b"IDAT":
            chunks.append(body)
        elif k == b"IEND":
            if n != 0 or i != len(data):
                raise Stop("PNG_INVALID_END")
            ended = True
            break
    if not ended or not chunks:
        raise Stop("PNG_INCOMPLETE")
    width, length = W * 3, H * (W * 3 + 1)
    dec = zlib.decompressobj()
    try:
        raw = dec.decompress(b"".join(chunks), length + 1)
    except zlib.error as e:
        raise Stop("PNG_CORRUPT_RASTER") from e
    if len(raw) != length or not dec.eof or dec.unused_data or dec.unconsumed_tail:
        raise Stop("PNG_INCORRECT_RASTER_SIZE")
    target = bytes(RGB) * W
    prev = bytearray(width)

    def paeth(a, b, c):
        p = a + b - c
        da, db, dc = abs(p - a), abs(p - b), abs(p - c)
        return a if da <= db and da <= dc else b if db <= dc else c

    for j in range(0, length, width + 1):
        fil, row = raw[j], bytearray(raw[j + 1:j + 1 + width])
        if fil not in range(5):
            raise Stop("PNG_UNKNOWN_FILTER")
        if fil:
            for x in range(width):
                a, b, c = (row[x - 3] if x >= 3 else 0), prev[x], (prev[x - 3] if x >= 3 else 0)
                offset = (a, b, (a + b) // 2, paeth(a, b, c))[fil - 1]
                row[x] = (row[x] + offset) & 255
        if row != target:
            raise Stop("PNG_PIXEL_MISMATCH")
        prev = row
    return {"bytes": len(data), "sha256": hashlib.sha256(data).hexdigest(),
            "width": W, "height": H, "mode": "RGB", "pixel_rgb": list(RGB), "verified_pixels": W * H}


def wait_history(prompt_id, prefix,profile=None):
    deadline = time.monotonic() + 40
    while time.monotonic() < deadline:
        d = request("/history/" + prompt_id,profile=profile)
        h = d.get(prompt_id) if isinstance(d, dict) else None
        if h:
            if not isinstance(h, dict) or not isinstance(h.get("status"), dict):
                raise Stop("INVALID_HISTORY")
            s = h["status"]
            if s.get("status_str") == "error":
                raise Stop("WORKFLOW_ERROR")
            if s.get("completed") is True and s.get("status_str") == "success":
                try:
                    if h["prompt"][1] != prompt_id:
                        raise Stop("HISTORY_ID_MISMATCH")
                    images = h["outputs"]["2"]["images"]
                    if not isinstance(images, list) or len(images) != 1:
                        raise Stop("UNEXPECTED_ARTIFACT_COUNT")
                    im = images[0]
                    if (im["type"] != "output" or im["subfolder"] != "" or
                            not re.fullmatch(re.escape(prefix) + r"_[0-9]{5,8}_\.png", im["filename"])):
                        raise Stop("UNEXPECTED_ARTIFACT_NAME")
                    return {k: im[k] for k in ("filename", "subfolder", "type")}
                except (KeyError, TypeError, IndexError):
                    raise Stop("INVALID_ARTIFACT_HISTORY") from None
        time.sleep(0.35)
    raise Stop("COMPLETION_UNCONFIRMED")


def run(live):
    profile=load_host_profile()
    comfy_base(profile)  # Fail before any network request, evidence directory, or write.
    out = EVIDENCE
    snap = collect_snapshot(profile)
    if not verified_worker(snap,profile):
        raise Stop("WORKER_IDENTITY_UNVERIFIED")
    tested = schema(profile)
    initial = queue(profile)
    if not live:
        print(json.dumps({"status": "NOT_RUN", "probe": "PASS_READ_ONLY",
                          "nodes": tested, "queue": initial}, indent=2))
        return 0
    # This file is an attempt marker, NOT a GPU lease. Do not retry after an
    # ambiguous POST. The operator must begin in an exclusive maintenance window.
    nonce = uuid.uuid4().hex
    prefix = PREFIX + "_" + nonce
    blockers = snap.blockers()
    if blockers or not verified_worker(snap,profile) or initial != {"running": 0, "pending": 0}:
        print(json.dumps({"status": "BLOCKED", "preflight": snap.as_dict(), "queue": initial}, indent=2))
        return 2
    latest = queue(profile)
    current=load_host_profile()
    if current!=profile or latest != initial or snap.blockers():

        raise Stop("PREFLIGHT_CHANGED")
    out.mkdir(parents=True, exist_ok=True)
    doc = graph(prefix, str(uuid.uuid4()))
    add_json(out, "attempt.json", {"prefix": prefix, "nodes": tested, "request": doc, "queue_before": latest,
                                   "worker_before": snap.as_dict(), "mode": "NO_MODEL_SYNTHETIC_LIVE"})
    p = request("/prompt", doc,profile=profile,authorization=_SUBMIT)
    prompt_id = p.get("prompt_id") if isinstance(p, dict) else None
    if not isinstance(prompt_id, str) or not re.fullmatch(r"[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}", prompt_id):
        raise Stop("MISSING_PROMPT_ID")
    add_json(out, "receipt.json", {"prompt_id": prompt_id, "accepted": True})
    im = wait_history(prompt_id, prefix,profile)
    data = request("/view?" + urllib.parse.urlencode(im), binary=True,profile=profile)
    proof = verify_png(data)
    with (out / im["filename"]).open("xb") as f:
        f.write(data)
    result = {"status": "PASS", "mode": "LIVE_NO_MODEL_ONLY", "prompt_id": prompt_id,
              "history": {"completed": True, "status": "success", "images": [im]},
              "artifact": proof, "queue_after": queue(profile)}
    add_json(out, "result.json", result)
    print(json.dumps(result, indent=2))
    return 0


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--live-no-model", action="store_true", help="Only after clearing the maintenance window")
    args = ap.parse_args()
    try:
        raise SystemExit(run(args.live_no_model))
    except FileExistsError:
        print(json.dumps({"status": "BLOCKED", "reason": "ATTEMPT_EXISTS_NO_RETRY"}))
        raise SystemExit(2)
    except Stop as e:
        print(json.dumps({"status": "NOT_VERIFIED", "reason": str(e)}))
        raise SystemExit(3)
