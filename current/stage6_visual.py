"""Stage 6 visual evidence gate. Content-addressed blobs; no user-supplied paths or executables."""
from contextlib import contextmanager
import hashlib
import hmac
import json
from pathlib import Path
import re
import secrets
import sqlite3
import struct
import zlib

HEX = re.compile(r"[0-9a-f]{64}\Z")
SLUG = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,62}\Z")
CONTROL_KEYS = {"camera_sha256", "lighting_sha256", "pose_sha256", "scale_sha256"}
ROLE = {"owner", "submit", "verify", "author"}
REF_ROLES = {"semantic_front", "semantic_profile", "semantic_back", "visual_only", "appearance"}
DECISION_REASONS = {"AUTHOR_ACCEPTED", "AUTHOR_REJECTED", "NEEDS_REVISION", "WRONG_REFERENCE"}
MAX_BLOB = 128 * 1024 ** 2
MAX_SCOPE = 512 * 1024 ** 2

class VisualDenied(ValueError):
    """Stable public error code; avoid echoing user input or secrets."""

def require(test, code):
    if not test:
        raise VisualDenied(code)

def exact(x, keys, code="INVALID_SCHEMA"):
    require(type(x) is dict and set(x) == set(keys), code)

def slug(s):
    return type(s) is str and SLUG.fullmatch(s) is not None and ".." not in s

def digest(s):
    return type(s) is str and HEX.fullmatch(s) is not None

def number(n, low, high):
    return type(n) is int and low <= n <= high

def pack(x):
    return json.dumps(x, sort_keys=True, separators=(",", ":"), allow_nan=False)

def hashed(x):
    return hashlib.sha256(x).hexdigest()

def distinct_slugs(values, max_n, minimum=1):
    return (type(values) is list and minimum <= len(values) <= max_n and
            all(slug(v) for v in values) and len(set(values)) == len(values))

def control(v):
    require(type(v) is dict and 1 <= len(v) <= 8 and all(slug(k) for k in v), "INVALID_CONTROLS")
    for x in v.values():
        exact(x, CONTROL_KEYS, "INVALID_CONTROLS")
        require(all(digest(i) for i in x.values()), "INVALID_CONTROLS")

def references(v):
    require(type(v) is dict and 1 <= len(v) <= 16 and all(slug(k) for k in v), "INVALID_REFERENCES")
    for x in v.values():
        exact(x, {"sha256", "role"}, "INVALID_REFERENCES")
        require(digest(x["sha256"]) and type(x["role"]) is str and x["role"] in REF_ROLES, "INVALID_REFERENCES")
    require(len({x["sha256"] for x in v.values()}) == len(v), "DUPLICATE_REFERENCE_CONTENT")

def policy(p, refs):
    exact(p, {"min_geometry_delta_um", "min_changed_pixels", "allowed_objects", "mapping"})
    require(number(p["min_geometry_delta_um"], 1, 100000000) and
            number(p["min_changed_pixels"], 1, 67108864) and
            distinct_slugs(p["allowed_objects"], 64), "INVALID_POLICY")
    m = p["mapping"]
    if m is None:
        return
    exact(m, {"sha256", "reference_ids", "points", "max_error_mpx", "calibration"}, "INVALID_MAPPING")
    require(digest(m["sha256"]) and distinct_slugs(m["reference_ids"], 16) and
            all(k in refs and refs[k]["role"].startswith("semantic_") for k in m["reference_ids"]) and
            type(m["points"]) is dict and 1 <= len(m["points"]) <= 256 and
            all(slug(k) and slug(r) for k,r in m["points"].items()) and
            set(m["points"].values()) == set(m["reference_ids"]) and
            number(m["max_error_mpx"], 1, 10000000), "INVALID_MAPPING")
    exact(m["calibration"], set(m["reference_ids"]), "INVALID_CALIBRATION_POLICY")
    for ref, criteria in m["calibration"].items():
        exact(criteria, {"anchors", "holdout", "max_error_mpx", "median_error_mpx"}, "INVALID_CALIBRATION_POLICY")
        require(distinct_slugs(criteria["anchors"], 16, 2) and distinct_slugs(criteria["holdout"], 64, 2) and
                not set(criteria["anchors"]).intersection(criteria["holdout"]) and
                all(m["points"].get(x)==ref for x in criteria["anchors"] + criteria["holdout"]) and
                number(criteria["max_error_mpx"], 1, 10000000) and
                number(criteria["median_error_mpx"], 1, criteria["max_error_mpx"]), "INVALID_CALIBRATION_POLICY")

def identity_fields(v):
    require(slug(v["revision"]) and all(digest(v[k]) for k in ("model_sha256", "render_sha256", "geometry_sha256")), "INVALID_IDENTITY")
    require(v["model_sha256"] != v["render_sha256"], "ARTIFACT_ROLE_COLLISION")
    control(v["controls"])
    references(v["references"])

BASE = {"revision", "model_sha256", "render_sha256", "geometry_sha256", "controls", "references"}
CAND = BASE | {"base_id", "kind", "objects", "mapping_sha256"}
RECEIPT = {"method", "base_model_sha256", "candidate_model_sha256", "before_render_sha256",
           "after_render_sha256", "references", "before_controls", "after_controls",
           "before_geometry_sha256", "after_geometry_sha256", "geometry_delta_um", "changed_objects",
           "changed_pixels", "pixel_count", "reopened_base", "reopened_candidate", "evidence_sha256", "semantic"}

def base_schema(v):
    exact(v, BASE | {"policy"}); identity_fields(v); policy(v["policy"], v["references"])

def candidate_schema(v):
    exact(v, CAND); identity_fields(v)
    require(slug(v["base_id"]) and type(v["kind"]) is str and v["kind"] in {"geometry", "appearance"}
            and distinct_slugs(v["objects"], 64), "INVALID_CANDIDATE")
    require(v["mapping_sha256"] is None or digest(v["mapping_sha256"]), "INVALID_MAPPING")

def receipt_schema(v):
    exact(v, RECEIPT)
    require(v["method"] == "reopen_pixels_v1", "UNKNOWN_VERIFICATION_METHOD")
    for k in RECEIPT:
        if k.endswith("_sha256"):
            require(digest(v[k]), "INVALID_DIGEST")
    references(v["references"])
    control(v["before_controls"]); control(v["after_controls"])
    require(number(v["geometry_delta_um"], 0, 100000000) and
            number(v["pixel_count"], 1, 67108864) and number(v["changed_pixels"], 0, v["pixel_count"]) and
            distinct_slugs(v["changed_objects"], 64, 0) and
            type(v["reopened_base"]) is bool and type(v["reopened_candidate"]) is bool, "INVALID_OBSERVATIONS")
    s = v["semantic"]
    if s is None:
        return
    exact(s, {"mapping_sha256", "reference_ids", "points", "holdout_errors_mpx"}, "INVALID_MEASUREMENTS")
    require(digest(s["mapping_sha256"]) and distinct_slugs(s["reference_ids"], 16) and
            type(s["points"]) is dict and 1 <= len(s["points"]) <= 256 and
            type(s["holdout_errors_mpx"]) is dict and 1 <= len(s["holdout_errors_mpx"]) <= 16,
            "INVALID_MEASUREMENTS")
    for k, point in s["points"].items():
        require(slug(k), "INVALID_MEASUREMENTS")
        exact(point, {"state", "error_mpx", "reference_id"}, "INVALID_MEASUREMENTS")
        require(slug(point["reference_id"]), "INVALID_MEASUREMENTS")
        if point["state"] == "UNOBSERVABLE":
            require(point["error_mpx"] is None, "INVALID_MEASUREMENTS")
        else:
            require(point["state"] == "OBSERVED" and number(point["error_mpx"], 0, 10000000), "INVALID_MEASUREMENTS")
    for ref, comparison in s["holdout_errors_mpx"].items():
        require(slug(ref) and type(comparison) is dict and 1 <= len(comparison) <= 64 and
                all(slug(k) and number(v,0,10000000) for k,v in comparison.items()),
                "INVALID_CALIBRATION_OBSERVATIONS")

def _png_rgb8(data):
    """Bounded RGB/RGBA PNG raster; returns normalized RGBA. No external process."""
    fingerprint=b"\x89PNG\r\n\x1a\n"
    require(data.startswith(fingerprint),"INVALID_PNG")
    i=len(fingerprint); size=None; ids=[]; ended=False; idat_finished=False
    while i<len(data):
        require(i+12<=len(data),"INVALID_PNG")
        n=struct.unpack_from(">I",data,i)[0]
        require(i+n+12<=len(data),"INVALID_PNG")
        tag=data[i+4:i+8]; payload=memoryview(data)[i+8:i+8+n]
        stored=struct.unpack_from(">I",data,i+8+n)[0]
        require(zlib.crc32(payload,zlib.crc32(tag))==stored,"INVALID_PNG")
        i+=n+12
        if size is None:
            require(tag==b"IHDR" and n==13,"INVALID_PNG")
            width,height,depth,kind,compression,filt,interlace=struct.unpack(">IIBBBBB",payload)
            require(number(width,1,4096) and number(height,1,4096) and width*height<=4194304 and
                    depth==8 and kind in (2,6) and compression==filt==interlace==0,"UNSUPPORTED_PNG")
            size=(width,height); channels=3 if kind==2 else 4
        elif tag==b"IDAT":
            require(not idat_finished and len(ids)<4096,"INVALID_PNG")
            ids.append(payload)
        elif tag==b"IEND":
            require(n==0 and ids and i==len(data),"INVALID_PNG"); ended=True
        else:
            require(tag!=b"tRNS" and bool(tag[0]&32),"UNSUPPORTED_PNG")
            idat_finished=bool(ids)
    require(ended,"INVALID_PNG")
    bytes_per_row=width*channels
    expected=(bytes_per_row+1)*height
    decoder=zlib.decompressobj()
    inflated=bytearray()
    for piece in ids:
        require(not decoder.eof,"INVALID_PNG")
        try:
            inflated.extend(decoder.decompress(piece,expected+1-len(inflated)))
        except zlib.error as exc:
            raise VisualDenied("INVALID_PNG") from exc
        require(len(inflated)<=expected and not decoder.unconsumed_tail and not decoder.unused_data,"INVALID_PNG")
    require(decoder.eof and len(inflated)==expected,"INVALID_PNG")
    prev=bytearray(bytes_per_row)
    rgba=bytearray(width*height*4)
    for y in range(height):
        offset=y*(bytes_per_row+1)
        mode=inflated[offset]
        require(mode in (0,1,2,3,4),"INVALID_PNG_FILTER")
        line=inflated[offset+1:offset+1+bytes_per_row]
        if mode:
            for x in range(bytes_per_row):
                a=line[x-channels] if x>=channels else 0
                b=prev[x]
                c=prev[x-channels] if x>=channels else 0
                if mode==1: prediction=a
                elif mode==2: prediction=b
                elif mode==3: prediction=(a+b)//2
                else:
                    p=a+b-c
                    pa,pb,pc=abs(p-a),abs(p-b),abs(p-c)
                    prediction=a if pa<=pb and pa<=pc else b if pb<=pc else c
                line[x]=(line[x]+prediction)&255
        row0=y*width*4
        if channels==4:
            for x in range(0,len(line),4):
                if line[x+3]==0:
                    line[x:x+3]=b"\0\0\0"
            rgba[row0:row0+width*4]=line
        else:
            end=row0+width*4
            rgba[row0:end:4]=line[0::3]
            rgba[row0+1:end:4]=line[1::3]
            rgba[row0+2:end:4]=line[2::3]
            rgba[row0+3:end:4]=b"\xff"*width
        prev=line
    return size,rgba

def pixel_counts(before, after):
    """True per-pixel comparison of original 8-bit RGB(A) PNG data."""
    size,b=_png_rgb8(before)
    other,a=_png_rgb8(after)
    require(size==other,"RENDER_DIMENSIONS_CHANGED")
    v,w=memoryview(b).cast("I"),memoryview(a).cast("I")
    return len(v),sum(x!=y for x,y in zip(v,w))

class VisualStore:
    """A private server-owned SQLite DB. db_path is provisioned locally, never a request arg."""
    def __init__(self, db_path):
        self.db_path = Path(db_path)
        with self._tx() as c:
            c.executescript("""
              CREATE TABLE IF NOT EXISTS v_scope(
                id TEXT PRIMARY KEY, project TEXT NOT NULL UNIQUE,
                baseline_id TEXT, current_id TEXT);
              CREATE TABLE IF NOT EXISTS v_token(
                scope TEXT NOT NULL REFERENCES v_scope(id), role TEXT NOT NULL,
                proof TEXT NOT NULL, PRIMARY KEY(scope,role));
              CREATE TABLE IF NOT EXISTS v_blob(
                scope TEXT NOT NULL REFERENCES v_scope(id), sha TEXT NOT NULL,
                n INTEGER NOT NULL, actor TEXT NOT NULL, content BLOB NOT NULL,
                PRIMARY KEY(scope,sha));
              CREATE TABLE IF NOT EXISTS v_revision(
                scope TEXT NOT NULL REFERENCES v_scope(id), id TEXT NOT NULL,
                label TEXT NOT NULL, model_sha TEXT NOT NULL, manifest TEXT NOT NULL,
                technical TEXT NOT NULL, author TEXT NOT NULL, notes TEXT NOT NULL,
                verification TEXT, PRIMARY KEY(scope,id), UNIQUE(scope,label), UNIQUE(scope, model_sha));
              CREATE TABLE IF NOT EXISTS v_event(
                seq INTEGER PRIMARY KEY, scope TEXT NOT NULL REFERENCES v_scope(id),
                kind TEXT NOT NULL, id TEXT NOT NULL, details TEXT NOT NULL);
            """)

    @contextmanager
    def _tx(self):
        c = sqlite3.connect(str(self.db_path), isolation_level=None, timeout=5)
        c.row_factory = sqlite3.Row
        c.execute("PRAGMA foreign_keys=ON")
        try:
            c.execute("BEGIN IMMEDIATE")
            yield c
            c.commit()
        except BaseException:
            c.rollback()
            raise
        finally:
            c.close()

    def _proof(self, tok):
        require(type(tok) is str and len(tok) == 64 and digest(tok), "AUTH_REQUIRED")
        return hashed(tok.encode("ascii"))

    def _auth(self, c, scope, tok, allowed):
        require(slug(scope), "AUTH_REQUIRED")
        proof = self._proof(tok)
        for row in c.execute("SELECT role,proof FROM v_token WHERE scope=?", (scope,)):
            if row["role"] in allowed and hmac.compare_digest(row["proof"], proof):
                return row["role"]
        raise VisualDenied("AUTH_REQUIRED")

    def _event(self, c, scope, kind, id_, details):
        c.execute("INSERT INTO v_event(scope,kind,id,details) VALUES(?,?,?,?)", (scope,kind,id_,pack(details)))

    def create_scope(self, project, revision=None):
        """Trusted local provisioning only. A scope is permanently bound to one project."""
        require(slug(project), "INVALID_PROJECT")
        require(revision is None or slug(revision), "INVALID_REVISION")
        scope = secrets.token_hex(16)
        tokens = {x + "_token": secrets.token_hex(32) for x in sorted(ROLE)}
        with self._tx() as c:
            require(not c.execute("SELECT id FROM v_scope WHERE project=?", (project,)).fetchone(), "PROJECT_ALREADY_SCOPED")
            c.execute("INSERT INTO v_scope VALUES(?,?,NULL,NULL)", (scope,project))
            c.executemany("INSERT INTO v_token VALUES(?,?,?)",
                          [(scope,r,self._proof(tokens[r+"_token"])) for r in sorted(ROLE)])
            self._event(c,scope,"PROVISIONED",scope,{"project":project,"revision_hint":revision})
        return dict(tokens,scope=scope)

    def add_blob(self, scope, token, blob_bytes):
        """Trusted local ingestion of raw bytes. The vault never interprets or executes them."""
        require(type(blob_bytes) is bytes and 1 <= len(blob_bytes) <= MAX_BLOB, "INVALID_BLOB")
        d = hashed(blob_bytes)
        with self._tx() as c:
            role = self._auth(c,scope,token,{"owner","submit","verify"})
            existing=c.execute("SELECT actor FROM v_blob WHERE scope=? AND sha=?",(scope,d)).fetchone()
            if existing is None:
                total=c.execute("SELECT COALESCE(SUM(n),0) FROM v_blob WHERE scope=?",(scope,)).fetchone()[0]
                require(total + len(blob_bytes) <= MAX_SCOPE, "SCOPE_QUOTA")
                c.execute("INSERT INTO v_blob VALUES(?,?,?,?,?)",(scope,d,len(blob_bytes),role,sqlite3.Binary(blob_bytes)))
                self._event(c,scope,"BLOB_STORED",d,{"bytes":len(blob_bytes),"source_role":role})
            # A role cannot relabel a digest submitted by another role as independent evidence.
        return d

    def _blob(self,c,scope,hash_,role=None):
        row=c.execute("SELECT actor,n FROM v_blob WHERE scope=? AND sha=?",(scope,hash_)).fetchone()
        require(row is not None and row["n"]>0,"BLOB_NOT_OWNED")
        require(role is None or row["actor"]==role,"EVIDENCE_SOURCE_NOT_INDEPENDENT")

    def _checked_blob(self,c,scope,hash_):
        row=c.execute("SELECT n,content FROM v_blob WHERE scope=? AND sha=?",(scope,hash_)).fetchone()
        require(row is not None and 1 <= row["n"] <= MAX_BLOB,"BLOB_NOT_OWNED")
        content=row["content"]
        require(type(content) is bytes and len(content)==row["n"] and hashed(content)==hash_,"ARTIFACT_INTEGRITY_FAILURE")
        return content

    def read_revision_artifact(self, scope, token, revision_id, kind):
        """For trusted owner/verifier process, not MCP; bounded bytes of one approved role."""
        require(type(kind) is str and kind in {"model","render"},"INVALID_ARTIFACT_ROLE")
        with self._tx() as c:
            self._auth(c,scope,token,{"owner","verify"})
            m=json.loads(self._revision(c,scope,revision_id)["manifest"])
            return self._checked_blob(c,scope,m[kind+"_sha256"])

    def read_approved_reference(self, scope, token, reference_id):
        """Only pinned reference IDs can be retrieved; no arbitrary blob key or file path."""
        require(slug(reference_id),"UNKNOWN_REFERENCE")
        with self._tx() as c:
            self._auth(c,scope,token,{"owner","verify"})
            state=self._state(c,scope)
            b=json.loads(self._revision(c,scope,state["baseline_id"])["manifest"])
            require(reference_id in b["references"],"UNKNOWN_REFERENCE")
            return self._checked_blob(c,scope,b["references"][reference_id]["sha256"])

    def _state(self,c,scope):
        return c.execute("SELECT baseline_id,current_id FROM v_scope WHERE id=?",(scope,)).fetchone()

    def _revision(self,c,scope,id_):
        require(slug(id_),"UNKNOWN_REVISION")
        r=c.execute("SELECT * FROM v_revision WHERE scope=? AND id=?",(scope,id_)).fetchone()
        require(r is not None,"UNKNOWN_REVISION")
        return r

    def _manifest_artifacts(self,c,scope,manifest):
        self._blob(c,scope,manifest["model_sha256"])
        self._blob(c,scope,manifest["render_sha256"])
        for x in manifest["references"].values():
            self._blob(c,scope,x["sha256"],"owner")

    def set_baseline(self, scope, owner_token, manifest):
        base_schema(manifest)
        with self._tx() as c:
            self._auth(c,scope,owner_token,{"owner"})
            require(self._state(c,scope)["baseline_id"] is None,"BASELINE_LOCKED")
            self._manifest_artifacts(c,scope,manifest)
            self._blob(c,scope,manifest["model_sha256"],"owner")
            self._blob(c,scope,manifest["render_sha256"],"owner")
            m=manifest["policy"]["mapping"]
            if m is not None:
                self._blob(c,scope,m["sha256"],"owner")
                require(m["sha256"] not in {x["sha256"] for x in manifest["references"].values()}, "ARTIFACT_ROLE_COLLISION")
            require(not {manifest["model_sha256"],manifest["render_sha256"]}.intersection(
                    {x["sha256"] for x in manifest["references"].values()}),"ARTIFACT_ROLE_COLLISION")
            d=secrets.token_hex(16)
            c.execute("INSERT INTO v_revision VALUES(?,?,?,?,?,?,?,?,NULL)",
                      (scope,d,manifest["revision"],manifest["model_sha256"],pack(manifest),"BASELINE","OWNER_PINNED","[]"))
            c.execute("UPDATE v_scope SET baseline_id=?,current_id=? WHERE id=?",(d,d,scope))
            self._event(c,scope,"BASELINE_PINNED",d,{"revision":manifest["revision"]})
            return {"baseline_id":d,"active_id":d}

    def submit(self, scope, submit_token, manifest):
        candidate_schema(manifest)
        with self._tx() as c:
            self._auth(c,scope,submit_token,{"submit"})
            state=self._state(c,scope)
            require(state["current_id"] is not None and manifest["base_id"]==state["current_id"],"STALE_BASE")
            pinned=json.loads(self._revision(c,scope,state["baseline_id"])["manifest"])
            base=json.loads(self._revision(c,scope,state["current_id"])["manifest"])
            require(manifest["references"]==pinned["references"],"UNAPPROVED_REFERENCES")
            require(manifest["controls"]==base["controls"],"CONTROLS_CHANGED")
            require(set(manifest["objects"]).issubset(pinned["policy"]["allowed_objects"]),"OBJECT_SCOPE")
            m=pinned["policy"]["mapping"]
            require(manifest["mapping_sha256"]==(m["sha256"] if m else None),"UNAPPROVED_MAPPING")
            require(manifest["render_sha256"]!=base["render_sha256"],"UNCHANGED_RENDER")
            used=c.execute("SELECT 1 FROM v_revision WHERE scope=? AND (label=? OR model_sha=?)",
                           (scope,manifest["revision"],manifest["model_sha256"])).fetchone()
            require(not used,"DUPLICATE_REVISION_OR_MODEL")
            require(not {manifest["model_sha256"],manifest["render_sha256"]}.intersection(
                    {x["sha256"] for x in manifest["references"].values()} |
                    ({m["sha256"]} if m else set())),"ARTIFACT_ROLE_COLLISION")
            self._manifest_artifacts(c,scope,manifest)
            d=secrets.token_hex(16)
            c.execute("INSERT INTO v_revision VALUES(?,?,?,?,?,?,?,?,NULL)",
                      (scope,d,manifest["revision"],manifest["model_sha256"],pack(manifest),"NOT_RUN","PENDING","[]"))
            self._event(c,scope,"CANDIDATE_SUBMITTED",d,{"base":manifest["base_id"],"revision":manifest["revision"]})
            return {"candidate_id":d,"technical":"NOT_RUN","author":"PENDING"}

    def _matches(self,b,a,p,r):
        errors=[]
        def gate(test,code):
            if not test: errors.append(code)
        gate(r["reopened_base"] and r["reopened_candidate"],"INDEPENDENT_REOPEN_MISSING")
        gate((r["base_model_sha256"],r["candidate_model_sha256"],r["before_render_sha256"],r["after_render_sha256"])
             == (b["model_sha256"],a["model_sha256"],b["render_sha256"],a["render_sha256"]),"WRONG_ARTIFACT")
        gate(r["references"]==a["references"],"UNAPPROVED_REFERENCES")
        gate(r["before_controls"]==b["controls"]==a["controls"]==r["after_controls"],"CONTROLS_CHANGED")
        gate((r["before_geometry_sha256"],r["after_geometry_sha256"])==(b["geometry_sha256"],a["geometry_sha256"]),"GEOMETRY_NOT_REPRODUCED")
        gate(set(r["changed_objects"])==set(a["objects"]),"OBJECT_DIFF_MISMATCH")
        gate(r["changed_pixels"]>=p["min_changed_pixels"],"INSUFFICIENT_VISUAL_DELTA")
        if a["kind"]=="geometry":
            gate(r["after_geometry_sha256"]!=r["before_geometry_sha256"] and
                 r["geometry_delta_um"]>=p["min_geometry_delta_um"], "INSUFFICIENT_GEOMETRY_DELTA")
        else:
            gate(r["after_geometry_sha256"]==r["before_geometry_sha256"] and r["geometry_delta_um"]==0,
                 "UNREQUESTED_GEOMETRY_DELTA")
        mapping, measured = p["mapping"], r["semantic"]
        if mapping is None:
            gate(measured is None,"UNAPPROVED_SEMANTIC_CLAIM")
            semantic="NOT_CLAIMED"
        elif not measured:
            errors.append("SEMANTIC_MEASUREMENTS_MISSING"); semantic="BLOCKED"
        else:
            mark=len(errors)
            gate(measured["mapping_sha256"]==mapping["sha256"] and set(measured["reference_ids"])==set(mapping["reference_ids"]),
                 "UNAPPROVED_MAPPING")
            gate(set(measured["points"])==set(mapping["points"]),"SEMANTIC_POINT_SET_MISMATCH")
            gate(all(x["reference_id"]==mapping["points"].get(k) for k,x in measured["points"].items()),
                 "SEMANTIC_POINT_REFERENCE_MISMATCH")
            gate(all(x["state"]=="OBSERVED" for x in measured["points"].values()),"SEMANTIC_POINTS_UNOBSERVABLE")
            gate(all(x["error_mpx"]<=mapping["max_error_mpx"] for x in measured["points"].values()
                     if x["state"]=="OBSERVED"),"SEMANTIC_ERROR_OUT_OF_TOLERANCE")
            holdout=measured["holdout_errors_mpx"]
            gate(set(holdout)==set(mapping["calibration"]),"REGISTRATION_VIEW_SET_MISMATCH")
            for ref,criteria in mapping["calibration"].items():
                observations=holdout.get(ref,{})
                if set(observations)!=set(criteria["holdout"]):
                    gate(False,"REGISTRATION_HOLDOUT_SET_MISMATCH")
                    continue
                ordered=sorted(observations.values())
                n=len(ordered)
                twice_median=ordered[n//2]+ordered[(n-1)//2]
                gate(ordered[-1] <= criteria["max_error_mpx"] and
                     twice_median <= 2*criteria["median_error_mpx"], "REGISTRATION_OUT_OF_TOLERANCE")
            semantic="PASS" if len(errors)==mark and "CONTROLS_CHANGED" not in errors and "UNAPPROVED_REFERENCES" not in errors and "WRONG_ARTIFACT" not in errors and "INDEPENDENT_REOPEN_MISSING" not in errors else "FAIL"
        return errors,semantic

    def verify(self, scope, verify_token, candidate_id, receipt):
        receipt_schema(receipt)
        with self._tx() as c:
            self._auth(c,scope,verify_token,{"verify"})
            row=self._revision(c,scope,candidate_id)
            require(row["technical"]=="NOT_RUN" and row["author"]=="PENDING","CANDIDATE_TERMINAL")
            a=json.loads(row["manifest"])
            b=json.loads(self._revision(c,scope,a["base_id"])["manifest"])
            p=json.loads(self._revision(c,scope,self._state(c,scope)["baseline_id"])["manifest"])["policy"]
            self._blob(c,scope,receipt["evidence_sha256"],"verify")
            issues,semantic=self._matches(b,a,p,receipt)
            try:
                total,changed=pixel_counts(self._checked_blob(c,scope,b["render_sha256"]),
                                           self._checked_blob(c,scope,a["render_sha256"]))
                if (total,changed)!=(receipt["pixel_count"],receipt["changed_pixels"]):
                    issues.append("PIXEL_COUNT_NOT_REPRODUCED")
                if changed<p["min_changed_pixels"] and "INSUFFICIENT_VISUAL_DELTA" not in issues:
                    issues.append("INSUFFICIENT_VISUAL_DELTA")
            except VisualDenied as exc:
                issues.append(str(exc))
            technical="FAIL" if issues else "PASS"
            c.execute("UPDATE v_revision SET technical=?,notes=?,verification=? WHERE scope=? AND id=?",
                      (technical,pack(issues),pack({"semantic":semantic,"receipt":receipt}),scope,candidate_id))
            self._event(c,scope,"VERIFIED",candidate_id,{"technical":technical,"semantic":semantic,"issues":issues})
            return {"candidate_id":candidate_id,"technical":technical,"semantic":semantic,"author":row["author"],"issues":issues}

    def decide(self, scope, author_token, candidate_id, approve, reason_code):
        require(type(approve) is bool and type(reason_code) is str and reason_code in DECISION_REASONS and
                approve==(reason_code=="AUTHOR_ACCEPTED"),"INVALID_AUTHOR_DECISION")
        with self._tx() as c:
            self._auth(c,scope,author_token,{"author"})
            row=self._revision(c,scope,candidate_id)
            require(row["author"]=="PENDING","CANDIDATE_TERMINAL")
            state=self._state(c,scope)
            if approve:
                require(row["technical"]=="PASS","TECHNICAL_PASS_REQUIRED")
                require(json.loads(row["manifest"])["base_id"]==state["current_id"],"STALE_BASE")
                c.execute("UPDATE v_scope SET current_id=? WHERE id=?",(candidate_id,scope))
            author="APPROVED" if approve else "REJECTED"
            c.execute("UPDATE v_revision SET author=? WHERE scope=? AND id=?",(author,scope,candidate_id))
            self._event(c,scope,"AUTHOR_DECIDED",candidate_id,{"author":author,"reason":reason_code})
            return {"candidate_id":candidate_id,"technical":row["technical"],"author":author,
                    "active_id":candidate_id if approve else state["current_id"]}

    def rollback(self, scope, owner_token, target_id, expected_current):
        with self._tx() as c:
            self._auth(c,scope,owner_token,{"owner"})
            state=self._state(c,scope)
            require(slug(expected_current) and expected_current==state["current_id"] and
                    target_id!=expected_current,"STALE_ROLLBACK")
            r=self._revision(c,scope,target_id)
            lineage=set()
            cur=state["current_id"]
            while cur is not None:
                require(cur not in lineage,"INVALID_REVISION_LINEAGE")
                lineage.add(cur)
                cur=json.loads(self._revision(c,scope,cur)["manifest"]).get("base_id")
            require(target_id in lineage,"ROLLBACK_NOT_ANCESTOR")
            require((r["id"]==state["baseline_id"] and r["author"]=="OWNER_PINNED" and r["technical"]=="BASELINE") or
                    (r["author"]=="APPROVED" and r["technical"]=="PASS"),"ROLLBACK_NOT_ACCEPTED")
            m=json.loads(r["manifest"])
            self._manifest_artifacts(c,scope,m)
            for k in ("model_sha256","render_sha256"):
                self._checked_blob(c,scope,m[k])
            c.execute("UPDATE v_scope SET current_id=? WHERE id=?",(target_id,scope))
            self._event(c,scope,"ROLLED_BACK",target_id,{"previous_id":expected_current})
            return {"active_id":target_id,"previous_id":expected_current}

    def status(self, scope, submit_token, candidate_id=None):
        with self._tx() as c:
            self._auth(c,scope,submit_token,ROLE)
            state=self._state(c,scope)
            out={"scope":scope,"baseline_id":state["baseline_id"],"active_id":state["current_id"]}
            if candidate_id is not None:
                r=self._revision(c,scope,candidate_id)
                record=json.loads(r["verification"]) if r["verification"] else {}
                out.update(candidate_id=r["id"],revision=r["label"],model_sha256=r["model_sha"],
                           technical=r["technical"],author=r["author"],issues=json.loads(r["notes"]),
                           semantic=record.get("semantic","NOT_RUN"))
            return out
