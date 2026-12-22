"""Portable fixtures for generic Blender character verification, not loaded user files."""
from contextlib import closing
from copy import deepcopy
import hashlib
from pathlib import Path
import sqlite3
import struct
import zlib
import tempfile
import unittest

from stage6_visual import VisualDenied, VisualStore

def sha(s):
    return hashlib.sha256(s.encode()).hexdigest()

def png(label, w=32, h=16):
    color=hashlib.sha256(label.encode()).digest()[:3]
    def chunk(tag, data):
        return struct.pack(">I",len(data))+tag+data+struct.pack(">I",zlib.crc32(tag+data))
    head=struct.pack(">IIBBBBB",w,h,8,2,0,0,0)
    return b"\x89PNG\r\n\x1a\n"+chunk(b"IHDR",head)+chunk(b"IDAT",zlib.compress((b"\0"+color*w)*h))+chunk(b"IEND",b"")

class VisualGate(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.db=Path(self.temp.name)/"visual.sqlite"
        self.store=VisualStore(self.db)
        self.auth=self.store.create_scope("studio")
        self.base=self.base_manifest()
        self.baseline_id=self.store.set_baseline(self.auth["scope"],self.auth["owner_token"],self.base)["baseline_id"]

    def call(self, operation, role, *args):
        return getattr(self.store,operation)(self.auth["scope"],self.auth[role+"_token"],*args)

    def upload(self, role, data):
        return self.call("add_blob",role,data)

    def base_manifest(self,mapped=False):
        refs={"front":{"role":"semantic_front","sha256":self.upload("owner",b"front ref approved")},
              "profile":{"role":"semantic_profile","sha256":self.upload("owner",b"profile ref approved")},
              "three-quarter":{"role":"visual_only","sha256":self.upload("owner",b"visual-only 3/4 ref")}}
        mapping={"sha256":self.upload("owner",b"locked point map"),
                 "reference_ids":["front","profile"],"max_error_mpx":3269,
                 "points":{**{"F%02d"%i:"front" for i in range(1,36)},
                           **{"P%02d"%i:"profile" for i in range(36,58)}},
                 "calibration":{"front":{"anchors":["F01","F02"],"holdout":["F26","F27","F28","F29"],
                                          "max_error_mpx":3269,"median_error_mpx":1961},
                                "profile":{"anchors":["P36","P37","P40"],"holdout":["P38","P39","P45"],
                                           "max_error_mpx":5297,"median_error_mpx":3178}}}
        return {
            "revision":"R12","model_sha256":self.upload("owner",b"original scene before edit"),
            "render_sha256":self.upload("owner",png("before render pixels")),
            "geometry_sha256":sha("locked mesh and transform before"),
            "controls":{"front":{k:sha("front "+k) for k in ("camera_sha256","lighting_sha256","pose_sha256","scale_sha256")}},
            "references":refs,
            "policy":{"min_geometry_delta_um":1000,"min_changed_pixels":128,"allowed_objects":["DemoTarget","Jaw"],
                      "mapping":mapping if mapped else None},
        }

    def new_scope(self, mapped):
        self.auth=self.store.create_scope("mapped-test" if mapped else "independent-test")
        self.base=self.base_manifest(mapped)
        self.baseline_id=self.call("set_baseline","owner",self.base)["baseline_id"]

    def candidate(self, label="R13", base_id=None):
        m=self.base["policy"]["mapping"]
        return {"revision":label,"base_id":base_id or self.baseline_id,
                "model_sha256":self.upload("submit",("synthetic scene "+label).encode()),
                "render_sha256":self.upload("submit",png("synthetic render "+label)),
                "geometry_sha256":sha("target mesh geometry "+label),"references":deepcopy(self.base["references"]),
                "controls":deepcopy(self.base["controls"]),"kind":"geometry","objects":["DemoTarget"],
                "mapping_sha256":m["sha256"] if m else None}

    def receipt(self, c, base=None):
        b=base or self.base
        m=self.base["policy"]["mapping"]
        semantic=({"mapping_sha256":m["sha256"],"reference_ids":m["reference_ids"].copy(),
                    "points":{k:{"state":"OBSERVED","error_mpx":1200,"reference_id":ref} for k,ref in m["points"].items()},
                   "holdout_errors_mpx":{ref:{k:1200 for k in crit["holdout"]} for ref,crit in m["calibration"].items()}} if m else None)
        return {"method":"reopen_pixels_v1","base_model_sha256":b["model_sha256"],"candidate_model_sha256":c["model_sha256"],
                "before_render_sha256":b["render_sha256"],"after_render_sha256":c["render_sha256"],
                "references":deepcopy(c["references"]),"before_controls":deepcopy(b["controls"]),"after_controls":deepcopy(c["controls"]),
                "before_geometry_sha256":b["geometry_sha256"],"after_geometry_sha256":c["geometry_sha256"],
                "geometry_delta_um":750000,"changed_objects":c["objects"].copy(),"changed_pixels":512,"pixel_count":512,
                "reopened_base":True,"reopened_candidate":True,
                "evidence_sha256":self.upload("verify",("independent reopened inspection "+c["revision"]).encode()),
                "semantic":semantic}

    def submitted(self,label="R13",base_id=None):
        c=self.candidate(label,base_id)
        return c,self.call("submit","submit",c)["candidate_id"]

    def verify_case(self, changes, expected, mapped=False):
        if mapped:
            self.new_scope(mapped)
        c,i=self.submitted()
        receipt=self.receipt(c)
        changes(receipt)
        v=self.call("verify","verify",i,receipt)
        self.assertEqual(v["technical"],"FAIL")
        self.assertIn(expected,v["issues"])
        self.assertEqual(self.call("status","submit")["active_id"],self.baseline_id)
        self.assertEqual(self.call("status","submit",i)["author"],"PENDING")

    def test_blender_style_non_semantic_candidate_then_author_decision(self):
        c,i=self.submitted()
        v=self.call("verify","verify",i,self.receipt(c))
        self.assertEqual((v["technical"],v["semantic"],v["author"]),("PASS","NOT_CLAIMED","PENDING"))
        self.assertEqual(self.call("status","submit")["active_id"],self.baseline_id)
        approved=self.call("decide","author",i,True,"AUTHOR_ACCEPTED")
        self.assertEqual((approved["active_id"],approved["author"]),(i,"APPROVED"))
        self.assertEqual(self.call("status","submit",i)["model_sha256"],c["model_sha256"])

    def test_reject_does_not_change_active_copy_raw_data_retained(self):
        c,i=self.submitted()
        self.call("verify","verify",i,self.receipt(c))
        r=self.call("decide","author",i,False,"NEEDS_REVISION")
        self.assertEqual((r["active_id"],r["author"]),(self.baseline_id,"REJECTED"))
        with self.assertRaisesRegex(VisualDenied,"CANDIDATE_TERMINAL"):
            self.call("decide","author",i,True,"AUTHOR_ACCEPTED")
        with closing(sqlite3.connect(self.db)) as con, con:
            row=con.execute("SELECT content FROM v_blob WHERE scope=? AND sha=?",
                           (self.auth["scope"],c["model_sha256"])).fetchone()
            original=con.execute("SELECT content FROM v_blob WHERE scope=? AND sha=?",
                           (self.auth["scope"],self.base["model_sha256"])).fetchone()
        self.assertEqual(row,(b"synthetic scene R13",))
        self.assertEqual(original,(b"original scene before edit",))

    def test_three_quarter_cannot_replace_approved_semantic_front(self):
        c=self.candidate()
        c["references"]["front"]["sha256"]=self.upload("submit",b"attractive generated front")
        with self.assertRaisesRegex(VisualDenied,"UNAPPROVED_REFERENCES"):
            self.call("submit","submit",c)
        raw=self.base_manifest(mapped=True)
        raw["policy"]["mapping"]["reference_ids"]=["three-quarter"]
        fresh=self.store.create_scope("bad-map")
        with self.assertRaisesRegex(VisualDenied,"INVALID_MAPPING"):
            self.store.set_baseline(fresh["scope"],fresh["owner_token"],raw)

    def test_actual_lighting_retarget_rejected_even_if_mesh_claim_differs(self):
        self.verify_case(lambda r:r["after_controls"]["front"].__setitem__("lighting_sha256",sha("longer shadow")),
                         "CONTROLS_CHANGED")

    def test_camera_pose_and_scale_must_be_locked_separately(self):
        for k in ("camera_sha256","pose_sha256","scale_sha256"):
            c=self.candidate("trial-"+k)
            c["controls"]["front"][k]=sha("retargeted "+k)
            with self.assertRaisesRegex(VisualDenied,"CONTROLS_CHANGED"):
                self.call("submit","submit",c)

    def test_no_geometry_pass_from_changed_pixels_or_identical_mesh(self):
        self.verify_case(lambda r:r.update(geometry_delta_um=0),"INSUFFICIENT_GEOMETRY_DELTA")
        self.new_scope(mapped=False)
        self.verify_case(lambda r:r.update(after_geometry_sha256=self.base["geometry_sha256"]),
                         "INSUFFICIENT_GEOMETRY_DELTA")

    def test_no_pass_without_independent_reopen(self):
        self.verify_case(lambda r:r.update(reopened_candidate=False),"INDEPENDENT_REOPEN_MISSING")

    def test_no_pass_if_other_objects_changed(self):
        self.verify_case(lambda r:r.update(changed_objects=["DemoTarget","Sentinel"]),"OBJECT_DIFF_MISMATCH")

    def test_position_change_requires_actual_visible_change(self):
        self.verify_case(lambda r:r.update(changed_pixels=0),"INSUFFICIENT_VISUAL_DELTA")

    def test_reported_pixel_count_recomputed_from_owned_png_bytes(self):
        self.verify_case(lambda r:r.update(changed_pixels=384),"PIXEL_COUNT_NOT_REPRODUCED")

    def test_non_png_has_no_visual_acceptance(self):
        c=self.candidate()
        c["render_sha256"]=self.upload("submit",b"arbitrary text labeled as a render")
        i=self.call("submit","submit",c)["candidate_id"]
        v=self.call("verify","verify",i,self.receipt(c))
        self.assertIn("INVALID_PNG",v["issues"])

    def test_wrong_artifact_is_not_cross_credited(self):
        self.verify_case(lambda r:r.update(after_render_sha256=sha("another run rendered elsewhere")),"WRONG_ARTIFACT")

    def test_57_point_guard_not_generic_54_of_57_pass(self):
        self.verify_case(lambda r:r["semantic"]["points"].pop("P54"),"SEMANTIC_POINT_SET_MISMATCH",mapped=True)

    def test_P54_hidden_jaw_angle_must_not_be_marked_pass(self):
        self.verify_case(lambda r:r["semantic"]["points"].__setitem__("P54",{"state":"UNOBSERVABLE","error_mpx":None,"reference_id":"profile"}),
                         "SEMANTIC_POINTS_UNOBSERVABLE",mapped=True)

    def test_alignment_failure_by_9_937_px_against_3_269_px(self):
        self.verify_case(lambda r:r["semantic"]["holdout_errors_mpx"]["front"].__setitem__("F27",9937),
                         "REGISTRATION_OUT_OF_TOLERANCE",mapped=True)

    def test_alignment_anchors_cannot_replace_independent_holdout(self):
        self.verify_case(lambda r:r["semantic"]["holdout_errors_mpx"]["front"].update(F01=0),
                         "REGISTRATION_HOLDOUT_SET_MISMATCH",mapped=True)

    def test_point_cannot_be_substituted_from_another_even_approved_view(self):
        self.verify_case(lambda r:r["semantic"]["points"]["P54"].update(reference_id="front"),
                         "SEMANTIC_POINT_REFERENCE_MISMATCH",mapped=True)

    def test_all_57_mapped_points_reproduced_still_needs_author(self):
        self.new_scope(mapped=True)
        c,i=self.submitted()
        v=self.call("verify","verify",i,self.receipt(c))
        self.assertEqual((v["technical"],v["semantic"],v["author"]),("PASS","PASS","PENDING"))

    def test_semantic_cannot_be_claimed_from_unapproved_source_or_mapping(self):
        self.verify_case(lambda r:r["semantic"].update(reference_ids=["three-quarter"]),"UNAPPROVED_MAPPING",mapped=True)

    def test_submitter_cannot_self_verify_or_author_approve(self):
        c,i=self.submitted()
        r=self.receipt(c)
        with self.assertRaisesRegex(VisualDenied,"AUTH_REQUIRED"):
            self.call("verify","submit",i,r)
        with self.assertRaisesRegex(VisualDenied,"AUTH_REQUIRED"):
            self.call("decide","submit",i,True,"AUTHOR_ACCEPTED")
        fake=self.upload("submit",b"fabricated measurement")
        self.assertEqual(fake,self.upload("verify",b"fabricated measurement"))
        with self.assertRaisesRegex(VisualDenied,"EVIDENCE_SOURCE_NOT_INDEPENDENT"):
            self.call("verify","verify",i,dict(r,evidence_sha256=fake))
        self.assertEqual(self.call("status","submit",i)["technical"],"NOT_RUN")

    def test_duplicate_revision_label_and_model_rejected(self):
        c,i=self.submitted()
        other=self.candidate("R14")
        with self.assertRaisesRegex(VisualDenied,"DUPLICATE_REVISION_OR_MODEL"):
            self.call("submit","submit",dict(other,revision="R13"))
        with self.assertRaisesRegex(VisualDenied,"DUPLICATE_REVISION_OR_MODEL"):
            self.call("submit","submit",dict(other,model_sha256=c["model_sha256"]))
        with self.assertRaisesRegex(VisualDenied,"DUPLICATE_REVISION_OR_MODEL"):
            self.call("submit","submit",dict(other,model_sha256=self.base["model_sha256"]))
        self.assertEqual(self.call("status","submit",i)["author"],"PENDING")

    def test_approved_lineage_only_for_rollback_and_cas(self):
        c,i=self.submitted()
        self.call("verify","verify",i,self.receipt(c))
        self.call("decide","author",i,True,"AUTHOR_ACCEPTED")
        d,j=self.submitted("R14",i)
        with self.assertRaisesRegex(VisualDenied,"ROLLBACK_NOT_ANCESTOR"):
            self.call("rollback","owner",j,i)
        with self.assertRaisesRegex(VisualDenied,"STALE_ROLLBACK"):
            self.call("rollback","owner",self.baseline_id,j)
        self.call("verify","verify",j,self.receipt(d,c))
        self.call("decide","author",j,True,"AUTHOR_ACCEPTED")
        self.assertEqual(self.call("rollback","owner",i,j)["active_id"],i)
        self.assertEqual(self.call("rollback","owner",self.baseline_id,i)["active_id"],self.baseline_id)
        self.assertEqual(self.call("status","submit",j)["author"],"APPROVED")

    def test_concurrent_sibling_author_does_not_promote_stale_base(self):
        c,i=self.submitted("R13")
        d,j=self.submitted("R14")
        self.call("verify","verify",i,self.receipt(c))
        self.call("verify","verify",j,self.receipt(d))
        self.call("decide","author",i,True,"AUTHOR_ACCEPTED")
        with self.assertRaisesRegex(VisualDenied,"STALE_BASE"):
            self.call("decide","author",j,True,"AUTHOR_ACCEPTED")
        self.assertEqual(self.call("status","submit")["active_id"],i)

    def test_path_or_freeform_payload_denied_and_scope_not_traversable(self):
        c=self.candidate()
        with self.assertRaisesRegex(VisualDenied,"INVALID_SCHEMA"):
            self.call("submit","submit",dict(c,raw_path="/tmp/output.blend"))
        with self.assertRaisesRegex(VisualDenied,"INVALID_IDENTITY"):
            self.call("submit","submit",dict(c,revision="../overwrite"))
        other=self.store.create_scope("another-project")
        with self.assertRaisesRegex(VisualDenied,"AUTH_REQUIRED"):
            self.store.status(other["scope"],self.auth["submit_token"])
        with self.assertRaisesRegex(VisualDenied,"UNKNOWN_REVISION"):
            self.store.status(other["scope"],other["submit_token"],self.baseline_id)

    def test_blob_from_another_vault_scope_not_available(self):
        c=self.candidate()
        other=self.store.create_scope("foreign-blob")
        invalid=self.store.add_blob(other["scope"],other["submit_token"],b"foreign model bytes")
        with self.assertRaisesRegex(VisualDenied,"BLOB_NOT_OWNED"):
            self.call("submit","submit",dict(c,model_sha256=invalid))

    def test_review_approval_cannot_compensate_for_failed_verification(self):
        c,i=self.submitted()
        v=self.call("verify","verify",i,dict(self.receipt(c),geometry_delta_um=3))
        self.assertEqual(v["technical"],"FAIL")
        with self.assertRaisesRegex(VisualDenied,"TECHNICAL_PASS_REQUIRED"):
            self.call("decide","author",i,True,"AUTHOR_ACCEPTED")
        self.assertEqual(self.call("status","submit")["active_id"],self.baseline_id)

    def test_rollback_rejects_modified_bytes_even_same_length(self):
        c,i=self.submitted()
        self.call("verify","verify",i,self.receipt(c))
        self.call("decide","author",i,True,"AUTHOR_ACCEPTED")
        original=b"original scene before edit"
        with closing(sqlite3.connect(self.db)) as con, con:
            con.execute("UPDATE v_blob SET content=? WHERE scope=? AND sha=?",
                        (b"X"*len(original),self.auth["scope"],self.base["model_sha256"]))
        with self.assertRaisesRegex(VisualDenied,"ARTIFACT_INTEGRITY_FAILURE"):
            self.call("rollback","owner",self.baseline_id,i)
        self.assertEqual(self.call("status","submit")["active_id"],i)

    def test_trusted_verifier_can_read_exact_bound_bytes_not_arbitrary_file_or_role(self):
        self.assertEqual(self.call("read_revision_artifact","verify",self.baseline_id,"model"),
                         b"original scene before edit")
        self.assertEqual(self.call("read_approved_reference","verify","front"),b"front ref approved")
        with self.assertRaisesRegex(VisualDenied,"AUTH_REQUIRED"):
            self.call("read_approved_reference","submit","front")
        with self.assertRaisesRegex(VisualDenied,"INVALID_ARTIFACT_ROLE"):
            self.call("read_revision_artifact","owner",self.baseline_id,"../../input")

    def test_appearance_can_change_render_but_not_geometry(self):
        c=self.candidate()
        c.update(kind="appearance",geometry_sha256=self.base["geometry_sha256"])
        i=self.call("submit","submit",c)["candidate_id"]
        v=self.call("verify","verify",i,dict(self.receipt(c),geometry_delta_um=0))
        self.assertEqual(v["technical"],"PASS")
        a=self.candidate("R14")
        a["kind"]="appearance"
        j=self.call("submit","submit",a)["candidate_id"]
        v=self.call("verify","verify",j,self.receipt(a))
        self.assertIn("UNREQUESTED_GEOMETRY_DELTA",v["issues"])

    def test_durable_store_reopens_project_and_approval(self):
        c,i=self.submitted()
        self.call("verify","verify",i,self.receipt(c))
        self.call("decide","author",i,True,"AUTHOR_ACCEPTED")
        self.store=VisualStore(self.db)
        self.assertEqual(self.call("status","submit",i)["active_id"],i)
        self.assertEqual(self.call("status","author",i)["author"],"APPROVED")

if __name__=="__main__":
    unittest.main()
