"""Public placeholders cannot authorize private review or installed model actions."""
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0,str(Path(__file__).resolve().parent/'deployed'))
import pinned_review_worker as worker
import q4_runtime as runtime

class PublicPins(unittest.TestCase):
    def test_request_refused_before_private_validation(self):
        with self.assertRaisesRegex(worker.Stop,'UNCONFIGURED_PRIVATE_REVIEW_PINS'):
            worker.check_request({'schema':worker.REQUEST,'task':worker.TASK})

    def test_inspection_refused_before_any_host_access(self):
        with patch.object(runtime,'stage_identity') as probe:
            with self.assertRaisesRegex(worker.Stop,'UNCONFIGURED_PRIVATE_REVIEW_PINS'):
                worker.ready_windows()
            probe.assert_not_called()

    def test_model_pins_refused_before_any_host_access(self):
        with self.assertRaisesRegex(runtime.Stop,'UNCONFIGURED_PRIVATE_MODEL_PINS'):
            runtime.stage_identity()

if __name__=='__main__':unittest.main()
