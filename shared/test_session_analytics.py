import unittest
from session_analytics import summarize,classify
class TestAnalytics(unittest.TestCase):
    def test_basics(self):
        rows=[]
        for i in ("1","2"):
            rows.extend([dict(role="assistant",context_total=100,parts=[dict(type="toolCallRequest",uniqueToolCallId=i,name="read_file_lines",parameters={"path":"x"})]),
                         dict(role="tool",parts=[dict(type="toolCallResult",uniqueToolCallId=i,result=[{"type":"text","text":"same"}])])])
        s=summarize(rows,"test")
        self.assertEqual(s["calls"],2);self.assertEqual(s["identical_read_results"],1);self.assertEqual(s["repeated_identical_arguments"],1)
        self.assertEqual(s["result_unknown"],2);self.assertEqual(s["context_estimate_peak"],100)
    def test_shell_headers(self):
        self.assertEqual(classify([{"type":"text","text":"Exit code: 0\nWall time: 0.1 seconds\nstdout:\nError: sample"}],"shell_command"),"success")
        self.assertEqual(classify("Exit code: 1\nWall time: 1 seconds","shell_command"),"error")
    def test_distinct_calls_and_errors(self):
        rows=[dict(role="assistant",parts=[dict(type="toolCallRequest",uniqueToolCallId="1",name="shell_command",parameters={"command":"x"})]),dict(role="tool",parts=[dict(type="toolCallResult",uniqueToolCallId="1",result={"isError":True})]),dict(role="assistant",parts=[dict(type="toolCallRequest",uniqueToolCallId="2",name="shell_command",parameters={"command":"x"})])]
        s=summarize(rows,"test")
        self.assertEqual(s["request_after_matching_error"],1);self.assertEqual(s["unpaired_requests"],1)
