"""Synthetic event-stream fixtures only; no model, server or real log subscription."""
import contextlib
import io
import json
import sys
import unittest
from unittest.mock import patch
from engine_observer import MarkerObserver,capture

MARKER='CF-TASK-UNIQUE-20261222'


def event(kind,**data):return json.dumps({'timestamp':1,'data':{'type':'llm.prediction.'+kind,**data}}).encode()


def inp(**extra):return event('input',input='private prompt: '+MARKER,modelPath='private-model-path',modelIdentifier='model-a',**extra)


def out(**extra):return event('output',output='private output',modelIdentifier='model-a',**extra)


class EngineObserverTests(unittest.TestCase):
    def test_exact_correlation_and_privacy(self):
        observer=MarkerObserver(MARKER)
        observer.feed(inp(requestId='request-a',predictionId='prediction-a'))
        observer.feed(out(requestId='request-a',predictionId='unrelated',stats={'promptTokensCount':99999}))
        observer.feed(out(requestId='request-a',predictionId='prediction-a',stats={'promptTokensCount':14128,'predictedTokensCount':15,'totalTokensCount':14143,'timeToFirstTokenSec':3.2,'stopString':'private stop string'}))
        r=observer.finish()
        self.assertEqual(r['quality'],'ENGINE_REPORTED_AGGREGATE_MARKER_CORRELATED');self.assertEqual(r['input_tokens'],14128);self.assertEqual(r['ignored_outputs'],1)
        self.assertEqual(r['stats']['output_tokens'],15);self.assertEqual(r['stats']['time_to_first_token_sec'],3.2)
        self.assertIsNone(r['session_id']);self.assertFalse(r['independently_verified']);s=json.dumps(r)
        for private in (MARKER,'private prompt','private output','private-model-path','private stop string','model-a','request-a','prediction-a','99999'):self.assertNotIn(private,s)

    def test_installed_shape_missing_id_is_unknown_even_if_stats_follow(self):
        observer=MarkerObserver(MARKER);observer.feed(inp());self.assertTrue(observer.done)
        observer.feed(out(stats={'promptTokensCount':14128}));r=observer.finish()
        self.assertEqual(r['quality'],'UNKNOWN');self.assertEqual(r['status'],'MARKED_INPUT_HAS_NO_PROVIDER_ID');self.assertIsNone(r['input_tokens']);self.assertIsNone(r['stats'])

    def test_substring_marker_does_not_match_and_output_marker_ignored(self):
        observer=MarkerObserver(MARKER)
        observer.feed(event('input',input=MARKER+'-other',requestId='r1'));observer.feed(event('input',input='prefix-'+MARKER,requestId='r2'))
        observer.feed(event('output',output=MARKER,requestId='r2',stats={'promptTokensCount':123}));r=observer.finish()
        self.assertEqual(r['status'],'NO_EXACT_MARKER_INPUT');self.assertEqual(r['matched_inputs'],0);self.assertIsNone(r['input_tokens'])

    def test_concurrent_matching_inputs_are_ambiguous(self):
        observer=MarkerObserver(MARKER);observer.feed(inp(requestId='r1'));observer.feed(inp(requestId='r2'));observer.feed(out(requestId='r1',stats={'promptTokensCount':12}));r=observer.finish()
        self.assertEqual(r['status'],'AMBIGUOUS_MULTIPLE_MARKED_INPUTS');self.assertIsNone(r['input_tokens'])

    def test_request_alone_works_when_no_prediction_id_and_missing_output_id_unknown(self):
        observer=MarkerObserver(MARKER);observer.feed(inp(request_id='r1'));observer.feed(out(stats={'promptTokensCount':10}));r=observer.finish()
        self.assertEqual(r['status'],'MATCHED_INPUT_NO_CORRELATED_OUTPUT');self.assertIsNone(r['input_tokens'])
        ok=MarkerObserver(MARKER);ok.feed(inp(request_id='r1'));ok.feed(out(request_id='r1',stats={'promptTokensCount':10}));self.assertEqual(ok.finish()['input_tokens'],10)

    def test_prediction_id_required_if_present(self):
        observer=MarkerObserver(MARKER);observer.feed(inp(requestId='r1',predictionId='p1'));observer.feed(out(requestId='r1',stats={'promptTokensCount':50}));self.assertIsNone(observer.finish()['input_tokens'])
        conflict=MarkerObserver(MARKER);conflict.feed(inp(requestId='r1',predictionId='p1'));conflict.feed(out(requestId='r2',predictionId='p1',stats={'promptTokensCount':50}));self.assertEqual(conflict.finish()['status'],'MATCHED_ID_PROVIDER_CONFLICT')

    def test_counter_absent_invalid_and_conflicting_model(self):
        for stats in ({},{'promptTokensCount':True},{'promptTokensCount':10,'predictedTokensCount':8,'totalTokensCount':3}):
            observer=MarkerObserver(MARKER);observer.feed(inp(requestId='r1'));observer.feed(out(requestId='r1',stats=stats));self.assertEqual(observer.finish()['status'],'MATCHED_OUTPUT_COUNTERS_UNAVAILABLE_OR_INVALID')
        observer=MarkerObserver(MARKER);observer.feed(inp(requestId='r1'));observer.feed(event('output',requestId='r1',modelIdentifier='model-b',stats={'promptTokensCount':10}));self.assertEqual(observer.finish()['status'],'MATCHED_ID_MODEL_CONFLICT')

    def test_inconsistent_nested_id_and_duplicate_json_fail_closed(self):
        a=MarkerObserver(MARKER);a.feed(json.dumps({'requestId':'wrong','data':{'type':'llm.prediction.input','input':MARKER,'requestId':'right'}}).encode());self.assertEqual(a.finish()['status'],'INVALID_PROVIDER_ID')
        a=MarkerObserver(MARKER);a.feed(('{'+'"type":"llm.prediction.input","input":"'+MARKER+'","requestId":"a","requestId":"b"}').encode());self.assertEqual(a.finish()['status'],'MALFORMED_MARKED_EVENT')

    def test_bounded_subprocess_driver_with_fixture_no_raw_outputs(self):
        rows=[inp(requestId='r1').decode(),out(requestId='r1',stats={'promptTokensCount':42}).decode()]
        code='import sys,time\n'+''.join('print('+repr(x)+',flush=True)\n' for x in rows)+'time.sleep(20)\n'
        printed=io.StringIO();errors=io.StringIO()
        with patch('engine_observer._observer_command',return_value=[sys.executable,'-c',code]),contextlib.redirect_stdout(printed),contextlib.redirect_stderr(errors):
            r=capture(MARKER,seconds=3)
        self.assertEqual(r['input_tokens'],42);self.assertTrue(r['observer_process_closed']);self.assertEqual(printed.getvalue(),'');self.assertEqual(errors.getvalue(),'')
        with patch('engine_observer._observer_command',return_value=[sys.executable,'-c','import time;time.sleep(20)']):r=capture(MARKER,seconds=1)
        self.assertEqual(r['status'],'NO_MODEL_EVENTS');self.assertTrue(r['observer_process_closed']);self.assertLess(r['observation_elapsed_seconds'],5)

if __name__=='__main__':unittest.main()
