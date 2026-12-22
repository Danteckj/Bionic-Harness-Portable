"""Entry point using the existing Strata guard's transport and authentication."""
import argparse
from pathlib import Path
import sys
import time
import stage63_external_provider as v3
from stage63_profile import canonical, check, load_authority
from production_state import ProductionState, ProductionServer

def cli():
    p=argparse.ArgumentParser()
    p.add_argument('--profile',required=True,type=Path)
    p.add_argument('--profile-sha256',required=True)
    p.add_argument('--listen-port',type=int,required=True)
    p.add_argument('--upstream-port',type=int,required=True)
    p.add_argument('--receipt',type=Path,required=True)
    a=p.parse_args()
    state=server=None
    started=v3.instant()
    try:
        profile=v3.read_local_profile(a.profile,a.profile_sha256)
        check(profile.kind=='production-160k','NOT_A_PRODUCTION_PROFILE')
        check((a.listen_port,a.upstream_port)==(18098,18198),'WRONG_APPROVED_LOOPBACK_PORTS')
        v3.preflight_receipt(a.receipt)
        auth=sys.stdin.buffer.readline(v3.AUTH_BYTES+1)
        check(0<len(auth)<=v3.AUTH_BYTES and auth.endswith(b'\n'),'MISSING_BOUNDED_STDIN_AUTHORITY')
        lease,bearer=load_authority(auth,profile)
        models=v3.validate_models(profile,v3.local_json(a.upstream_port,'/v1/models'))
        def ready():
            h=v3.local_json(a.upstream_port,'/health')
            return h.get('loaded') is True and h.get('model')==profile.model_id and h.get('max_context')==profile.limits.context
        state=ProductionState(profile,bearer,models,
             lambda req,p,offer,end,abort: v3.call_upstream(a.upstream_port,req,p,offer,end,abort),
             Path.cwd()/'engine-start.stdout.log',Path.cwd()/'resource-live.json',readiness=ready)
        server=ProductionServer(state,a.listen_port)
        # Standard runtime resource watchdog remains the process owner.
        server.serve_forever(poll_interval=.3)
        return 0
    except Exception as e:
        print(canonical(dict(status='BLOCKED',reason=v3.public_error(e))).decode(),flush=True)
        return 2
    finally:
        if server:server.server_close()
        if state is not None:
            v3.create_receipt(a.receipt,dict(schema='bionic.stage64.terminal/1',started_at=started,ended_at=v3.instant(),
                                           status=state.telemetry(),events=list(state.events)))
if __name__=='__main__':raise SystemExit(cli())
