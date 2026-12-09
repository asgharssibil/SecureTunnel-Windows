import importlib.util
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest

spec=importlib.util.spec_from_file_location("qualification",Path(__file__).with_name("global-traffic-qualification.py"))
q=importlib.util.module_from_spec(spec)
spec.loader.exec_module(q)

class EvidenceTest(unittest.TestCase):
    def test_peer_evidence_required(self):
        with TemporaryDirectory() as root:
            run="a"*32
            samples=[]
            allowed=[]
            for family in (4,6):
                for transport in ("tcp","udp"):
                    for phase,mode in (("before","old"),("blocked","old"),("blocked","new"),("after","new")):
                        token=f"st:{run}:{phase}:{family}:{transport}:{mode}"
                        ok=phase!="blocked"
                        samples.append({"phase":phase,"family":family,"transport":transport,"socket":mode,"token":token,"echo":ok})
                        if ok: allowed.append(token)
            report=Path(root)/"report.json"
            log=Path(root)/"peer.txt"
            report.write_text(json.dumps({"run":run,"samples":samples,"supervisor_ok":True,"held_window_confirmed":True}))
            log.write_text("\n".join(allowed))
            args=SimpleNamespace(report=report,log=log)
            q.verify(args)
            log.write_text("\n".join(allowed+[samples[1]["token"]]))
            with self.assertRaises(RuntimeError): q.verify(args)
            log.write_text("\n".join(allowed[1:]))
            with self.assertRaises(RuntimeError): q.verify(args)

if __name__=="__main__":
    unittest.main()
