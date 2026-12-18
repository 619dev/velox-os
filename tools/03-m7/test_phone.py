"""Local unit test only. No ADB, listening socket, or QEMU."""
import io
import json
import sys
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

sent=[]
driver=SimpleNamespace(command=lambda *a,**kw:sent.append(kw["events"]),log=lambda:log,event=lambda *args:args,wait=None)
sys.modules["driver"]=driver
sys.path.insert(0,str(Path(__file__).parent/"live"))
import phone  # noqa: E402

log=""
markers=["N6 input focused","utf16=2 emoji=true V5 storage.commit OK","view=720x1038","V5 native prompt camera.capture","V5 decision OK V5 storage.commit OK V5 files.release OK"]

class Stub:
    def __init__(self,addr,handler):
        self.handler=handler
    def __enter__(self):return self
    def __exit__(self,*args):pass
    def handle_request(self):
        global log
        phone.time.now+=2
        for kind in ("begin","end"):
            body=json.dumps([kind,100,200]).encode()
            req=SimpleNamespace(path="/test/input",headers={"Content-Length":len(body)},rfile=io.BytesIO(body),reply=lambda:None)
            self.handler.do_POST(req)
        if len(markers)==4 and phone.time.now==4:
            phone.time.now+=10
            return
        log+=markers.pop(0)

phone.time=SimpleNamespace(now=0,monotonic=lambda:phone.time.now)
with patch.object(phone,"HTTPServer",Stub),patch.object(Path,"read_text",return_value="test"):
    phone.interact(1)
assert len(sent)==10 and not markers
