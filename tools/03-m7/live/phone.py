"""Forward only touches in the local test canvas. No coordinates in logs."""
from http.server import BaseHTTPRequestHandler,HTTPServer
from pathlib import Path
import json,time,urllib.parse
from driver import command,log,event,wait

def interact(n):
    prefix="/"+Path("/proof/token").read_text().strip()+"/"
    instructions=[
        ("点正文空白处，等待系统键盘","N6 input focused"),
        ("点顶部第三个笑脸一次，等待保存","V5 storage.commit OK"),
        ("点顶部 Hide 收起键盘","view=720x1038"),
        ("点左下角拍照","V5 native prompt camera.capture"),
        ("在系统面板点 Allow once","V5 files.release OK"),
    ]
    index=0
    active=False
    pending=False
    ready=time.monotonic()
    pos=len(log())
    contacts=0
    class Handler(BaseHTTPRequestHandler):
        def log_error(self,*args):pass
        def log_message(self,*args):pass
        def reply(self,data=b"ok",mime="text/plain",hint=""):
            self.send_response(200)
            self.send_header("Content-Type",mime)
            self.send_header("Cache-Control","no-store")
            self.send_header("Referrer-Policy","no-referrer")
            self.send_header("X-Hint",urllib.parse.quote(hint))
            self.send_header("Content-Length",str(len(data)))
            self.end_headers()
            self.wfile.write(data)
        def do_GET(self):
            if self.path==prefix:
                print("page opened",n)
                return self.reply(Path("/proof/kit/page.html").read_bytes(),"text/html; charset=utf-8")
            if self.path!=prefix+"frame":return self.send_error(404)
            command("screendump",filename="/work/page.png",format="png")
            hint="已收到，请等待" if pending or time.monotonic()<ready else instructions[index][0]
            self.reply(Path("/work/page.png").read_bytes(),"image/png",f"第 {n}/3 轮 · {hint}")
        def do_POST(self):
            nonlocal pending,active,contacts,pos,ready
            if self.path!=prefix+"input" or not 0<int(self.headers.get("Content-Length",0))<96:return self.send_error(400)
            kind,x,y=json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            if kind not in ("begin","update","end") or not all(type(v)==int and 0<=v<=32767 for v in (x,y)):return self.send_error(400)
            if pending or time.monotonic()<ready:return self.reply()
            if kind=="begin" and not active:
                active=True
                pos=len(log())
            elif not active or kind=="begin":return self.reply()
            events=[event(kind,0)]
            if kind!="end":events.extend([event("data",0,"x",x),event("data",0,"y",y)])
            command("input-send-event",events=events)
            if kind=="end":
                pending=True
                ready=time.monotonic()
                active=False
                contacts+=1
                print("contact",contacts,"step",index+1,round(time.monotonic(),3))
            self.reply()
    print("PHONE READY",n)
    with HTTPServer(("0.0.0.0",18763),Handler) as server:
        server.timeout=.25
        deadline=time.monotonic()+1200
        while index<len(instructions):
            if time.monotonic()>deadline:raise TimeoutError("phone")
            server.handle_request()
            if not pending:continue
            if instructions[index][1] in log()[pos:]:
                print("step accepted",index+1)
                if index==1:assert "utf16=2 emoji=true" in log()[pos:]
                if index==4:assert "V5 decision OK" in log()[pos:] and "V5 storage.commit OK" in log()[pos:]
                index+=1
                pending=False
                ready=time.monotonic()+1.5
            elif time.monotonic()>ready+45:
                pending=False
                ready=time.monotonic()+1
