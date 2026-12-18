from http.server import HTTPServer,BaseHTTPRequestHandler
from pathlib import Path
import json,time,re,hashlib,struct,urllib.parse
from display import command,key

prefix='/'+Path('/proof/token').read_text()+'/'
active=set()
contacts=0
frames=0
from guide import status
def guide():
    return status(Path('/work/serial.log').read_text(errors='replace'))

class Handler(BaseHTTPRequestHandler):
    def log_message(self,*args): pass
    def reply(self,body,mime,status=None):
        self.send_response(200)
        self.send_header('Content-Type',mime)
        self.send_header('Cache-Control','no-store')
        self.send_header('Referrer-Policy','no-referrer')
        if status: self.send_header('X-Status',urllib.parse.quote(json.dumps(status)))
        self.send_header('Content-Length',str(len(body)))
        self.end_headers()
        self.wfile.write(body)
    def do_GET(self):
        global frames
        if self.path==prefix:
            print('live page loaded',flush=True)
            return self.reply(Path('/live/page.html').read_bytes(),'text/html')
        if self.path!=prefix+'frame': return self.send_error(404)
        command('screendump',filename='/work/live.png',format='png')
        frames+=1
        self.reply(Path('/work/live.png').read_bytes(),'image/png',guide())
    def do_POST(self):
        global contacts
        if self.path!=prefix+'input' or not 0<int(self.headers.get('Content-Length',0))<96:
            return self.send_error(400)
        a=json.loads(self.rfile.read(int(self.headers['Content-Length'])))
        if len(a)==1 and a[0] in ('shift','f6','f10','scroll_lock','f11'):
            print('panel',a[0],contacts,round(time.monotonic(),3),flush=True)
            key(a[0])
        elif len(a)==4:
            kind,slot,x,y=a
            if kind not in ('begin','update','end') or not all(type(i)==int for i in (slot,x,y)) or not(0<=slot<10 and 0<=x<=32767 and 0<=y<=32767):
                return self.send_error(400)
            if kind=='begin':
                if slot in active: return self.send_error(409)
                active.add(slot)
                contacts+=1
            elif slot not in active: return self.send_error(409)
            def event(k,axis='x',value=0):
                return {'type':'mtt','data':{'type':k,'slot':slot,'tracking-id':101+slot if k!='end' else -1,'axis':axis,'value':value}}
            events=[event(kind)]
            if kind!='end': events.extend([event('data','x',x),event('data','y',y)])
            else:
                active.remove(slot)
                print('touch end',contacts,slot,round(time.monotonic(),3),flush=True)
            command('input-send-event',events=events)
        else: return self.send_error(400)
        self.reply(b'ok','text/plain')
print('bridge ready',flush=True)
with HTTPServer(('0.0.0.0',18762),Handler) as server:
    server.timeout=.5
    while not Path('/proof/finish').exists():
        server.handle_request()
print('frames',frames,'contacts',contacts)
key('f10')
time.sleep(2)
key('ret')
time.sleep(2)
key('f12')
