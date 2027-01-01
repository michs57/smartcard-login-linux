"""Eigenes PIN-Fenster: Ablauf mit Ersatz-Fensterprogramm und simulierter Karte."""
import ctypes as c,os,sys,tempfile,shutil,threading,time
d=tempfile.mkdtemp(); shutil.copy(sys.argv[1],d+"/libmock.so"); UL=c.c_ulong;V=c.c_void_p
# Ersatzfenster: nimmt die naechste Zeile aus 'antworten', protokolliert nur die Aufrufparameter
open(d+"/pin-fenster","w").write('''import os,sys,time
d=os.path.dirname(os.path.abspath(sys.argv[0])); a=open(d+"/antworten").read().split("\\n"); open(d+"/antworten","w").write("\\n".join(a[1:])); open(d+"/aufrufe","a").write(" ".join(sys.argv[1:])+" env="+",".join(sorted(k for k in os.environ if k.startswith(("LD_","SECRET"))))+"\\n")
time.sleep(.3)
if a[0]: sys.stdout.write("OK\\n"+a[0])
'''); os.environ["SECRET_X"]="1"
def ans(*x): open(d+"/antworten","w").write("\n".join(x))
calls=lambda: open(d+"/aufrufe").read().split("\n")[:-1] if os.path.exists(d+"/aufrufe") else []
L=c.CDLL(d+"/libmock.so");p=V();L.C_GetFunctionList(c.byref(p));fl=(V*69).from_address(p.value)
def call(i,*a): return c.CFUNCTYPE(UL,*[type(x) if isinstance(x,c._SimpleCData) else V for x in a])(fl[i+1])(*a)
ref=lambda x:c.cast(c.byref(x),V); g=lambda n:c.c_int.in_dll(L,n); bad=0
def ck(n,ok,x=""):
    global bad; bad+=not ok; print("ok  " if ok else "FAIL",n,x)
call(0,V(0)); h=UL(0); call(12,UL(1),UL(4),V(0),V(0),ref(h)); b=(c.c_ubyte*208)(); call(6,UL(1),c.cast(b,V)); ck("Browser fragt nicht selbst (kein LOGIN_REQUIRED)",not int.from_bytes(bytes(b[96:104]),"little")&4)
def sign(hh=h,obj=3):
    m=(UL*3)(1,0,0); r=call(42,hh,c.cast(m,V),UL(obj))
    if r: return r
    n=UL(512); e=c.create_string_buffer(b"x"*51,51); o=c.create_string_buffer(512); return call(43,hh,c.cast(e,V),UL(51),c.cast(o,V),ref(n))
v=g("mock_verify"); t=g("mock_tries")
ans(""); ck("Abbruch",sign()==0x50 and v.value==0); ck("sofortiger Wiederholversuch ohne neues Fenster",sign()==0x50 and len(calls())==1); time.sleep(4.1)
ans("000000","123456"); ck("falsch, dann richtig",sign()==0 and v.value==2 and t.value==8); k=calls(); ck("Fenster zeigt Restversuche und Fehler",k[1].split()[2:4]==["8","0"] and k[2].split()[2:4]==["7","1"],k[1:]); ck("Umgebung gefiltert",all(x.endswith("env=") for x in k))
ck("danach ohne neue PIN",sign()==0 and len(calls())==3)
L.mock_lostpin(); ans("123456"); ck("Karte abgemeldet -> Fenster erneut, Signatur ok",sign()==0 and len(calls())==4)
call(19,h); hs=[UL(0) for _ in range(5)]; [call(12,UL(1),UL(4),V(0),V(0),ref(x)) for x in hs]; ans("123456"); R=[]; T=[threading.Thread(target=lambda x=x:R.append(sign(x))) for x in hs]; [x.start() for x in T]; time.sleep(.1)
z=time.time(); si=(c.c_ubyte*112)(); call(5,UL(1),c.cast(si,V)); ck("Modul bleibt bedienbar, waehrend das Fenster offen ist",time.time()-z<.1); [x.join() for x in T]; ck("5 gleichzeitige Signaturen, ein Fenster",R==[0]*5 and len(calls())==5,(R,len(calls())))
call(19,h); t.value=2; w=v.value; ck("unter 3 Versuchen: kein Fenster, keine PIN",sign()==0xA4 and v.value==w and len(calls())==5)
t.value=4; ans("000000","111111"); ck("Schutz greift mitten im Ablauf",sign()==0xA4 and t.value==2)
call(1,V(0)); shutil.rmtree(d); print("FEHLER:",bad); sys.exit(bad>0)
