# Testet das Modul OHNE PIN: kein C_Login, keine Signatur.
import ctypes as c,sys,os,tempfile,threading,hashlib,subprocess
os.environ["SCL_ALLE_ZERTIFIKATE"]="1"; os.environ["SCL_KEIN_FENSTER"]="1"; so=os.path.abspath(sys.argv[1]); UL=c.c_ulong; bad=0
def ck(n,ok,x=""):
    global bad; bad+=not ok; print("ok  " if ok else "FAIL",n,x)
L=c.CDLL(so); p=c.c_void_p(); L.C_GetFunctionList(c.byref(p))
fl=(c.c_void_p*69).from_address(p.value); F=lambda i:c.CFUNCTYPE(UL)(fl[i+1])
def call(i,*a): f=c.CFUNCTYPE(UL,*[type(x) if isinstance(x,c._SimpleCData) else c.c_void_p for x in a])(fl[i+1]); return f(*a)
class A(c.Structure): _fields_=[("t",UL),("v",c.c_void_p),("l",UL)]
ck("vor Init",call(2,c.c_void_p(0))==0x190); ck("Init",call(0,c.c_void_p(0))==0)
n=UL(0); call(4,c.c_ubyte(1),c.c_void_p(0),c.cast(c.byref(n),c.c_void_p)); ck("Slot mit Karte",n.value==1)
h=UL(0); ck("RW-Session abgelehnt",call(12,UL(1),UL(6),c.c_void_p(0),c.c_void_p(0),c.cast(c.byref(h),c.c_void_p))==0xE2)
ck("Session",call(12,UL(1),UL(4),c.c_void_p(0),c.c_void_p(0),c.cast(c.byref(h),c.c_void_p))==0)
def find(cls):
    v=UL(cls); a=A(0,c.cast(c.byref(v),c.c_void_p),8); call(26,h,c.cast(c.byref(a),c.c_void_p),UL(1)); o=(UL*32)(); k=UL(0); call(27,h,c.cast(o,c.c_void_p),UL(32),c.cast(c.byref(k),c.c_void_p)); call(28,h); return list(o[:k.value])
def get(o,t):
    a=A(t,None,0); r=call(24,h,UL(o),c.cast(c.byref(a),c.c_void_p),UL(1))
    if r: return None
    b=c.create_string_buffer(a.l); a.v=c.cast(b,c.c_void_p); call(24,h,UL(o),c.cast(c.byref(a),c.c_void_p),UL(1)); return b.raw
certs=find(1); ck("3 Zertifikate",len(certs)==3,certs); ck("3 oeff. Schluessel",len(find(2))==3); ck("private Schluessel ohne Login verborgen",find(3)==[])
for o in certs:
    r=subprocess.run(["openssl","x509","-inform","der","-noout","-issuer","-enddate","-checkend","0","-modulus"],input=get(o,0x11),capture_output=True); t=r.stdout.decode()
    ck("Zertifikat "+get(o,3).decode()+" Key "+get(o,0x102).hex(),r.returncode==0 and get(o+1,0x120).hex().upper() in t,t.split("\n")[1])
m=(UL*3)(1,0,0); ck("Signieren ohne Login abgelehnt",call(42,h,c.cast(m,c.c_void_p),UL(3))==0x101)
ck("falsche Session",call(13,UL(99))==0xB3); ck("PIN zu kurz -> nichts gesendet",call(18,h,UL(1),c.cast(c.create_string_buffer(b"1"),c.c_void_p),UL(1))==0xA2)
e=[]; T=[threading.Thread(target=lambda:[e.append(get(certs[0],0x11)) for _ in range(200)]) for _ in range(6)]; [t.start() for t in T]; [t.join() for t in T]; ck("Threads",len(set(e))==1)
ck("Finalize",call(1,c.c_void_p(0))==0)
# NSS wie in Firefox
N=c.CDLL("libnss3.so"); d=tempfile.mkdtemp(); N.PK11_ListCerts.restype=c.c_void_p; N.SECMOD_LoadUserModule.restype=c.c_void_p; N.SECMOD_LoadUserModule.argtypes=[c.c_char_p,c.c_void_p,c.c_int]
N.PK11_ListCerts.argtypes=[c.c_int,c.c_void_p]; N.CERT_FilterCertListByUsage.argtypes=[c.c_void_p,c.c_int,c.c_int]
ck("NSS Init",N.NSS_NoDB_Init(d.encode())==0); mod=N.SECMOD_LoadUserModule(f'library="{so}" name="SmartCard-Login"'.encode(),None,0); ck("NSS laedt Modul",bool(mod))
def cnt(l):
    k=0; x=c.c_void_p.from_address(l).value
    while x!=l: k+=1; x=c.c_void_p.from_address(x).value
    return k
l=N.PK11_ListCerts(1,None); ck("NSS: Nutzerzertifikate",bool(l) and cnt(l)==3,cnt(l) if l else 0)
N.CERT_FilterCertListByUsage(l,0,0); ck("NSS: fuer TLS-Client geeignet",cnt(l)==3,cnt(l))
print("FEHLER:",bad); os._exit(bad>0)
