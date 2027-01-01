import ctypes as c,os,sys
UL=c.c_ulong;V=c.c_void_p;L=c.CDLL(os.path.abspath(sys.argv[1]));p=V();L.C_GetFunctionList(c.byref(p));fl=(V*69).from_address(p.value)
def call(i,*a): return c.CFUNCTYPE(UL,*[type(x) if isinstance(x,c._SimpleCData) else V for x in a])(fl[i+1])(*a)
ref=lambda x:c.cast(c.byref(x),V); g=lambda n:c.c_int.in_dll(L,n); bad=0
def ck(n,ok,x=""):
    global bad; bad+=not ok; print("ok  " if ok else "FAIL",n,x)
def login(h,s): b=c.create_string_buffer(s); return call(18,h,UL(1),c.cast(b,V),UL(len(s)))
call(0,V(0)); h=UL(0); ck("Session",call(12,UL(1),UL(4),V(0),V(0),ref(h))==0)
v=g("mock_verify"); t=g("mock_tries")
ck("falsche PIN: 1 Versuch, PIN_INCORRECT",login(h,b"000000")==0xA0 and v.value==1 and t.value==7)
ck("richtige PIN nach DF01-Zustand",login(h,b"123456")==0 and v.value==2 and t.value==8)
ck("doppelter Login abgelehnt, nichts gesendet",login(h,b"123456")==0x100 and v.value==2)
def sign(mech,par,data):
    m=(UL*3)(mech,c.cast(par,V).value if par else 0,24 if par else 0); r=call(42,h,c.cast(m,V),UL(3))
    if r: return r,b""
    n=UL(0); d=c.create_string_buffer(data,len(data)); call(43,h,c.cast(d,V),UL(len(data)),V(0),ref(n)); s=c.create_string_buffer(n.value); r=call(43,h,c.cast(d,V),UL(len(data)),c.cast(s,V),ref(n)); return r,s.raw[:n.value]
r,s=sign(1,None,b"x"*51); ck("PKCS1-Signatur nutzt Alg 02",r==0 and len(s)==384 and g("mock_alg").value==2)
L.mock_foreign(); r,s=sign(1,None,b"x"*51); ck("fremder DF-Wechsel wird abgefangen",r==0 and len(s)==384)
L.mock_lostpin(); ck("PIN-Status auf Karte verloren -> NOT_LOGGED_IN",sign(1,None,b"x"*51)[0]==0x101 and login(h,b"123456")==0)
ck("Daten zu lang",sign(1,None,b"x"*84)[0]==0x21)
n=UL(9); call(7,UL(1),V(0),ref(n))
if n.value==2:
    for ha,mg,sl in ((0x250,2,32),(0x260,3,48),(0x270,4,64)):
        r,s=sign(0xD,(UL*3)(ha,mg,sl),b"h"*sl); ck("PSS SHA-%d %s"%(sl*8,"nutzt Alg 28" if sl==32 else "abgelehnt"),(r==0 and len(s)==384 and g("mock_alg").value==0x28) if sl==32 else r==0x71)
    ck("PSS falscher Salt abgelehnt",sign(0xD,(UL*3)(0x250,2,20),b"h"*32)[0]==0x71)
ck("Logout setzt Karte zurueck",call(19,h)==0 and g("mock_resets").value==1 and sign(1,None,b"x"*51)[0]==0x101)
t.value=2; k=v.value; ck("unter 3 Versuchen keine PIN-Pruefung",login(h,b"123456")==0xA4 and v.value==k)
t.value=0; ck("gesperrt erkannt",login(h,b"123456")==0xA4 and v.value==k); ck("keine unerwarteten Befehle",g("mock_bad").value==0)
call(1,V(0)); print("FEHLER:",bad); sys.exit(bad>0)
