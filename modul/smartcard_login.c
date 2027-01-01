/* SPDX-License-Identifier: GPL-3.0-or-later
 * PKCS#11-Modul nur fuer die TLS-Anmeldung mit DATEV-SmartCard/mIDentity (TCOS 3, AID D27600007706).
 * Sendet ausschliesslich: SELECT, READ RECORD, MSE SET, VERIFY (je PIN-Eingabe genau einmal), PSO Compute Signature.
 * Liegt neben dem Modul das Programm 'pin-fenster', fragt das Modul die PIN beim Signieren selbst ab; sonst fragt der Browser.
 * Die PIN wird weder gespeichert noch protokolliert. Nichts wird auf die Karte geschrieben. */
#define _GNU_SOURCE
#include "p11.h"
#include <dlfcn.h>
#include <fcntl.h>
#include <errno.h>
#include <spawn.h>
#include <stdio.h>
#include <sys/wait.h>
#include <unistd.h>
#undef R_OK                    /* unistd.h: 4 = lesbar; hier steht R_OK fuer CKR_OK = 0 */
#include <pthread.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#define EXPORT __attribute__((visibility("default")))
#define MAXOBJ 8
#define MAXSESS 64
#define PINREF 0x03
#define MINTRIES 3          /* darunter verweigert das Modul die PIN-Pruefung */
#ifndef ALG_PKCS1
#define ALG_PKCS1 0x02      /* Karte ergaenzt PKCS#1-v1.5-Padding, Eingabe DigestInfo */
#endif
#ifndef ALG_PSS
#define ALG_PSS 0x28        /* RSA-PSS, SHA-256, MGF1-SHA-256, Salt 32, Eingabe = fertiger Hash (an der Karte gemessen) */
#endif
typedef struct { BY *der; size_t len; const BY *sub,*iss,*ser,*mod,*exp; size_t nsub,niss,nser,nmod,nexp; BY key; char label[64]; } CERT;
typedef struct { int used; UL flags; int find; UL fh[3*MAXOBJ]; int nf,pf; int sign; UL smech; int skey; UL slen; } SESS;
static pthread_mutex_t M=PTHREAD_MUTEX_INITIALIZER;
static int inited, loaded, login, own, asking; static char helper[4096]; static time_t cancelled; static pthread_cond_t CV=PTHREAD_COND_INITIALIZER; static SCH ctx, card; static int haveCtx, haveCard; static UL proto;
static CERT C[MAXOBJ]; static int nC; static SESS S[MAXSESS+1]; static char reader[256]; static BY atr[33]; static UL natr;
#define LOCK pthread_mutex_lock(&M)
#define RET(x) do{ RV _r=(x); pthread_mutex_unlock(&M); return _r; }while(0)
#define NEED if(!inited) RET(R_NOTINIT)

static void wipe(void *p,size_t n){ volatile BY *q=p; while(n--) *q++=0; }
static void pad(BY *d,size_t n,const char *s){ size_t l=strlen(s); if(l>n) l=n; memset(d,' ',n); memcpy(d,s,l); }

/* ---- Karte ---- */
static void dropcard(int reset){ if(haveCard) SCardDisconnect(card,reset?1:0); haveCard=0; login=0; }
static void unload(void){ for(int i=0;i<nC;i++) free(C[i].der); nC=0; loaded=0; }
static int present(void){
  if(haveCtx && SCardIsValidContext(ctx)){ dropcard(0); haveCtx=0; }
  if(!haveCtx){ if(SCardEstablishContext(2,0,0,&ctx)) return 0; haveCtx=1; }
  char b[2048]; UL n=sizeof b; int ok=0;
  if(!SCardListReaders(ctx,0,b,&n)) for(char *p=b;*p;p+=strlen(p)+1){
    RSTATE s; memset(&s,0,sizeof s); s.szReader=p;
    if(SCardGetStatusChange(ctx,0,&s,1) || !(s.ev&0x20)) continue;
    static const BY pre[12]={0x3B,0xBF,0x96,0x00,0x81,0x31,0xFE,0x5D,0x00,0x64,0x04,0x11};
    if(s.cbAtr<12||memcmp(s.atr,pre,12)) continue;
    if(strcmp(reader,p)||natr!=s.cbAtr||memcmp(atr,s.atr,natr)){ dropcard(0); unload(); if(strlen(p)>=sizeof reader) continue; strcpy(reader,p); natr=s.cbAtr; memcpy(atr,s.atr,natr); }
    ok=1; break; }
  if(!ok){ dropcard(0); unload(); reader[0]=0; natr=0; }
  return ok; }
/* Rueckgabe: SW oder -1. Die Antwort wird immer auf <=512 Byte begrenzt (Leser: max. 586 Byte je Nachricht). */
static int apdu(const BY *a,size_t n,BY *out,size_t *nout){
  BY r[1024]; UL k=sizeof r; IOREQ q={proto,sizeof q}; long e=SCardTransmit(card,&q,a,n,0,r,&k);
  if(e||k<2){ dropcard(0); return -1; }
  if(nout){ size_t m=k-2; if(m>*nout) m=*nout; if(out) memcpy(out,r,m); *nout=m; }
  return r[k-2]<<8|r[k-1]; }
static int sel(BY p1,UL fid){ BY a[]={0,0xA4,p1,0x0C,2,fid>>8,fid&255}; return apdu(a,7,0,0); }
/* DF01 immer ueber das MF waehlen: aus DF01 heraus liefert die Karte sonst 6A82. */
static int app(void){ return sel(0,0x3F00)==0x9000&&sel(1,0xDF01)==0x9000; }
static int begin(void){
  if(!present()) return 0;
  for(int t=0;t<2;t++){
    if(!haveCard){ if(SCardConnect(ctx,reader,2,3,&card,&proto)) return 0; haveCard=1; login=0; }
    long e=SCardBeginTransaction(card); if(!e) return 1;
    dropcard(0); }
  return 0; }
static void end(void){ if(haveCard) SCardEndTransaction(card,0); }
/* leere Statusabfrage, zaehlt nicht als Versuch: 0x63Cx = x Versuche uebrig. Die Karte meldet das auch NACH erfolgreicher PIN,
   die Abfrage sagt also nichts ueber den Anmeldezustand; der zeigt sich erst am Signaturbefehl (6982). */
static int pinstate(void){ BY a[]={0,0x20,0,PINREF}; return apdu(a,4,0,0); }

/* ---- DER ---- */
static const BY *tlv(const BY *p,const BY *e,int *tag,const BY **v,size_t *l){
  if(!p||e-p<2) return 0; *tag=*p++; size_t n=*p++; if(n&0x80){ int k=n&0x7f; if(!k||k>4||e-p<k) return 0; n=0; while(k--) n=n<<8|*p++; }
  if((size_t)(e-p)<n) return 0; *v=p; *l=n; return p+n; }
static int parse(CERT *c){
  const BY *v,*p,*e,*q; size_t l; int t;
  if(!tlv(c->der,c->der+c->len,&t,&v,&l)||t!=0x30) return 0;
  if(!tlv(v,v+l,&t,&v,&l)||t!=0x30) return 0; p=v; e=v+l;
  q=tlv(p,e,&t,&v,&l); if(!q) return 0; if(t==0xA0){ p=q; q=tlv(p,e,&t,&v,&l); if(!q) return 0; }
  c->ser=p; c->nser=q-p; p=q; p=tlv(p,e,&t,&v,&l);
  q=tlv(p,e,&t,&v,&l); if(!q) return 0; c->iss=p; c->niss=q-p;
  /* Name: letzter CN des Ausstellers */
  strcpy(c->label,"DATEV"); for(size_t i=0;i+5<c->niss;i++) if(!memcmp(c->iss+i,"\x06\x03\x55\x04\x03",5)){ size_t m=c->iss[i+6]; if(i+7+m<=c->niss&&m<32){ memcpy(c->label,"Anmeldung ",10); memcpy(c->label+10,c->iss+i+7,m); c->label[10+m]=0; } }
  p=q; q=tlv(p,e,&t,&v,&l); if(!q) return 0;
  const BY *w; size_t wl; const BY *na=tlv(v,v+l,&t,&w,&wl); if(!tlv(na,v+l,&t,&w,&wl)) return 0;
  time_t now=time(0); struct tm g; gmtime_r(&now,&g); char s[32]; strftime(s,sizeof s,t==0x17?"%y%m%d%H%M%SZ":"%Y%m%d%H%M%SZ",&g);
  if(wl<strlen(s)||memcmp(w,s,strlen(s))<0) return 0;            /* abgelaufen */
  p=q; q=tlv(p,e,&t,&v,&l); if(!q) return 0; c->sub=p; c->nsub=q-p; p=q;
  if(!tlv(p,e,&t,&v,&l)) return 0; e=v+l; p=tlv(v,e,&t,&v,&l); if(!tlv(p,e,&t,&v,&l)||t!=3||l<1) return 0;
  if(!tlv(v+1,v+l,&t,&v,&l)||t!=0x30) return 0; e=v+l;
  p=tlv(v,e,&t,&c->mod,&c->nmod); if(!p||t!=2) return 0; while(c->nmod&&!*c->mod){c->mod++;c->nmod--;}
  if(!tlv(p,e,&t,&c->exp,&c->nexp)||t!=2) return 0;
  return c->nmod==256||c->nmod==384||c->nmod==512; }

static int readcert(UL fid,BY rec,CERT *c){
  BY b[4096]; size_t n=256; BY a[]={0,0xB2,rec,4,0};
  if(sel(2,fid)!=0x9000||apdu(a,5,b,&n)!=0x9000||n<4||b[0]!=0x30||b[1]!=0x82) return 0;
  size_t L=(b[2]<<8|b[3])+4; if(L>sizeof b) return 0;
  while(n<L){ BY o[]={0,0xB3,rec,4,4,0x54,2,n>>8,n&255,0}; BY r[300]; size_t k=sizeof r; int sw=apdu(o,10,r,&k);
    if((sw!=0x9000&&sw!=0x6282)||!k) return 0; const BY *v=r; size_t l=k; int t;
    if(r[0]==0x53&&!tlv(r,r+k,&t,&v,&l)) return 0; if(l>L-n) l=L-n; if(!l) return 0; memcpy(b+n,v,l); n+=l; }
  c->der=malloc(L); if(!c->der) return 0; memcpy(c->der,b,L); c->len=L; return 1; }
/* Schluesselverzeichnis MF/0001: Tag 14 = Schluesselreferenz, Tag 19 = DF/EF/Record des Zertifikats. */
static int load(void){
  if(!present()) return 0; if(loaded) return 1; if(!begin()) return 0;
  struct { BY key; UL fid; BY rec; } L[64]; int n=0;
  if(sel(0,0x3F00)==0x9000&&sel(2,0x0001)==0x9000) for(int r=1;r<64&&n<64;r++){
    BY b[300]; size_t k=sizeof b; BY a[]={0,0xB2,r,4,0}; int sw=apdu(a,5,b,&k); if(sw!=0x9000) break;
    const BY *p=b,*v; size_t l; int t,key=-1,has=0; UL fid=0; BY rec=0;
    while(p<b+k&&(p=tlv(p,b+k,&t,&v,&l))){ if(t==0x14&&l==1) key=*v; if(t==0x1e) has=1; if(t==0x19&&l==5&&v[0]==0xDF&&v[1]==1){ fid=v[2]<<8|v[3]; rec=v[4]; } }
    if(has&&key>=0xA0&&key<0xD0&&rec){ L[n].key=key; L[n].fid=fid; L[n++].rec=rec; } }   /* A*,B*,C* = Anmelde-/Signaturschluessel */
  if(haveCard&&n&&app()) for(int all=getenv("SCL_ALLE_ZERTIFIKATE")!=0,g=all;g<2&&(all||!nC);g++) for(int i=0;i<n&&nC<MAXOBJ&&haveCard;i++){
    if(!all&&((L[i].key>>4)==0xA)!=(g==0)) continue;      /* zuerst Gruppe A (damit ist die Anmeldung erprobt), nur ersatzweise B und C */
    CERT *c=&C[nC]; memset(c,0,sizeof *c);
    if(readcert(L[i].fid,L[i].rec,c)){ if(parse(c)){ c->key=L[i].key; nC++; } else free(c->der); } }
  loaded=haveCard&&nC>0; if(!loaded) unload(); end(); return loaded; }

/* ---- Objekte: Handle = 1 + 3*i + {0 Zertifikat, 1 oeffentlich, 2 privat} ---- */
static RV attr(UL h,ATTR *a){
  if(h<1||h>(UL)3*nC) return R_OBJH; CERT *c=&C[(h-1)/3]; int k=(h-1)%3; if(k==2&&!login&&!own) return R_OBJH;
  static const BY T=1,F=0; UL u; const void *v=0; size_t n=0;
#define B(x) do{ v=(x)?&T:&F; n=1; }while(0)
#define U(x) do{ u=(x); v=&u; n=sizeof u; }while(0)
#define P(x,y) do{ v=(x); n=(y); }while(0)
  switch(a->type){
   case 0: U(k==0?1:k==1?2:3); break; case 1: B(1); break; case 2: B(k==2&&!own); break; case 0x170: B(0); break;
   case 3: P(c->label,strlen(c->label)); break; case 0x102: P(&c->key,1); break; case 0x101: P(c->sub,c->nsub); break;
   default: if(k==0) switch(a->type){ case 0x80: U(0); break; case 0x11: P(c->der,c->len); break; case 0x81: P(c->iss,c->niss); break; case 0x82: P(c->ser,c->nser); break; case 0x86: B(0); break; case 0x87: U(0); break; }
   else switch(a->type){ case 0x100: U(0); break; case 0x120: P(c->mod,c->nmod); break; case 0x122: P(c->exp,c->nexp); break; case 0x121: if(k==1) U(c->nmod*8); break; case 0x10C: case 0x163: B(0); break;
     case 0x10A: if(k==1) B(1); break; case 0x104: case 0x10B: case 0x106: if(k==1) B(0); break;
     case 0x103: case 0x164: case 0x165: if(k==2) B(1); break; case 0x108: if(k==2) B(1); break; case 0x105: case 0x107: case 0x109: case 0x162: case 0x202: if(k==2) B(0); break; } }
  if(!v){ a->len=(UL)-1; return R_ATTR_TYPE; }
  if(!a->pValue){ a->len=n; return R_OK; } if(a->len<n){ a->len=(UL)-1; return R_BUFSMALL; }
  memcpy(a->pValue,v,n); a->len=n; return R_OK; }
static SESS *ss(UL h){ return h>=1&&h<=MAXSESS&&S[h].used?&S[h]:0; }
#define SE SESS *s=ss(h); if(!s) RET(R_SESSH)

/* ---- PKCS#11 ---- */
static RV Init(void *a){ (void)a; LOCK; if(inited) RET(R_ALREADYINIT); inited=1; memset(S,0,sizeof S); cancelled=0;
  Dl_info d; own=0; if(dladdr((void*)Init,&d)&&d.dli_fname){ const char *e=strrchr(d.dli_fname,'/'); int l=e?(int)(e-d.dli_fname):0;
    if(l&&snprintf(helper,sizeof helper,"%.*s/pin-fenster",l,d.dli_fname)<(int)sizeof helper&&!access(helper,4)&&!getenv("SCL_KEIN_FENSTER")) own=1; }
  RET(R_OK); }
static RV Final(void *r){ LOCK; NEED; if(r) RET(R_ARGS); dropcard(login); unload(); if(haveCtx) SCardReleaseContext(ctx); haveCtx=0; reader[0]=0; natr=0; inited=0; RET(R_OK); }
static RV GetInfo(INFO *i){ LOCK; NEED; if(!i) RET(R_ARGS); memset(i,0,sizeof *i); i->cryptokiVersion=(VER){2,40}; pad(i->manufacturerID,32,"lokal"); pad(i->libraryDescription,32,"SmartCard-Anmeldung (Linux)"); i->libraryVersion=(VER){0,1}; RET(R_OK); }
static RV GetSlotList(BY tp,UL *l,UL *n){ LOCK; NEED; if(!n) RET(R_ARGS); UL k=(!tp||present())?1:0; if(l){ if(*n<k){ *n=k; RET(R_BUFSMALL);} if(k) l[0]=1; } *n=k; RET(R_OK); }
static RV GetSlotInfo(UL id,SLOTINFO *i){ LOCK; NEED; if(id!=1) RET(R_SLOT); if(!i) RET(R_ARGS); memset(i,0,sizeof *i); pad(i->slotDescription,64,"SmartCard-Login"); pad(i->manufacturerID,32,"KOBIL"); i->flags=2|4|(present()?1:0); RET(R_OK); }
static RV GetTokenInfo(UL id,TOKENINFO *i){ LOCK; NEED; if(id!=1) RET(R_SLOT); if(!i) RET(R_ARGS); if(!load()) RET(R_NOTOKEN);
  memset(i,0,sizeof *i); pad(i->label,32,"SmartCard-Login"); pad(i->manufacturerID,32,"TCOS"); pad(i->model,16,"TCOS3"); pad(i->serialNumber,16,"1");
  i->flags=2|(own?0:4)|8|0x400; i->maxPin=16; i->minPin=4; i->maxRW=i->nRW=i->totPub=i->freePub=i->totPriv=i->freePriv=(UL)-1; RET(R_OK); }
static const UL mechs[]={1,0xD}; static const UL nmech=ALG_PSS?2:1;
static RV GetMechList(UL id,UL *l,UL *n){ LOCK; NEED; if(id!=1) RET(R_SLOT); if(!n) RET(R_ARGS); if(l){ if(*n<nmech){*n=nmech; RET(R_BUFSMALL);} memcpy(l,mechs,nmech*sizeof(UL)); } *n=nmech; RET(R_OK); }
static RV GetMechInfo(UL id,UL m,MECHINFO *i){ LOCK; NEED; if(id!=1) RET(R_SLOT); if(!i) RET(R_ARGS); if(m!=1&&!(ALG_PSS&&m==0xD)) RET(R_MECH); *i=(MECHINFO){2048,4096,1|0x800}; RET(R_OK); }
static RV OpenSession(UL id,UL f,void *a,void *cb,UL *h){ (void)a;(void)cb; LOCK; NEED; if(id!=1) RET(R_SLOT); if(!h||!(f&4)) RET(R_ARGS); if(f&2) RET(R_WRITEPROT); if(!load()) RET(R_NOTOKEN);
  for(UL k=1;k<=MAXSESS;k++) if(!S[k].used){ memset(&S[k],0,sizeof S[k]); S[k].used=1; S[k].flags=f; *h=k; RET(R_OK); } RET(R_SESSCOUNT); }
static void lastclose(void){ for(int k=1;k<=MAXSESS;k++) if(S[k].used) return; if(login) dropcard(1); }
static RV CloseSession(UL h){ LOCK; NEED; SE; s->used=0; lastclose(); RET(R_OK); }
static RV CloseAll(UL id){ LOCK; NEED; if(id!=1) RET(R_SLOT); memset(S,0,sizeof S); lastclose(); RET(R_OK); }
static RV GetSessionInfo(UL h,SESSIONINFO *i){ LOCK; NEED; SE; if(!i) RET(R_ARGS); if(!present()){ s->used=0; RET(R_SESSH); } *i=(SESSIONINFO){1,login?1:0,s->flags,0}; RET(R_OK); }
/* Prueft die PIN genau einmal. */
static RV verify(const BY *pin,UL n){ if(n<4||n>16) return R_PINLEN;
  if(!begin()) return R_DEVREMOVED;
  RV r=R_DEVERR; int sw=-1; if(app()) sw=pinstate();
  if(sw==0x6983||((sw&0xFFF0)==0x63C0&&(sw&15)<MINTRIES)) r=R_PINLOCKED;          /* Schutz: letzte Versuche nicht verbrauchen */
  else if(sw==0x9000||(sw&0xFFF0)==0x63C0){
    BY a[5+16]={0,0x20,0,PINREF,n}; memcpy(a+5,pin,n); sw=apdu(a,5+n,0,0); wipe(a,sizeof a);   /* genau ein Versuch */
    if(sw==0x9000){ login=1; r=R_OK; } else if((sw&0xFFF0)==0x63C0) r=R_PINBAD; else if(sw==0x6983) r=R_PINLOCKED; else if(sw==0x6700||sw==0x6A80) r=R_PINLEN; }
  end(); return r; }
static RV Login(UL h,UL u,BY *pin,UL n){ LOCK; NEED; SE; (void)s; if(u!=1) RET(R_USERTYPE); if(login) RET(R_ALREADYIN); if(own&&!pin&&!n) RET(R_OK); if(!pin) RET(R_ARGS); RET(verify(pin,n)); }

/* ---- eigenes PIN-Fenster ---- */
static size_t dialog(int rest,int wrong,BY *pin){     /* ohne Sperre aufrufen; Laenge der PIN oder 0 = Abbruch */
  extern char **environ; static const char *const keep[]={"HOME=","USER=","DISPLAY=","WAYLAND_DISPLAY=","XAUTHORITY=","XDG_RUNTIME_DIR=","XDG_SESSION_TYPE=","XDG_CURRENT_DESKTOP=","XDG_DATA_DIRS=","LANG=","LC_","DBUS_SESSION_BUS_ADDRESS=","GDK_SCALE=","GDK_DPI_SCALE=",0};
  char *env[64]; int ne=0; for(char **e=environ;*e&&ne<61;e++) for(int i=0;keep[i];i++) if(!strncmp(*e,keep[i],strlen(keep[i]))){ env[ne++]=*e; break; }
  env[ne++]="PATH=/usr/bin:/bin"; env[ne]=0;
  char comm[32]="",who[32]="Der Browser",rs[8]; int f=open("/proc/self/comm",O_RDONLY|O_CLOEXEC); if(f>=0){ ssize_t k=read(f,comm,31); if(k<0) k=0; comm[k]=0; close(f); }
  if(!strncmp(comm,"firefox",7)) strcpy(who,"Firefox"); else if(!strncmp(comm,"chromium",8)) strcpy(who,"Chromium"); else if(!strncmp(comm,"chrome",6)) strcpy(who,"Chrome"); else if(!strncmp(comm,"brave",5)) strcpy(who,"Brave");
  snprintf(rs,sizeof rs,"%d",rest); char *av[]={"/usr/bin/python3","-I",helper,who,rs,wrong?"1":"0",0};
  int p[2]; if(pipe2(p,O_CLOEXEC)) return 0;
  posix_spawn_file_actions_t fa; posix_spawnattr_t at; sigset_t none; sigemptyset(&none); pid_t pid; int ok;
  posix_spawn_file_actions_init(&fa); posix_spawnattr_init(&at); posix_spawn_file_actions_addopen(&fa,0,"/dev/null",O_RDONLY,0); posix_spawn_file_actions_adddup2(&fa,p[1],1);
  posix_spawnattr_setsigmask(&at,&none); posix_spawnattr_setflags(&at,POSIX_SPAWN_SETSIGMASK);
  ok=!posix_spawn(&pid,av[0],&fa,&at,av,env); posix_spawn_file_actions_destroy(&fa); posix_spawnattr_destroy(&at); close(p[1]);
  BY b[64]; size_t n=0; if(ok) for(;;){ ssize_t k=read(p[0],b+n,sizeof b-n); if(k<0&&errno==EINTR) continue; if(k<=0) break; n+=k; if(n==sizeof b) break; }
  close(p[0]); if(ok) while(waitpid(pid,0,0)<0&&errno==EINTR);      /* ECHILD ist moeglich, falls der Browser Kindprozesse selbst einsammelt */
  size_t m=0; if(n>=7&&n<=19&&!memcmp(b,"OK\n",3)){ m=n-3; memcpy(pin,b+3,m); } wipe(b,sizeof b); return m; }
/* Mit Sperre aufrufen; gibt die Sperre frei, solange das Fenster offen ist, damit der Browser nicht einfriert. */
static RV ask(void){
  if(asking){ while(asking) pthread_cond_wait(&CV,&M); return login?R_OK:R_CANCEL; }
  if(cancelled&&time(0)-cancelled<4) return R_CANCEL;              /* Browser versucht es nach Abbruch oft sofort erneut */
  asking=1; RV r=R_CANCEL;
  for(int t=0,wrong=0;t<3;t++){
    int sw=-1; if(begin()){ if(app()) sw=pinstate(); end(); }
    if(sw==0x6983||((sw&0xFFF0)==0x63C0&&(sw&15)<MINTRIES)){ r=R_PINLOCKED; break; } if((sw&0xFFF0)!=0x63C0){ r=R_DEVREMOVED; break; }
    BY pin[32]; pthread_mutex_unlock(&M); size_t n=dialog(sw&15,wrong,pin); pthread_mutex_lock(&M);
    if(!inited){ wipe(pin,sizeof pin); r=R_NOTINIT; break; }
    if(!n){ cancelled=time(0); r=R_CANCEL; break; }
    r=verify(pin,n); wipe(pin,sizeof pin); if(r!=R_PINBAD) break; wrong=1; }
  asking=0; pthread_cond_broadcast(&CV); return r; }
static RV Logout(UL h){ LOCK; NEED; SE; (void)s; if(!login) RET(R_NOTIN); dropcard(1); RET(R_OK); }
static RV GetAttr(UL h,UL o,ATTR *a,UL n){ LOCK; NEED; SE; (void)s; RV r=R_OK; if(!load()) RET(R_DEVREMOVED); for(UL i=0;i<n;i++){ RV e=attr(o,a+i); if(e==R_OBJH) RET(e); if(e) r=e; } RET(r); }
static RV FindInit(UL h,ATTR *t,UL n){ LOCK; NEED; SE; if(s->find) RET(R_OPACTIVE); if(!load()) RET(R_DEVREMOVED); s->nf=s->pf=0;
  for(UL o=1;o<=(UL)3*nC;o++){ int ok=1; for(UL i=0;ok&&i<n;i++){ BY b[4096]; ATTR a={t[i].type,b,sizeof b}; if(attr(o,&a)||a.len!=t[i].len||memcmp(b,t[i].pValue,a.len)) ok=0; }
    if(ok&&(o-1)%3==2&&!login&&!own) ok=0; if(ok) s->fh[s->nf++]=o; } s->find=1; RET(R_OK); }
static RV Find(UL h,UL *o,UL m,UL *n){ LOCK; NEED; SE; if(!s->find) RET(R_OPNOTINIT); UL k=0; while(k<m&&s->pf<s->nf) o[k++]=s->fh[s->pf++]; *n=k; RET(R_OK); }
static RV FindFinal(UL h){ LOCK; NEED; SE; if(!s->find) RET(R_OPNOTINIT); s->find=0; RET(R_OK); }
static RV SignInit(UL h,MECH *m,UL k){ LOCK; NEED; SE; if(s->sign) RET(R_OPACTIVE); if(!m) RET(R_ARGS); if(!login&&!own) RET(R_NOTIN); if(k<1||k>(UL)3*nC||(k-1)%3!=2) RET(R_KEYH);
  if(m->mechanism==0xD&&ALG_PSS){ PSSPARAM *p=m->param; if(!p||m->plen!=sizeof *p) RET(R_MECHPARAM); if(p->hashAlg!=0x250||p->mgf!=2||p->sLen!=32) RET(R_MECHPARAM); s->slen=32; }
  else if(m->mechanism!=1) RET(R_MECH);
  s->smech=m->mechanism; s->skey=(k-1)/3; s->sign=1; RET(R_OK); }
static RV Sign(UL h,BY *d,UL n,BY *o,UL *no){ LOCK; NEED; SE; if(!s->sign) RET(R_OPNOTINIT); if(!no) RET(R_ARGS);
  if(s->skey>=nC){ s->sign=0; RET(R_DEVREMOVED); } CERT *c=&C[s->skey]; UL L=c->nmod; if(!o){ *no=L; RET(R_OK); } if(*no<L){ *no=L; RET(R_BUFSMALL); } s->sign=0;
  if(!d||(s->smech==1?n<1||n>83:n!=s->slen)) RET(R_DATALEN);
  UL mech=s->smech; int idx=s->skey; BY key=c->key; RV r=R_NOTIN;
  for(int t=0;t<2&&r==R_NOTIN;t++){
    if(!login){ if(!own) break; RV e=ask(); if(e) RET(e); if(!ss(h)||idx>=nC||C[idx].key!=key||C[idx].nmod!=L) RET(R_DEVREMOVED); }
    if(!begin()) RET(R_DEVREMOVED);
    r=R_DEVERR; if(!login) r=R_NOTIN; else {
      BY m[]={0,0x22,0x41,0xB6,6,0x80,1,mech==1?ALG_PKCS1:ALG_PSS,0x84,1,key};
      int ms=apdu(m,sizeof m,0,0); if(ms!=0x9000&&haveCard&&app()) ms=apdu(m,sizeof m,0,0);   /* andere Anwendung hat DF gewechselt */
      if(ms==0x9000){ BY a[7+83+2]={0,0x2A,0x9E,0x9A,0,n>>8,n&255}; memcpy(a+7,d,n); a[7+n]=L>>8; a[8+n]=L&255;
        BY b[600]; size_t k=sizeof b; int sw=apdu(a,9+n,b,&k); if(sw==0x9000&&k==L){ memcpy(o,b,L); *no=L; r=R_OK; } else if(sw==0x6982){ login=0; r=R_NOTIN; } } }
    end(); }
  RET(r); }
static RV ns(void){ return R_NOSUPP; }
static RV WaitSlot(UL f,UL *s,void *r){ (void)f;(void)s;(void)r; return R_NOSUPP; }

typedef RV (*FN)(void);
static RV GetFL(void **);
static struct { VER v; FN f[68]; } FL={{2,40},{
 (FN)Init,(FN)Final,(FN)GetInfo,(FN)GetFL,(FN)GetSlotList,(FN)GetSlotInfo,(FN)GetTokenInfo,(FN)GetMechList,(FN)GetMechInfo,
 ns/*InitToken*/,ns/*InitPIN*/,ns/*SetPIN*/,(FN)OpenSession,(FN)CloseSession,(FN)CloseAll,(FN)GetSessionInfo,ns,ns,(FN)Login,(FN)Logout,
 ns/*CreateObject*/,ns,ns,ns/*GetObjectSize*/,(FN)GetAttr,ns/*SetAttr*/,(FN)FindInit,(FN)Find,(FN)FindFinal,
 ns,ns,ns,ns, ns,ns,ns,ns, ns,ns,ns,ns,ns, (FN)SignInit,(FN)Sign,ns,ns,ns,ns, ns,ns,ns,ns,ns,ns, ns,ns,ns,ns, ns,ns,ns,ns,ns, ns,ns, ns,ns,(FN)WaitSlot }};
static RV GetFL(void **p){ if(!p) return R_ARGS; *p=&FL; return R_OK; }
EXPORT RV C_GetFunctionList(void **p){ return GetFL(p); }
