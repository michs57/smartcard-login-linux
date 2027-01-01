/* Simulierte Karte (nur Test): DF-Zustand, PIN-Zaehler und Statuscodes wie an der echten Karte gemessen. */
#pragma GCC visibility push(default)
#include "p11.h"
#pragma GCC visibility pop
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#define X __attribute__((visibility("default")))
X int mock_tries=8, mock_verify=0, mock_resets=0, mock_bad=0; X int mock_alg=0; static int df,ok,ef,mse;
void *PEM_read_PrivateKey(FILE*,void*,void*,void*); void *EVP_PKEY_CTX_new(void*,void*); int EVP_PKEY_sign_init(void*); int EVP_PKEY_CTX_ctrl_str(void*,const char*,const char*); int EVP_PKEY_sign(void*,BY*,size_t*,const BY*,size_t); void EVP_PKEY_CTX_free(void*);
static size_t rsign(int alg,const BY*d,size_t n,BY*o){ static void*key; if(!key){ char p[600]; snprintf(p,sizeof p,"%s/key.pem",getenv("MOCK_CERTS")); FILE*f=fopen(p,"rb"); if(!f) return 0; key=PEM_read_PrivateKey(f,0,0,0); fclose(f); }
  void*c=EVP_PKEY_CTX_new(key,0); size_t l=512; int r=EVP_PKEY_sign_init(c)>0; if(alg==0x28){ r=r&&EVP_PKEY_CTX_ctrl_str(c,"digest","sha256")>0&&EVP_PKEY_CTX_ctrl_str(c,"rsa_padding_mode","pss")>0&&EVP_PKEY_CTX_ctrl_str(c,"rsa_pss_saltlen","32")>0; } else r=r&&EVP_PKEY_CTX_ctrl_str(c,"rsa_padding_mode","pkcs1")>0;
  r=r&&EVP_PKEY_sign(c,o,&l,d,n)>0; EVP_PKEY_CTX_free(c); return r?l:0; } X void mock_lostpin(void){ ok=0; }
static BY A0[24]={0x3B,0xBF,0x96,0,0x81,0x31,0xFE,0x5D,0,0x64,4,0x11,0x14,0x0F,0x31,0xC0,0x73,0xF7,1,0xD0,0,0x90,0,0x64};
X void mock_foreign(void){ df=0; mse=0; }
long SCardEstablishContext(UL a,const void*b,const void*c,SCH*h){(void)a;(void)b;(void)c;*h=1;return 0;} long SCardReleaseContext(SCH h){(void)h;return 0;} long SCardIsValidContext(SCH h){(void)h;return 0;}
long SCardListReaders(SCH h,const char*g,char*o,UL*n){(void)h;(void)g; if(o) memcpy(o,"MOCK\0",6); *n=6; return 0;}
long SCardGetStatusChange(SCH h,UL t,RSTATE*s,UL n){(void)h;(void)t;(void)n; s->ev=0x22; s->cbAtr=24; memcpy(s->atr,A0,24); if(getenv("MOCK_FREMD")) s->atr[2]=0x18; return 0;}
long SCardConnect(SCH h,const char*r,UL a,UL b,SCH*c,UL*p){(void)h;(void)r;(void)a;(void)b;*c=2;*p=2;return 0;}
long SCardDisconnect(SCH c,UL d){(void)c; if(d==1){ok=0;df=0;mse=0;mock_resets++;} return 0;} long SCardBeginTransaction(SCH c){(void)c;return 0;} long SCardEndTransaction(SCH c,UL d){(void)c;(void)d;return 0;}
static BY cert[6][4096]; static size_t nc[6];
long SCardTransmit(SCH c,const IOREQ*q,const BY*a,UL n,IOREQ*z,BY*o,UL*no){ (void)c;(void)q;(void)z; size_t k=0; int sw=0x6D00;
  if(a[1]==0xA4){ int f=a[5]<<8|a[6]; if(a[2]==0) sw=f==0x3F00?(df=0,ef=0,0x9000):0x6A80; else if(a[2]==1) sw=f==0xDF01&&!df?(df=1,0x9000):0x6A82; else { ef=f; sw=(f==1&&!df)||(df&&f==0xC002)?0x9000:0x6A82; } }
  else if(a[1]==0xB2&&ef==1){ static const BY K[3][3]={{0xA2,0xC2,4},{0xB2,0xC2,2},{0xC2,0xC2,5}}; if(a[2]<=3){ BY r[]={0x14,1,K[a[2]-1][0],0x19,5,0xDF,1,0xC0,2,K[a[2]-1][2],0x1E,1,0}; memcpy(o,r,k=sizeof r); sw=0x9000; } else sw=0x6A83; }
  else if((a[1]==0xB2||a[1]==0xB3)&&ef==0xC002){ int r=a[2]; if(r>5) sw=0x6A83; else { if(!nc[r]){ char p[600]; snprintf(p,sizeof p,"%s/C002_%d.der",getenv("MOCK_CERTS"),r); FILE*f=fopen(p,"rb"); if(f){ nc[r]=fread(cert[r],1,4096,f); fclose(f);} }
      size_t off=a[1]==0xB3?(size_t)(a[7]<<8|a[8]):0; k=nc[r]-off; if(k>250) k=a[1]==0xB3?250:256; if(a[1]==0xB3){ o[0]=0x53;o[1]=0x81;o[2]=k; memcpy(o+3,cert[r]+off,k); k+=3; } else memcpy(o,cert[r]+off,k); sw=0x9000; } }
  else if(a[1]==0x20){ if(a[3]!=3) sw=0x6A88; else if(n==4) sw=mock_tries?0x63C0|mock_tries:0x6983; else { mock_verify++; if(!mock_tries) sw=0x6983; else if(a[4]==6&&!memcmp(a+5,"123456",6)){ ok=1; mock_tries=8; sw=0x9000; } else { ok=0; mock_tries--; sw=mock_tries?0x63C0|mock_tries:0x6983; } } }
  else if(a[1]==0x22){ sw=df?(mse=a[7],0x9000):0x6A88; }
  else if(a[1]==0x2A){ if(!ok) sw=0x6982; else if(!mse) sw=0x6985; else { size_t ln=a[5]<<8|a[6]; k=rsign(mse,a+7,ln,o); mock_alg=mse; sw=k?0x9000:0x6F00; } }
  else mock_bad++;
  o[k]=sw>>8;o[k+1]=sw&255;*no=k+2; return 0; }
