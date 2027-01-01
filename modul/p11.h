/* Minimale PKCS#11-2.40-Deklarationen (Unix: keine Packung) und PC/SC-Prototypen. */
#pragma once
#include <stddef.h>
typedef unsigned long UL; typedef unsigned char BY; typedef UL RV;
typedef struct { BY major, minor; } VER;
typedef struct { UL type; void *pValue; UL len; } ATTR;
typedef struct { UL mechanism; void *param; UL plen; } MECH;
typedef struct { UL hashAlg, mgf, sLen; } PSSPARAM;
typedef struct { VER cryptokiVersion; BY manufacturerID[32]; UL flags; BY libraryDescription[32]; VER libraryVersion; } INFO;
typedef struct { BY slotDescription[64], manufacturerID[32]; UL flags; VER hw, fw; } SLOTINFO;
typedef struct { BY label[32], manufacturerID[32], model[16], serialNumber[16]; UL flags, maxS, nS, maxRW, nRW, maxPin, minPin, totPub, freePub, totPriv, freePriv; VER hw, fw; BY utc[16]; } TOKENINFO;
typedef struct { UL slotID, state, flags, devErr; } SESSIONINFO;
typedef struct { UL minK, maxK, flags; } MECHINFO;
enum { R_OK=0, R_HOST=2, R_SLOT=3, R_GENERAL=5, R_ARGS=7, R_ATTR_TYPE=0x12, R_DATALEN=0x21, R_DEVERR=0x30, R_DEVREMOVED=0x32, R_CANCEL=0x50, R_NOSUPP=0x54, R_KEYH=0x60,
 R_MECH=0x70, R_MECHPARAM=0x71, R_OBJH=0x82, R_OPACTIVE=0x90, R_OPNOTINIT=0x91, R_PINBAD=0xA0, R_PINLEN=0xA2, R_PINLOCKED=0xA4, R_SESSCOUNT=0xB1, R_SESSH=0xB3,
 R_NOTOKEN=0xE0, R_WRITEPROT=0xE2, R_ALREADYIN=0x100, R_NOTIN=0x101, R_USERTYPE=0x103, R_BUFSMALL=0x150, R_NOTINIT=0x190, R_ALREADYINIT=0x191 };
typedef long SCH;
typedef struct { const char *szReader; void *pvUser; UL cur, ev, cbAtr; BY atr[33]; } RSTATE;
typedef struct { UL proto, len; } IOREQ;
long SCardEstablishContext(UL,const void*,const void*,SCH*); long SCardReleaseContext(SCH); long SCardIsValidContext(SCH);
long SCardListReaders(SCH,const char*,char*,UL*); long SCardGetStatusChange(SCH,UL,RSTATE*,UL);
long SCardConnect(SCH,const char*,UL,UL,SCH*,UL*); long SCardDisconnect(SCH,UL); long SCardReconnect(SCH,UL,UL,UL,UL*);
long SCardBeginTransaction(SCH); long SCardEndTransaction(SCH,UL);
long SCardTransmit(SCH,const IOREQ*,const BY*,UL,IOREQ*,BY*,UL*);
