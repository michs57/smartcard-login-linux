CFLAGS ?= -O2 -Wall -Wextra -Wno-misleading-indentation -Wno-cast-function-type -fstack-protector-strong -D_FORTIFY_SOURCE=2
libsmartcard-login.so: smartcard_login.c p11.h
	$(CC) $(CFLAGS) $(DEFS) -fPIC -shared -fvisibility=hidden -Wl,-z,relro,-z,now,-z,defs -o $@ $< -l:libpcsclite.so.1 -lpthread -ldl
mock: smartcard_login.c ../test/mock.c p11.h
	$(CC) $(CFLAGS) $(DEFS) -fPIC -shared -fvisibility=hidden -I. -o ../test/libmock.so smartcard_login.c ../test/mock.c -lpthread -ldl -l:libcrypto.so.3
test: mock
	../test/testkarte.sh ../test/karte
	MOCK_CERTS=../test/karte SCL_KEIN_FENSTER=1 python3 -I ../test/test_mock.py ../test/libmock.so
	MOCK_CERTS=../test/karte python3 -I ../test/test_fenster.py ../test/libmock.so
clean:
	rm -rf libsmartcard-login.so ../test/libmock.so ../test/karte
.PHONY: mock test clean
