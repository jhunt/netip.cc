CPPFLAGS += -DVERSION=\"$(VERSION)\"

default: netip
all: netip fuzzy tester

netip: base16.o base32.o seal.o
netip: LDLIBS := -lsodium

base32.o: base32.h base32.c
	$(CC) -c -o $@ base32.c
base16.o: base16.h base16.c
	$(CC) -c -o $@ base16.c

# A TESTER-flavored build of seal.o, with the deterministic (constant)
# nonce compiled in for reproducible test output.  Kept as a separate
# object so the production seal.o (random nonce) is never contaminated.
seal-test.o: seal.h base16.h seal.c
	$(CC) $(CPPFLAGS) $(CFLAGS) -DTESTER -c -o $@ seal.c

acme: LDLIBS := -lsodium
acme: acme.c base32.o base16.o seal.o

assets: netip
	@echo "Checking that VERSION was defined in the calling environment"
	@test -n "$(VERSION)"
	@echo "OK.  VERSION=$(VERSION)"
	
	docker run --rm --entrypoint='' huntprod/netip.cc:$(VERSION) \
		cat /usr/bin/netip > netip-linux-64
	mv netip netip-darwin-64
	chmod 0755 netip-linux-64 \
	           netip-darwin-64

local:
	docker build \
	  --build-arg BUILD_DATE="$(shell date -u --iso-8601)" \
	  --build-arg VCS_REF="$(shell git rev-parse --short HEAD)" \
	  . -t huntprod/netip.cc:latest
	
	docker build -f Dockerfile.web \
	  --build-arg BUILD_DATE="$(shell date -u --iso-8601)" \
	  --build-arg VCS_REF="$(shell git rev-parse --short HEAD)" \
	  . -t huntprod/www.netip.cc:latest

release:
	@echo "Checking that VERSION was defined in the calling environment"
	@test -n "$(VERSION)"
	@echo "OK.  VERSION=$(VERSION)"
	
	docker build \
	  --build-arg VERSION="$(VERSION)" \
	  --build-arg BUILD_DATE="$(shell date -u --iso-8601)" \
	  --build-arg VCS_REF="$(shell git rev-parse --short HEAD)" \
	  . -t huntprod/netip.cc:latest
	
	docker tag huntprod/netip.cc:latest huntprod/netip.cc:$(VERSION)
	docker push huntprod/netip.cc:latest
	docker push huntprod/netip.cc:$(VERSION)
	
	docker build -f Dockerfile.web \
	  --build-arg VERSION="$(VERSION)" \
	  --build-arg BUILD_DATE="$(shell date -u --iso-8601)" \
	  --build-arg VCS_REF="$(shell git rev-parse --short HEAD)" \
	  . -t huntprod/www.netip.cc:latest
	
	docker tag huntprod/www.netip.cc:latest huntprod/www.netip.cc:$(VERSION)
	docker push huntprod/www.netip.cc:latest
	docker push huntprod/www.netip.cc:$(VERSION)

fuzzy: CFLAGS := -fPIE
fuzzy: LDLIBS := -lsodium
fuzzy: fuzzy.o base16.o base32.o seal.o
fuzzy.o: netip.c
	afl-clang $(CFLAGS) -DFUZZ -c -o $@ $+

# The tester build links the deterministic-nonce seal-test.o (not the
# production seal.o) so sealed output is reproducible, and needs libsodium
# like the real server.
tester: LDLIBS := -lsodium
tester: tester.o base16.o base32.o seal-test.o
tester.o: netip.c
	$(CC) $(CFLAGS) -DTESTER -c -o $@ $+

clean:
	rm -f *.o
	rm -f fuzzy netip
