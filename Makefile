provider = build/sekey-pkcs11.dylib

.PHONY: all p384 clean
all: clean
	mkdir -p build
	install -m 755 sekey.sh build/sekey.sh

p384: clean
	mkdir -p build
	$(CC) $(CFLAGS) -Wall -Wextra -fobjc-arc -fvisibility=hidden -dynamiclib \
	    sekey-pkcs11.m -o $(provider) -install_name @rpath/$(notdir $(provider)) $(LDFLAGS) \
	    -framework Foundation -framework CoreFoundation -framework Security -framework LocalAuthentication
	codesign --force --sign - $(provider)
	sed 's|^P384_PROVIDER=$$|P384_PROVIDER=/usr/local/lib/sekey-pkcs11.dylib|' sekey.sh > build/sekey.sh
	chmod 755 build/sekey.sh

clean:
	test ! -L build
	rm -f build/sekey.sh $(provider)
