CC ?= cc
NODE ?= node
PKG_CONFIG ?= pkg-config
CFLAGS ?= -O2 -g
CPPFLAGS += -D_GNU_SOURCE -Isrc -Itools -Ithird_party/jsmn -Ithird_party/quicly/include -Ithird_party/picotls/include -Ithird_party/klib
CRYPTO_CFLAGS := $(shell $(PKG_CONFIG) --cflags libcrypto)
CRYPTO_LIBS := $(shell $(PKG_CONFIG) --libs libcrypto)
ifeq ($(shell uname -s),Darwin)
CPPFLAGS += -D_DARWIN_C_SOURCE -DHAVE_STRLCPY -Ithird_party/compat/darwin
endif
include sources.mk
HEADERS := $(shell find src tools third_party -name '*.h')
CORE_SOURCES := $(filter-out tools/gsm_link_relayd.c,$(RELAY_SOURCES))
.PHONY: all test clean dependencies release-check enrollment-test
all: build/dct3_link_relayd
dependencies:
	@$(PKG_CONFIG) --exists libcrypto || { echo 'Install OpenSSL development headers and pkg-config (or configure PKG_CONFIG_PATH).'; exit 1; }
build/dct3_link_relayd: $(RELAY_SOURCES) $(HEADERS) | dependencies
	@mkdir -p build
	$(CC) -std=gnu11 $(CFLAGS) -Wall $(CPPFLAGS) $(CRYPTO_CFLAGS) $(RELAY_SOURCES) -o $@ $(CRYPTO_LIBS) -lm
build/test-relay: tests/test_gsm_link_relay.c $(CORE_SOURCES) $(HEADERS) | dependencies
	@mkdir -p build
	$(CC) -std=gnu11 $(CFLAGS) -Wall $(CPPFLAGS) $(CRYPTO_CFLAGS) $< $(CORE_SOURCES) -o $@ $(CRYPTO_LIBS) -lm
build/test-wire: tests/test_gsm_link_wire.c src/net/gsm_link_wire.c src/net/gsm_link_wire_sms.c $(HEADERS)
	@mkdir -p build
	$(CC) -std=gnu11 $(CFLAGS) -Wall $(CPPFLAGS) $(filter %.c,$^) -o $@
build/test-relay-durable: tests/test_gsm_link_relay_sms_durable.c $(CORE_SOURCES) $(HEADERS) | dependencies
	@mkdir -p build
	$(CC) -std=gnu11 $(CFLAGS) -Wall $(CPPFLAGS) $(CRYPTO_CFLAGS) $< $(CORE_SOURCES) -o $@ $(CRYPTO_LIBS) -lm
build/test-capture: tests/test_link_relay_capture.c tools/gsm_link_relay_capture.c src/net/gsm_link_wire.c src/net/gsm_link_wire_sms.c $(HEADERS)
	@mkdir -p build
	$(CC) -std=gnu11 $(CFLAGS) -Wall $(CPPFLAGS) $(filter %.c,$^) -o $@
enrollment-test: build/dct3_link_relayd
	LINK_TEST_RELAY_BIN=$(abspath build/dct3_link_relayd) $(NODE) --test services/link-enrollment/test/*.test.mjs
test: build/test-relay build/test-wire build/test-relay-durable build/test-capture enrollment-test
	./build/test-wire
	./build/test-relay
	./build/test-relay-durable
	./build/test-capture
	python3 tests/test_gsm_link_sms_store.py
	python3 tests/test_gsm_link_sms_reports.py
	python3 tests/test_gsm_link_storage_worker.py
	python3 tests/test_public_release_content.py
	python3 tests/test_quic_address_format.py
release-check:
	python3 tools/check_public_release.py --policy .public-release-policy.json
clean:
	rm -rf build
