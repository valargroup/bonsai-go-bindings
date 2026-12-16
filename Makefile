# `make dist` builds the static library, the header and the pkg-config file that the
# Go module links through. Point PKG_CONFIG_PATH at $(PREFIX)/lib/pkgconfig to build
# against them.

CARGO ?= cargo
GO ?= go
PREFIX ?= $(CURDIR)/dist
CARGO_TARGET_DIR ?= $(CURDIR)/target
# The Go tests of packages pczt and zcashtx link a library built with the testing feature, which
# adds fake funding transactions. Releases never include it.
TESTING_PREFIX ?= $(CARGO_TARGET_DIR)/dist-testing
# vb_version reports the commit it was built from and, on a checkout of a release tag, the
# release. The release workflow sets VB_RELEASE itself, because it tags after it builds.
VB_COMMIT ?= $(shell git rev-parse --short=12 HEAD 2>/dev/null)
VB_RELEASE ?= $(shell git describe --tags --exact-match --match 'v[0-9]*' 2>/dev/null)
# The release without its v, or the crate's version outside a release.
VERSION := $(if $(VB_RELEASE),$(patsubst v%,%,$(VB_RELEASE)),$(shell sed -n 's/^version = "\(.*\)"/\1/p' ffi/Cargo.toml))
# The Bonsai known-answer vectors ship with the zpq-blake2-160 crate.
BONSAI_VECTORS = $(dir $(shell $(CARGO) metadata --locked --format-version 1 | grep -o '[^"]*/zpq-blake2-160-[^/"]*/Cargo.toml' | head -n 1))vectors

export CARGO_TARGET_DIR VB_COMMIT VB_RELEASE

# `make release TARGET=<Rust target>` builds a release library for one target. rustc and
# the C compiler remap the source, Cargo home and target directories, and zig's, so the
# library does not depend on where they sit: two builds of one commit with the same
# toolchain give the same bytes, on any machine. The pkg-config file locates the library
# relative to itself.
HOST := $(shell rustc -vV | sed -n 's/^host: //p')
TARGET ?= $(HOST)
CARGO_HOME ?= $(HOME)/.cargo
RELEASE_DIR ?= $(CURDIR)/release/$(TARGET)
PATH_MAPS = $(CURDIR)=/src $(CARGO_HOME)=/cargo $(CARGO_TARGET_DIR)=/target
# CROSS=zig compiles the C code with `zig cc`, so one Linux host builds every target. The
# C compiler is part of the toolchain: a zig build and a native build differ in bytes.
zig-target = $(firstword $(subst -, ,$(1)))-$(if $(findstring apple,$(1)),macos,linux-gnu)
ifeq ($(CROSS),zig)
# zig compiles against its own libc headers, wherever zig is installed.
PATH_MAPS += $(shell zig env | sed -n 's/^ *\.lib_dir = "\(.*\)",$$/\1/p')=/zig
release: export CC_$(subst -,_,$(TARGET)) = $(CURDIR)/scripts/zig-cc
release: export AR_$(subst -,_,$(TARGET)) = $(CURDIR)/scripts/zig-ar
release: export ZIG_TARGET = $(call zig-target,$(TARGET))
endif

.PHONY: gen dist dist-testing release test test-rust test-go test-cgocheck test-regtest bench one-copy lint clean

# vb-gen writes the generated files: the C header and the upstream versions. Run it after
# changing an entry point or Cargo.lock. Lint fails while a generated file is stale.
gen:
	$(CARGO) run --locked -q -p vb-gen

# native-libs(target) lists the system libraries that Rust's standard library needs on
# target, as `rustc --print native-static-libs` reports them.
native-libs = $(if $(findstring apple,$(1)),-liconv -lSystem -lc -lm,-lgcc_s -lutil -lrt -lpthread -lm -ldl -lc)

# pc-file(prefix, target) writes the pkg-config file for prefix to stdout.
pc-file = sed -e 's|@PREFIX@|$(1)|' -e 's|@VERSION@|$(VERSION)|' \
	-e 's|@NATIVE_LIBS@|$(call native-libs,$(2))|' ffi/valar-bindings.pc.in

# rustc's static library carries LLVM bitcode for link-time optimization: ELF sections
# .llvmbc and .llvmcmd, Mach-O sections __LLVM,__bitcode and __LLVM,__cmdline. cmd/go
# refuses to link a library with them when the library sits inside the Go module, the
# module cache or the temp directory. The bitcode holds no code that the linker uses, so
# install-lib removes it with the pinned toolchain's llvm-objcopy (rust-toolchain.toml
# installs llvm-tools) and fails if any remains.
LLVM_TOOLS = $(shell rustc --print sysroot)/lib/rustlib/$(HOST)/bin
LTO_SECTIONS = .llvmbc .llvmcmd __LLVM,__bitcode __LLVM,__cmdline

# install-lib(library, directory) installs a static library without its bitcode.
define install-lib
	install -m 644 $(1) $(2)/
	$(LLVM_TOOLS)/llvm-objcopy $(foreach s,$(LTO_SECTIONS),--remove-section=$(s)) \
		$(2)/libvalar_bindings.a
	! $(LLVM_TOOLS)/llvm-objdump --section-headers $(2)/libvalar_bindings.a | \
		grep -E 'llvmbc|llvmcmd|__bitcode|__cmdline'
endef

# install-dist(prefix, profile) installs the library, the header and the pkg-config file.
define install-dist
	install -d $(1)/lib/pkgconfig $(1)/include
	$(call install-lib,$(CARGO_TARGET_DIR)/$(2)/libvalar_bindings.a,$(1)/lib)
	install -m 644 ffi/include/valar_bindings.h $(1)/include/
	$(call pc-file,$(1),$(HOST)) > $(1)/lib/pkgconfig/valar-bindings.pc
endef

dist:
	$(CARGO) build --locked --release -p valar-bindings
	$(call install-dist,$(PREFIX),release)

dist-testing:
	$(CARGO) build --locked -p valar-bindings --features testing
	$(call install-dist,$(TESTING_PREFIX),debug)

release:
	RUSTFLAGS="$(foreach m,$(PATH_MAPS),--remap-path-prefix=$(m))" \
	CFLAGS="$(foreach m,$(PATH_MAPS),-ffile-prefix-map=$(m))" \
		$(CARGO) build --locked --release -p valar-bindings --target $(TARGET)
	install -d $(RELEASE_DIR)/lib/pkgconfig $(RELEASE_DIR)/include
	$(call install-lib,$(CARGO_TARGET_DIR)/$(TARGET)/release/libvalar_bindings.a,$(RELEASE_DIR)/lib)
	install -m 644 ffi/include/valar_bindings.h $(RELEASE_DIR)/include/
	$(call pc-file,$${pcfiledir}/../..,$(TARGET)) > $(RELEASE_DIR)/lib/pkgconfig/valar-bindings.pc
	cd $(RELEASE_DIR) && sha256sum lib/libvalar_bindings.a include/valar_bindings.h \
		lib/pkgconfig/valar-bindings.pc > SHA256SUMS

test: test-rust test-go test-cgocheck

test-rust:
	$(CARGO) test --locked --all-features

# Go's test cache does not hash the linked library, so -count=1 runs every test against
# the library just built.
test-go: dist dist-testing
	cd go && PKG_CONFIG_PATH=$(PREFIX)/lib/pkgconfig VB_BONSAI_VECTORS=$(BONSAI_VECTORS) \
		$(GO) test -count=1 -race ./...
	cd go && PKG_CONFIG_PATH=$(TESTING_PREFIX)/lib/pkgconfig \
		$(GO) test -count=1 -race -tags vbtesting ./pczt/... ./zcashtx/...

# cgocheck2 checks every pointer that Go passes to C for Go pointers inside.
test-cgocheck: dist-testing
	cd go && PKG_CONFIG_PATH=$(TESTING_PREFIX)/lib/pkgconfig GOEXPERIMENT=cgocheck2 \
		VB_BONSAI_VECTORS=$(BONSAI_VECTORS) $(GO) test -count=1 -tags vbtesting ./...

# A 2-of-3 withdrawal against a real Zakura node on Regtest. Set VB_ZAKURAD to a zakurad
# binary built from zakura-core/zakura, or fetched with scripts/zakurad.py. It is not part
# of `make test`; the regtest workflow runs it.
test-regtest: dist-testing
	@test -n "$(VB_ZAKURAD)" || { echo "set VB_ZAKURAD to a zakurad binary"; exit 1; }
	cd go && PKG_CONFIG_PATH=$(TESTING_PREFIX)/lib/pkgconfig VB_ZAKURAD=$(VB_ZAKURAD) \
		$(GO) test -count=1 -v -tags 'vbtesting vbregtest' -run Regtest ./pczt/ ./examples/pilot/

# Times key builds, signing, verification, batch export and a guardian's whole share of a
# withdrawal. Run it on the guardians' CPU. It is not part of `make test`.
bench: dist dist-testing
	cd go && PKG_CONFIG_PATH=$(PREFIX)/lib/pkgconfig \
		$(GO) test -count=1 -run '^$$' -bench . ./bonsai/ ./threshold/
	cd go && PKG_CONFIG_PATH=$(TESTING_PREFIX)/lib/pkgconfig \
		$(GO) test -count=1 -run '^$$' -bench . -tags vbtesting ./pczt/

# Each zakura-* and zpq-* crate must resolve to one version. With two copies of Bonsai, the
# binding would build keys with one and Common's signer would verify with the other.
one-copy:
	@dups="$$($(CARGO) tree --locked -d -e normal,build --target all --depth 0 --prefix none \
		| grep -E '^(zakura|zpq)-' | sort -u)"; \
	if [ -n "$$dups" ]; then echo "two copies of:"; echo "$$dups"; exit 1; fi

lint: dist dist-testing one-copy
	$(CARGO) run --locked -q -p vb-gen -- --check
	python3 -I -m unittest discover -s scripts -p 'test_*.py'
	$(CARGO) fmt --check
	$(CARGO) clippy --locked --all-targets --all-features -- -D warnings
	cd go && test -z "$$(gofmt -l .)"
	cd go && PKG_CONFIG_PATH=$(PREFIX)/lib/pkgconfig $(GO) vet ./...
	cd go && PKG_CONFIG_PATH=$(TESTING_PREFIX)/lib/pkgconfig $(GO) vet -tags 'vbtesting vbregtest' ./...

clean:
	rm -rf $(PREFIX) $(CARGO_TARGET_DIR)
