NILI ?= /home/ibrahim/opensource/nili/build/nili
PREFIX ?= /usr/local

.PHONY: build test bench install uninstall clean

build:
	mkdir -p build
	$(NILI) build src/main.nili -o build/nilimap -O3

test:
	sh tests/test_nilimap.sh $(NILI)

bench: build
	sh tests/bench_vs_tools.sh $(NILI)

install: build
	install -d $(PREFIX)/bin
	install -m 755 build/nilimap $(PREFIX)/bin/nilimap
	install -d $(PREFIX)/share/bash-completion/completions
	install -m 644 completions/nilimap.bash $(PREFIX)/share/bash-completion/completions/nilimap
	install -d $(PREFIX)/share/zsh/site-functions
	install -m 644 completions/_nilimap $(PREFIX)/share/zsh/site-functions/_nilimap

uninstall:
	rm -f $(PREFIX)/bin/nilimap
	rm -f $(PREFIX)/share/bash-completion/completions/nilimap
	rm -f $(PREFIX)/share/zsh/site-functions/_nilimap

clean:
	rm -rf build
