NILI ?= /home/ibrahim/opensource/nili/build/nili

.PHONY: build test test-lab bench clean

build:
	mkdir -p build
	$(NILI) build src/main.nili -o build/nilimap -O3

test:
	sh tests/test_nilimap.sh $(NILI)

test-lab:
	sh tests/test_lab.sh "$(NILI)"

bench: build
	sh tests/bench_vs_tools.sh $(NILI)

clean:
	rm -rf build
