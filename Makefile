NILI ?= /home/ibrahim/opensource/nili/build/nili

.PHONY: build test clean

build:
	mkdir -p build
	$(NILI) build src/main.nili -o build/nilimap

test:
	sh tests/test_nilimap.sh $(NILI)

clean:
	rm -rf build
