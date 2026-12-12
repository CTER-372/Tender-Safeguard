.PHONY: all run run-iso test

all:
	./scripts/build.sh

run:
	./scripts/run.sh

run-iso:
	./scripts/run.sh --iso

test:
	python3 ./scripts/qemu-test.py
