#!/bin/bash -eu
# Installs GVA with every optional dependency, then builds each fuzz/fuzz_*.py harness.
cd "$SRC/gva"
pip3 install --no-cache-dir ".[all]"
for harness in fuzz/fuzz_*.py; do
    compile_python_fuzzer "$harness"
done
