#!/bin/bash -eu
# Installs GVA with every optional dependency, then builds each fuzz/fuzz_*.py harness.
cd "$SRC/gva"
pip3 install --no-cache-dir ".[all]"
# PyInstaller only bundles what is imported by name at build time. The rule loaders are picked by
# format at run time, the rule data is read through importlib.resources, and DuckDB imports numpy
# only when a Python function is registered, so name them all here.
for harness in fuzz/fuzz_*.py; do
    compile_python_fuzzer "$harness" \
        --collect-submodules gva.rules \
        --hidden-import gva.data --hidden-import gva.data.rules --hidden-import numpy \
        --collect-data gva
done
