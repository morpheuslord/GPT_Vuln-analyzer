#!/bin/bash -eu
# Installs GVA with every optional dependency from the lock file, then builds each fuzz/fuzz_*.py harness.
cd "$SRC/gva"
# Dependencies come from uv.lock with their hashes checked; the project itself is built into a wheel
# and installed on its own, so pip never resolves an unpinned package.
uv export --frozen --all-extras --no-dev --no-emit-project --format requirements-txt \
    --output-file "$WORK/requirements.txt"
pip3 install --no-cache-dir --require-hashes -r "$WORK/requirements.txt"
pip3 wheel --no-cache-dir --no-deps --wheel-dir "$WORK/dist" .
pip3 install --no-cache-dir --no-deps "$WORK"/dist/*.whl
# PyInstaller only bundles what is imported by name at build time. The rule loaders are picked by
# format at run time, the rule data is read through importlib.resources, and numpy (which DuckDB
# needs to register Python functions) imports parts of itself from C, such as numpy._core._exceptions,
# so all of numpy is collected rather than just the modules PyInstaller can see.
for harness in fuzz/fuzz_*.py; do
    compile_python_fuzzer "$harness" \
        --collect-submodules gva.rules \
        --hidden-import gva.data --hidden-import gva.data.rules --collect-submodules numpy \
        --collect-data gva
done
