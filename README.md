# validator-keys-tool

Xahau validator key generation tool. Generates validator and validator list
publisher keys, tokens and revocations, classical ("L") or classical plus
post-quantum ("LR", the PQSignatures amendment).

This is the `ripple/validator-keys-tool` rewritten against xahaud's `libxrpl`.
Its output for classical keys is unchanged.


## Build

The tool links against xahaud's `libxrpl`, which carries the post-quantum
code, so it needs the Conan package `xrpl` that the xahaud source tree
exports (rippled's will not do). From a xahaud checkout that has
PQSignatures:

```
conan export external/pqov --user xahaud --channel stable
conan export . # exports xrpl/<version>
```

and set that `<version>` in this repository's `conanfile.txt`. The build
requirements and commands are otherwise those of xahaud. In short:

```
mkdir .build
cd .build
conan install .. --output-folder . --build missing
cmake -DCMAKE_POLICY_DEFAULT_CMP0091=NEW \
    -DCMAKE_TOOLCHAIN_FILE:FILEPATH=conan_toolchain.cmake \
    -DCMAKE_BUILD_TYPE=Release \
    ..
cmake --build .
./validator-keys --unittest # or ctest --test-dir .
```


## Guide

[Validator Keys Tool Guide](doc/validator-keys-tool-guide.md)
