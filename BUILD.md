# Building the Project

The following steps should get your C SDK for Ziti building. C development is specific to your operating system and 
tool chain used. These steps should work properly for you but if your OS has variations you may need to adapt these steps accordingly.

## Prerequisites

This repository expects the user to have at least a basic understanding of what a Ziti Network
is. To use this library it is also required to have a functioning Ziti Network available to use.
To learn more about what Ziti is or how to learn how to setup a Ziti Network head over to [the official documentation
site](https://openziti.io/).

## Building Requirements

* [cmake](https://cmake.org/install/)
* make sure cmake is on your path or replace the following `cmake` commands with the fully qualified path to the binary
* [vcpkg](https://github.com/microsoft/vcpkg) is now used for dependencies.

### Setting up vcpkg

To setup vcpkg you'll need to clone the actual vcpkg repository. The first step will have you set this environment variable.
It should be set to somewhere durable, such as wherever you check your projects into. The example commands below use $HOME/%USERPROFILE%
but you should probably change this to your liking.

Linux/MacOS:

* set/export an environment variable named `VCPKG_ROOT`. for example (use an appropriate location): `export VCPKG_ROOT=${HOME}/vcpkg`
* create the directory: `mkdir -p ${VCPKG_ROOT}`
* clone the vcpkg project: `git clone git@github.com:microsoft/vcpkg.git ${VCPKG_ROOT}`
* run the bootstrap-vcpkg for your platform: `${VCPKG_ROOT}/bootstrap-vcpkg.sh`

Windows: 
* set/export an environment variable named `VCPKG_ROOT`. for example (use an appropriate location): `SET VCPKG_ROOT=%USERPROFILE%\vcpkg`
* create the directory: `mkdir %VCPKG_ROOT%`
* clone the vcpkg project: `git clone git@github.com:microsoft/vcpkg.git %VCPKG_ROOT%`
* run the bootstrap-vcpkg for your platform: `%VCPKG_ROOT%/bootstrap-vcpkg.bat`

## Building

Make sure you have setup vcpkg (see above). Building the SDK is accomplished with the following commands from the 
checkout root. Replace the `--preset` value with the one that matches your needs or create your own preset. You
can run `cmake` from the checkout root with an `unknown` param passed to `--preset` to see the list of presets:
`cmake --preset unknown ${ZITI_SDK_C_ROOT}/.`

Build the SDK with:

```bash
mkdir build
cd build
cmake --preset ci-linux-x64 ..
cmake --build .
```

## Testing

There are two kinds of tests, both run with `ctest` from the build directory:

| label | what it runs |
|-------|--------------|
| `quick` | the Catch2 unit tests (`all_tests`); no network, no ziti needed |
| `integ` | a pytest suite that starts a controller and router (`ziti edge quickstart`) and runs the SDK against them |

On a multi-config generator (Visual Studio, as in the Windows presets) add `-C <config>`, e.g. `-C RelWithDebInfo`,
to every `ctest` command below.

### Quick tests

```bash
cd build
ctest -L quick --output-on-failure
```

### Integration tests against one ziti

You need:

* a `ziti` executable on your `PATH`. CMake looks for it at configure time and remembers the first one it finds
  (`ZITI_CLI` in `CMakeCache.txt`); without one the integration tests are not registered.
* python3 with `venv`. CMake creates `build/tests/integ/venv` and installs `tests/integ/requirements.txt` into it,
  which needs network access.
* ports 1280 (controller) and 3022 (router) free: the quickstart uses fixed ports.

```bash
cmake --preset ci-linux-x64 -B build   # the preset that matches your platform, as in Building
cmake --build build
cd build
ctest -L integ --output-on-failure     # runs the test pytest-integ
```

The results (pytest temp dirs with the controller and SDK logs, and the junit file) are kept in
`build/tests/integ/testdata/`.

### Everything CI runs

CI builds once and runs the integration tests against several ziti releases, some of them also in the legacy mode (see
below). The releases and modes are listed in [`tests/integ/ziti-versions.json`](tests/integ/ziti-versions.json). To run
the same from your checkout root:

```bash
# 1. download the ziti releases in the list, one directory per release (needs python3 and gh, authenticated)
mkdir -p build
python3 tests/integ/install-ziti-clis.py "$PWD/build/ziti-clis" tests/integ/ziti-versions.json > build/ziti-clis.txt

# 2. configure and build; ZITI_CLI_LIST is that list, one "<name> <path to ziti>" line per test run
cmake --preset ci-linux-x64 -B build -DZITI_CLI_LIST="$PWD/build/ziti-clis.txt"
cmake --build build

# 3. the quick tests, then the integration tests: one test, pytest-integ-<name>, per line of the list
cd build
ctest -L quick --output-on-failure
ctest -L integ --output-on-failure
```

`.github/scripts/run-ctest-groups.sh integ` runs the same integration tests one by one with a collapsible log group
for each, which is what the CI log uses; `ctest -L integ` is enough on your machine. The runs share the quickstart's
ports, so they are never run in parallel, and one that fails does not stop the next.

The second argument of `install-ziti-clis.py` can also be a JSON object instead of a file, to try a version that is not
in the list:

```bash
python3 tests/integ/install-ziti-clis.py "$PWD/build/ziti-clis" '{"v2.0": ["oidc"], "maint-lts": ["legacy"]}' > build/ziti-clis.txt
```

In CI the same thing is the `ziti_versions` input of the "CI Test" workflow when it is started by hand
(workflow_dispatch): it replaces the file for that run.

### One run, one test

```bash
cd build
ctest -N -L integ                                # list the runs
ctest -R '^pytest-integ-v1.6.23-legacy$' -VV     # one run: the test of one line of the list
```

A single pytest test, run directly in the same environment ctest gives it (`<name>` is the name of the run, `<config>`
the build type: `Debug`, `RelWithDebInfo`...):

```bash
cd build/tests/integ
venv/bin/pytest -v --basetemp testdata/<name>/temp --envfile testdata/<name>/env.<config> tests/test_integ.py::test_identity
```

On Windows the pytest executable is `venv\Scripts\pytest`. The test scripts are copied into `build/tests/integ/tests`
when CMake configures, so after editing one in `tests/integ` run `cmake` again before running it this way.

### The versions file and the legacy mode

`tests/integ/ziti-versions.json` is an object: each version is followed by the list of modes it is tested in.

```json
{
  "maint-lts": ["oidc", "legacy"],
  "active-lts": ["oidc"],
  "v2.1": ["oidc"]
}
```

A version is `stable`, `active-lts`, `maint-lts`, or a release tag or tag prefix such as `v2.1` (the latest
release that matches, pre-releases included). Each release is downloaded once, however many modes it is listed in. A
run is named after the release, with `-legacy` added to its name for the legacy mode: `v1.6.23` and `v1.6.23-legacy`.
To test another version or mode, add it to the file, nothing else changes.

* `oidc`: the controller as `ziti edge quickstart` generates it. The SDK finds that it has the OIDC API and logs in with it.
* `legacy`: a controller without the OIDC API, so the SDK logs in the legacy way. The `quickstart` fixture in
  `tests/integ/conftest.py` gets there by starting the controller, stopping it, removing the `edge-oidc` binding from its
  `ctrl.yaml` and starting it again, and fails the run if the controller still reports `OIDC_AUTH` after that. The
  pytest run gets `INTEG_LEGACY_AUTH=1` in its environment, which `tests/integ/CMakeLists.txt` sets for a name that ends
  in `-legacy`. Tests that need the OIDC API are marked `requires_oidc` and are skipped in this mode, and the
  `mfa-enrolled` case (`tests/integ/oidc-tests.cpp`) expects what a legacy login of an identity enrolled in TOTP gets
  today, a request to enroll and not for a code. Only a v1.6 controller has been checked in this mode.

## Linting

Pull requests run a [codespell](https://github.com/codespell-project/codespell) check. The settings live in
`.codespellrc` at the checkout root, and both CI and local runs read that same file, so a run on your machine
matches the one in CI.

Install it once:

```bash
pip install codespell
```

Then check the tree from the checkout root:

```bash
codespell
```

If you have a configured build directory, the same check is wired up as a CMake target (developer mode only):

```bash
cmake --build build --target codespell
```

A clean tree exits 0. To let a flagged word through, add an `ignore-words-list` entry to `.codespellrc` rather than
to the workflow — codespell merges the two lists, so an entry in only one place is easy to lose track of.
