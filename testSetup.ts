// Preloaded by `bun test` (see bunfig.toml). The code under test logs its
// progress, which drowns out the test results, so it's silenced unless
// VERBOSE is set. Errors still print.
if (!process.env.VERBOSE) {
  console.log = () => {};
}
