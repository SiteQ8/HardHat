# Contributing to HardHat

## Adding a check

1. Find the section it belongs to in the CIS Red Hat Enterprise Linux 9 Benchmark, version 2.0.0.
2. Add it to the function of its module in `hardhat.sh`.
3. Report with `log_pass`, `log_fail`, `log_warn` or `log_skip`, and start the text with
   the section number.
4. Put the change inside `if apply_fix; then ... fi`, and call `backup_file` before you
   edit a file. A value that is stricter than the wanted one has to pass, so that `--fix`
   never loosens a server.
5. Write one sentence in the README if the change can break something.

Bash and the tools every server has, nothing else.

## Before you send it

```bash
shellcheck hardhat.sh
tests/run.sh
tests/run.sh --sample > docs/sample.txt   # when the output changed: the page shows this file
```
