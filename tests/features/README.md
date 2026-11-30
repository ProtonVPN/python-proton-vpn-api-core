# behave scenarios

End-to-end scenarios (Gherkin, run by [behave](https://behave.readthedocs.io/)) against the real kill switch service
and the script that turns it off. No desktop needed: the script is run with `sudo`; the pkexec and polkit flow
(administrator password) is tested by the clients' scenarios (the GTK app's).

> **Warning:** the scenarios change the whole machine: they turn on a kill switch as root (blocking the network for a
> moment) and use `sudo`. Run them on a test machine or VM, never on your workstation.

## The files

```
setup.cfg [behave]              behave's settings (repo root: run behave from there)
tests/features/
  kill_switch_ownership.feature the kill switch turned on by another user (root)
  steps/kill_switch_steps.py    step definitions: the Python behind each step line
  kill_switch_helpers.py        the kill switch as root, the disable script, connecting
  environment.py                hooks: .env, @skip, undoing each scenario's changes
  .env.example                  the variables the scenarios read, explained: copy it to .env
```

## Running

On a test machine or VM with this package installed, passwordless `sudo` and the
[virtual environment](../../README.md#virtual-environment) of the repo's README, from the repo root: `behave`.
To run a checkout's code instead of the installed package's, copy `.env.example` to `.env` (gitignored): its comments
explain the variables.
