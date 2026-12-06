# Bash completion

Caph includes its Bash completion script in the executable. It suggests
commands, valid options, log levels, and file paths for `--config`,
`--binary` and `import-caddy`. File names containing spaces work.

## Automatic setup

When you run an ordinary command such as `caph check` from a Bash
terminal as your own user, Caph installs the script and enables it in
`~/.bashrc` and your existing login profile. Open a new Bash terminal once,
then press Tab while typing:

```sh
caph ch<Tab>
caph check --con<Tab>
caph log-level de<Tab>
```

These complete to `check`, `--config` and `debug`. You do not need a separate
completion package. Shells that already load bash-completion can also find
the script in its usual user directory.

Automatic setup applies when standard input and output are terminals and
`SHELL` names Bash. Help, version output, configuration translation,
background serving, redirected commands and root invocations skip setup.
Installation errors do not stop the ordinary command. Use the explicit
command below if you need to diagnose an installation error.

## Install or refresh it explicitly

```sh
caph completion install
```

Run this as your normal user, without `sudo`. The server installer also runs
it for the SSH login user. To activate it in your current terminal:

```sh
source ~/.bashrc
```

The script is saved at
`~/.local/share/bash-completion/completions/caph`, or under
`$XDG_DATA_HOME/bash-completion/completions/caph` when that variable names
an absolute directory. One marked Caph block is added to `~/.bashrc`
and the login file Bash already uses: `~/.bash_profile`, `~/.bash_login`,
or `~/.profile`. If none exists, a `~/.bash_profile` is created. Existing
startup text is kept. Repeating setup refreshes the managed script without
adding another block. Custom completion files are preserved.
Startup symlinks inside your home stay symlinks. Generated completion
directories are private to your user. Setup refuses startup symlinks outside
your home, homes writable by other users and writable shared startup files.

## Print the script for a custom shell setup

```sh
caph completion bash
```

This prints the script to standard output. You can source it in Bash with:

```sh
source <(caph completion bash)
```

Setup enables completion in both ordinary terminals and login sessions.

## Turn automatic installation off

Put this before the completion block in your `~/.bashrc`:

```sh
export CAPH_COMPLETION=off
```

That disables future automatic installation. To remove installed completion,
delete the marked Caph blocks from your startup files and remove the
completion file. `complete -r
caph` removes it from the current Bash session. The explicit install
command remains available.
