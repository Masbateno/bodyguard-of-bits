"""
BOB TUI subpackage — curses-based interactive UIs.

Modules in this subpackage import ``curses`` lazily, when an interactive flow
needs them. The rest of ``bob.*`` imports from here (``bob.explain`` reads
``bob.tui._keys`` at module level), so the subpackage ships with every install;
what holds is that ``bob.*`` stays importable on a Python without ``curses``
(tests/test_v0164_headless_import.py). v0.53.0 (B-091): the Debian source
used to split a ``bob-core`` without this subpackage; such a package could not
run an audit (measured on Debian 13), and the source now builds one package.

Public flows that use this subpackage:
  - bob.cron.run_install_cron / run_manage_cron → bob.tui.cron
  - (future) interactive --explain picker, log browser → here

Import policy: from within `bob.tui.*`, prefer ``import curses`` at the top
of the file (we're in TUI-land by definition). From within `bob.*` (non-TUI),
import from `bob.tui.*` LAZILY inside functions so the import cost / failure
is paid only at TUI invocation time.
"""
