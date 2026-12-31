# OGitSec — offline Git repository secret & history auditor.
#
# Scans a Git repository's working tree and full commit history for secrets
# (API keys, tokens, private keys, passwords), risky files and configuration.
# Read-only and offline.
#
# Author  : khaled.s.haddad
# Website : owlsec.org
# License : GPL-3.0

from .identity import __author__, __version__, __website__
__license__ = "GPL-3.0"
