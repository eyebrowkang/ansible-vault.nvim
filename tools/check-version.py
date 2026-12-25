"""Accept a v-prefixed SemVer tag before passing it to Make or git-cliff."""
import os
import re
import sys

number = r"(?:0|[1-9][0-9]*)"
identifier = r"[0-9A-Za-z-]+"
# Only all-numeric prerelease identifiers forbid leading zeroes.
pre = rf"(?:{number}|[0-9]*[A-Za-z-][0-9A-Za-z-]*)"
version = rf"v{number}\.{number}\.{number}(-{pre}(\.{pre})*)?(\+{identifier}(\.{identifier})*)?"
if not re.fullmatch(version, os.environ.get("VERSION", "")):
    sys.exit("Invalid release tag. Set VERSION to vX.Y.Z with optional SemVer prerelease and build identifiers.")
