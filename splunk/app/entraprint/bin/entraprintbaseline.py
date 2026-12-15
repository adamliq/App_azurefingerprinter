# entraprint custom search command. The code is in lib/entraprint/splunk_commands.py.
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "lib"))

from entraprint.splunk_commands import main  # noqa: E402

main("entraprintbaseline")
