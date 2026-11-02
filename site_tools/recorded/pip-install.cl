@elide 7 5
@fresh
! python3 -m venv venv; printf '#!/bin/sh\nexec env -u PYTHONPATH "%s" "$@"\n' "$PWD/venv/bin/pip" > ../bin/pip; chmod +x ../bin/pip
$ pip install cryptoluggage
