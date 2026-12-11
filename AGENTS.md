# Repository instructions

This repository contains the Ubuntu machine charm for the Dwellir Juju Access Broker. Keep controller passwords and bearer keys out of Git, Juju config, action parameters, action results and logs. Install the broker from PyPI, using an exact `workload-version` pin or the latest release when unset. Test live changes only in an explicitly named lab model. Never run `charmcraft pack --destructive-mode` on a developer machine. Follow `DEVELOPING.md` and the Dwellir charm development skill.
