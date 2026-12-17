#!/bin/bash
set -euo pipefail
install -m755 /guest/m5/check-faults root/usr/lib/velox/
cd root/etc/systemd/system
sed -i '/^ExecStart=/a ExecStopPost=/usr/lib/velox/compositor --protect' velox-display.service
sed -i 's/RestartSec=1/RestartSec=2/' velox-desktop.service
sed -i 's/WatchdogSec=20s/WatchdogSec=8s/' velox-counter@.service
